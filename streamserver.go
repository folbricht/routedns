package rdns

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Number of queries of a connection that are resolved at the same time. More are
// only read once one of them is done. Large ones count as several.
const maxStreamQueries = 100

// Connections are closed after this time without a query, if there's none waiting for
// a response.
const streamIdleTimeout = 8 * time.Second

// Time to send the remaining responses once the client is done sending queries, or
// the server is stopped.
const streamCloseTimeout = 30 * time.Second

// newStreamServer returns a server for TCP, DoT or DTLS that resolves the queries of
// a connection concurrently. A dns.Server handles them one at a time, and forwarders
// like Pipeline use one connection for the queries of all their clients.
func newStreamServer(addr, network string, handler dns.Handler) *dns.Server {
	return &dns.Server{
		Addr:          addr,
		Net:           network,
		Handler:       handler,
		MaxTCPQueries: -1,
		DecorateReader: func(r dns.Reader) dns.Reader {
			return &streamReader{Reader: r, handler: handler, active: make(chan struct{}, maxStreamQueries)}
		},
	}
}

// streamReader passes the queries of a connection to the handler. The server only
// gets messages that aren't valid, and responds to them.
type streamReader struct {
	dns.Reader
	handler dns.Handler
	active  chan struct{}
	wg      sync.WaitGroup
	writing sync.Mutex
}

func (r *streamReader) ReadTCP(conn net.Conn, timeout time.Duration) ([]byte, error) {
	for {
		start := time.Now()
		c := &streamConn{Conn: conn}
		b, err := r.Reader.ReadTCP(c, timeout)
		if isTimeout(err) && !c.received && len(r.active) > 0 && time.Since(start) >= timeout {
			continue // Not idle. It times out earlier if the server is stopped.
		}
		if err != nil {
			// The server closes the connection. Clients that read slowly can't delay
			// that for long.
			timer := time.AfterFunc(streamCloseTimeout, func() { conn.Close() })
			defer timer.Stop()
			r.wg.Wait()
			return nil, err
		}
		var h dns.Header
		if err := binary.Read(bytes.NewReader(b), binary.BigEndian, &h); err != nil {
			return b, nil
		}
		if dns.DefaultMsgAcceptFunc(h) != dns.MsgAccept {
			return b, nil
		}
		q, err := unpackMsg(b, maxQuerySize)
		if err != nil {
			clear(b[4:6]) // The server responds with FORMERR if there's no question
			return b, nil
		}
		slots := 1 + len(b)/4096
		for range slots {
			r.active <- struct{}{}
		}
		r.wg.Go(func() {
			r.handler.ServeDNS(streamWriter{conn, r}, q)
			for range slots {
				<-r.active
			}
		})
		timeout = streamIdleTimeout
	}
}

// streamConn is used to read a message and tells if any of it was received.
type streamConn struct {
	net.Conn
	received bool
}

func (c *streamConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.received = c.received || n > 0
	return n, err
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// streamWriter sends responses on a connection. It can be used concurrently, unlike
// the one in dns.Server.
type streamWriter struct {
	net.Conn
	r *streamReader
}

var _ dns.ResponseWriter = streamWriter{}

func (w streamWriter) Write(b []byte) (int, error) {
	if len(b) > dns.MaxMsgSize {
		return 0, errors.New("response too large")
	}

	// One at a time, so that each response has its own write timeout
	w.r.writing.Lock()
	defer w.r.writing.Unlock()
	p := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(b)), uint16(len(b)))
	return w.Conn.Write(append(p, b...))
}

func (w streamWriter) WriteMsg(m *dns.Msg) error {
	b, err := m.Pack()
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func (w streamWriter) ConnectionState() *tls.ConnectionState {
	conn, ok := w.Conn.(*tls.Conn)
	if !ok {
		return nil
	}
	state := conn.ConnectionState()
	return &state
}

func (w streamWriter) TsigStatus() error   { return nil }
func (w streamWriter) TsigTimersOnly(bool) {}
func (w streamWriter) Hijack()             {}
