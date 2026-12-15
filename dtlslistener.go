package rdns

import (
	"bytes"
	"context"
	"net"

	"github.com/miekg/dns"
	"github.com/pion/dtls/v4"
)

// Size of the largest packet dtls.Conn can receive. Read() fails on buffers that are smaller
// than the data in a packet, which is a DNS message with a 2-byte length.
const dtlsReadBufferSize = 8192

// DTLSListener is a DNS listener/server for DNS-over-DTLS.
type DTLSListener struct {
	*dns.Server
	id string

	opt DTLSListenerOptions
}

var _ Listener = &DTLSListener{}

// DTLSListenerOptions contains options used by the DNS-over-DTLS server.
type DTLSListenerOptions struct {
	ListenOptions

	DTLSOptions []dtls.ServerOption
}

// NewDTLSListener returns an instance of a DNS-over-DTLS listener.
func NewDTLSListener(id, addr string, opt DTLSListenerOptions, resolver Resolver) *DTLSListener {
	return &DTLSListener{
		id: id,
		Server: &dns.Server{
			Addr:    addr,
			Handler: listenHandler(id, "dtls", addr, resolver, opt.AllowedNet),
		},
		opt: opt,
	}
}

// Start the DTLS server.
func (s *DTLSListener) Start() error {
	Log.Info("starting listener", "id", s.id, "protocol", "dtls", "addr", s.Addr)

	conn, err := ListenPacketInNetNS(context.Background(), s.opt.NetNS, "udp", s.Addr, s.opt.SocketOptions)
	if err != nil {
		return err
	}
	listener, err := dtls.Listen(conn, s.opt.DTLSOptions...)
	if err != nil {
		conn.Close()
		return err
	}
	s.Server.Listener = dtlsListener{Listener: listener, limiter: newConnLimiter(s.id, s.opt.ListenOptions)}
	return s.Server.ActivateAndServe()
}

// Stop the server.
func (s *DTLSListener) Stop() error {
	Log.Info("stopping listener", "id", s.id, "protocol", "dtls", "addr", s.Addr)
	return s.Shutdown()
}

func (s *DTLSListener) String() string {
	return s.id
}

// dtlsListener wraps a dtls.Listener to return a dtlsConn that
// supports partial reads.
type dtlsListener struct {
	net.Listener
	limiter *connLimiter
}

func (l dtlsListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if !l.limiter.allowed(conn.RemoteAddr()) {
			conn.Close()
			continue
		}
		return &limitedDTLSConn{dtlsConn: &dtlsConn{Conn: conn.(*dtls.Conn)}, limiter: l.limiter}, nil
	}
}

// limitedDTLSConn counts for the connection limit of the listener once the first
// query was received. The address of the client can be forged before.
type limitedDTLSConn struct {
	*dtlsConn
	limiter *connLimiter
	remove  func()
}

func (c *limitedDTLSConn) Read(b []byte) (int, error) {
	n, err := c.dtlsConn.Read(b)
	if err == nil && c.remove == nil {
		c.remove = c.limiter.add(c.RemoteAddr(), func() { c.dtlsConn.Close() })
	}
	return n, err
}

func (c *limitedDTLSConn) Close() error {
	if c.remove != nil {
		c.remove()
	}
	return c.dtlsConn.Close()
}

// dtlsConn wraps a dtls.Conn to support partial read operations. While
// github.com/pion/dtls/v4 returns a net.Conn, that Read() fails on
// slices that are smaller than the data available. This wrapper adds a
// buffer to allow github.com/miekg/dns to first read 2 bytes (size) and
// then the rest of the DNS packet.
//
// The first Read() also performs the handshake in listeners. The read deadline
// set by dns.Server applies to it.
type dtlsConn struct {
	*dtls.Conn
	buf *bytes.Buffer
}

func (c *dtlsConn) Read(b []byte) (int, error) {
	var (
		n   int
		err error
	)
	if c.buf == nil || c.buf.Len() == 0 {
		tmp := make([]byte, dtlsReadBufferSize)
		n, err = c.Conn.Read(tmp)
		c.buf = bytes.NewBuffer(tmp[:n])
	}
	n, _ = c.buf.Read(b)
	return n, err
}
