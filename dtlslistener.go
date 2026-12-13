package rdns

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"time"

	"github.com/miekg/dns"
	"github.com/pion/dtls/v3"
)

// Time a client has to complete the handshake. This is the read timeout in dns.Server which
// covers the handshake for DoT, but not for DTLS.
const dtlsHandshakeTimeout = 2 * time.Second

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

	DTLSConfig *dtls.Config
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

	if s.opt.NetNS.usesXSocket() {
		return errors.New("xsocket is not supported for DTLS listeners")
	}
	if s.opt.SocketOptions.active() {
		Log.Warn("socket options (fwmark, bind-interface) are not supported for DTLS listeners", "id", s.id)
	}

	host, port, err := net.SplitHostPort(s.Server.Addr)
	if err != nil {
		return err
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return err
	}
	addr := &net.UDPAddr{IP: net.ParseIP(host), Port: p}

	var listener net.Listener
	err = RunInNetNS(s.opt.NetNS, func() error {
		var e error
		listener, e = dtls.Listen("udp", addr, s.opt.DTLSConfig)
		return e
	})
	if err != nil {
		return err
	}
	s.Server.Listener = dtlsListener{listener}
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
}

func (l dtlsListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &dtlsConn{Conn: conn.(*dtls.Conn)}, nil
}

// dtlsConn wraps a dtls.Conn to support partial read operations. While
// github.com/pion/dtls/v3 returns a net.Conn, that Read() fails on
// slices that are smaller than the data available. This wrapper adds a
// buffer to allow github.com/miekg/dns to first read 2 bytes (size) and
// then the rest of the DNS packet.
//
// The first Read() also performs the handshake in listeners, with a timeout.
// The one in dtls.Conn ignores the read deadline and waits forever for a
// client that doesn't respond.
type dtlsConn struct {
	*dtls.Conn
	buf *bytes.Buffer
}

func (c *dtlsConn) Read(b []byte) (int, error) {
	var (
		n   int
		err error
	)
	if c.buf == nil {
		ctx, cancel := context.WithTimeout(context.Background(), dtlsHandshakeTimeout)
		defer cancel()
		if err := c.HandshakeContext(ctx); err != nil {
			return 0, err
		}
	}
	if c.buf == nil || c.buf.Len() == 0 {
		tmp := make([]byte, dtlsReadBufferSize)
		n, err = c.Conn.Read(tmp)
		c.buf = bytes.NewBuffer(tmp[:n])
	}
	n, _ = c.buf.Read(b)
	return n, err
}
