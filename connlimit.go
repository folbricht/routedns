package rdns

import (
	"context"
	"crypto/tls"
	"errors"
	"expvar"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Number of connections a listener can have open if there's no MaxConnections.
const defaultMaxConnections = 500

// connLimiter limits the number of open connections of a listener. If there are
// too many, the client with the most loses its oldest one. New connections are
// always accepted, or a single client could lock out all others.
type connLimiter struct {
	id         string
	max        int
	allowedNet []*net.IPNet
	err        *expvar.Map

	mu      sync.Mutex
	count   int
	opened  uint64
	clients map[netip.Prefix][]*limitedConn // Oldest first
}

// limitedConn is an open connection in a connLimiter.
type limitedConn struct {
	client netip.Prefix
	number uint64 // In the order they were opened
	close  func()
}

func newConnLimiter(id string, opt ListenOptions) *connLimiter {
	limit := opt.MaxConnections
	if limit <= 0 {
		limit = defaultMaxConnections
	}
	return &connLimiter{
		id:         id,
		max:        limit,
		allowedNet: opt.AllowedNet,
		err:        getVarMap("listener", id, "error"),
		clients:    make(map[netip.Prefix][]*limitedConn),
	}
}

// allowed returns false for connections from clients outside of the allowed networks.
func (l *connLimiter) allowed(addr net.Addr) bool {
	var ip net.IP
	switch addr := addr.(type) {
	case *net.TCPAddr:
		ip = addr.IP
	case *net.UDPAddr:
		ip = addr.IP
	}
	if isAllowed(l.allowedNet, ip) {
		return true
	}
	l.err.Add("acl", 1)
	Log.Debug("refusing connection", "id", l.id, "client", addr)
	return false
}

// add a new connection. The returned function has to be called when it's closed.
func (l *connLimiter) add(addr net.Addr, close func()) (remove func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.opened++
	c := &limitedConn{client: connClient(addr), number: l.opened, close: close}
	l.clients[c.client] = append(l.clients[c.client], c)
	l.count++
	if l.count > l.max {
		oldest := l.oldestOfLargest()
		l.removeLocked(oldest)
		l.err.Add("maxconnections", 1)
		Log.Warn("too many connections, closing the oldest of the client with the most", "id", l.id, "client", oldest.client, "max-connections", l.max)
		go oldest.close()
	}
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.removeLocked(c)
	}
}

func (l *connLimiter) oldestOfLargest() *limitedConn {
	var largest []*limitedConn
	for _, conns := range l.clients {
		if len(conns) > len(largest) || len(conns) == len(largest) && conns[0].number < largest[0].number {
			largest = conns
		}
	}
	return largest[0]
}

func (l *connLimiter) removeLocked(c *limitedConn) {
	conns := l.clients[c.client]
	i := slices.Index(conns, c)
	if i < 0 {
		return
	}
	l.count--
	if len(conns) == 1 {
		delete(l.clients, c.client)
		return
	}
	l.clients[c.client] = slices.Delete(conns, i, i+1)
}

// busy returns true if more than half of the connections are in use.
func (l *connLimiter) busy() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count > l.max/2
}

// connClient returns the network that identifies a client, which is the address
// with IPv4. With IPv6, clients usually have at least a /64.
func connClient(addr net.Addr) netip.Prefix {
	var ip netip.Addr
	switch addr := addr.(type) {
	case *net.TCPAddr:
		ip = addr.AddrPort().Addr()
	case *net.UDPAddr:
		ip = addr.AddrPort().Addr()
	}
	ip = ip.Unmap().WithZone("")
	bits := 32
	if ip.Is6() {
		bits = 56
	}
	client, _ := ip.Prefix(bits)
	return client
}

// listenTCP returns a TCP listener with a limited number of connections.
func listenTCP(id, network, addr string, opt ListenOptions) (net.Listener, error) {
	ln, err := ListenInNetNS(context.Background(), opt.NetNS, network, addr, opt.SocketOptions)
	if err != nil {
		return nil, err
	}
	return &limitedTCPListener{Listener: ln, limiter: newConnLimiter(id, opt), writeTimeout: listenerWriteTimeout}, nil
}

type limitedTCPListener struct {
	net.Listener
	limiter      *connLimiter
	writeTimeout time.Duration
}

func (l *limitedTCPListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if !l.limiter.allowed(conn.RemoteAddr()) {
			conn.Close()
			continue
		}
		remove := l.limiter.add(conn.RemoteAddr(), func() { conn.Close() })
		return &limitedTCPConn{TCPConn: conn.(*net.TCPConn), remove: remove, writeTimeout: l.writeTimeout}, nil
	}
}

// listenerWriteTimeout is the time a client has to receive what is sent to it.
const listenerWriteTimeout = 10 * time.Second

// limitedTCPConn is a connection of a limitedTCPListener. Clients that don't read
// are disconnected. That has to be done below TLS, which can also write when it's
// reading, to respond to a key update.
type limitedTCPConn struct {
	*net.TCPConn
	remove       func()
	writeTimeout time.Duration

	handshake     context.Context // Done after the TLS handshake. Nil if the size isn't limited.
	handshakeSize int

	mu       sync.Mutex
	deadline time.Time // Set by the server
}

func (c *limitedTCPConn) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	if c.handshake != nil && c.handshake.Err() == nil {
		c.handshakeSize += n
		if c.handshakeSize > maxTCPHandshake {
			return 0, errors.New("tls handshake too large")
		}
	}
	return n, err
}

func (c *limitedTCPConn) SetDeadline(t time.Time) error {
	_ = c.SetWriteDeadline(t)
	return c.SetReadDeadline(t)
}

func (c *limitedTCPConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return c.TCPConn.SetWriteDeadline(t)
}

func (c *limitedTCPConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	deadline := time.Now().Add(c.writeTimeout)
	if !c.deadline.IsZero() && c.deadline.Before(deadline) {
		deadline = c.deadline
	}
	_ = c.TCPConn.SetWriteDeadline(deadline)
	c.mu.Unlock()
	n, err := c.TCPConn.Write(b)
	if err != nil {
		// Servers ignore the error and would wait again with the next write
		c.Close()
	}
	return n, err
}

func (c *limitedTCPConn) Close() error {
	c.remove()
	return c.TCPConn.Close()
}

// Bytes a client can send before the end of the handshake if it's asked for a
// certificate. Certificates are decoded before they're verified, and can then need
// almost 80 times the memory.
const (
	maxTCPHandshake  = 16384
	maxQUICHandshake = 32768 // Includes 0-RTT queries
)

// limitTCPHandshake returns a config that limits the size of the handshake on
// connections of a limitedTCPListener if clients are asked for a certificate.
func limitTCPHandshake(config *tls.Config) *tls.Config {
	if config == nil || config.ClientAuth == tls.NoClientCert {
		return config
	}
	config = config.Clone()
	getConfig := config.GetConfigForClient
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if conn, ok := hello.Conn.(*limitedTCPConn); ok {
			conn.handshake = hello.Context()
		}
		if getConfig != nil {
			return getConfig(hello)
		}
		return nil, nil
	}
	return config
}

// limitQUICHandshake closes the connection if the client sends too much before the
// end of the handshake. There's no limit for that in quic-go, so check regularly.
func limitQUICHandshake(conn *quic.Conn, code quic.ApplicationErrorCode) {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-conn.HandshakeComplete():
			return
		case <-conn.Context().Done():
			return
		case <-ticker.C:
			if conn.ConnectionStats().BytesReceived > maxQUICHandshake {
				_ = conn.CloseWithError(code, "handshake too large")
				return
			}
		}
	}
}

// addQUIC adds a connection until it's closed. The code is sent to the client if
// that's because of a limit.
func (l *connLimiter) addQUIC(conn *quic.Conn, config *tls.Config, code quic.ApplicationErrorCode) {
	remove := l.add(conn.RemoteAddr(), func() { _ = conn.CloseWithError(code, "too many connections") })
	context.AfterFunc(conn.Context(), remove)
	if config.ClientAuth != tls.NoClientCert {
		go limitQUICHandshake(conn, code)
	}
}

// limitedHTTP3Listener limits the number of connections of an HTTP/3 server.
type limitedHTTP3Listener struct {
	*quic.EarlyListener
	limiter   *connLimiter
	tlsConfig *tls.Config
}

func (l *limitedHTTP3Listener) Accept(ctx context.Context) (*quic.Conn, error) {
	conn, err := l.EarlyListener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	l.limiter.addQUIC(conn, l.tlsConfig, quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad))
	return conn, nil
}

// newQUICTransport returns a transport for a listener with limited connections.
// Clients that aren't allowed are refused before the handshake.
//
// If many are open, clients have to confirm their address before a new one is
// accepted. Connections from forged addresses could replace others otherwise.
func newQUICTransport(conn *net.UDPConn, limiter *connLimiter) *quic.Transport {
	return &quic.Transport{
		Conn:                conn,
		VerifySourceAddress: func(net.Addr) bool { return limiter.busy() },
		ConnContext: func(ctx context.Context, client *quic.ClientInfo) (context.Context, error) {
			if !limiter.allowed(client.RemoteAddr) {
				return nil, errors.New("client not allowed")
			}
			return ctx, nil
		},
	}
}
