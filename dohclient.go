package rdns

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"log/slog"

	"github.com/jtacoma/uritemplates"
	"github.com/miekg/dns"
)

// defaultDoHIdleTimeout is the default idle connection timeout for DoH TCP transport.
const defaultDoHIdleTimeout = 30 * time.Second

// dohTLSHandshakeTimeout limits the TLS handshake of a DoH TCP connection.
const dohTLSHandshakeTimeout = 10 * time.Second

// maxDoHResponseSize is the largest HTTP response body a DoH/ODoH client will
// buffer before attempting to parse it. A DNS message can't exceed 65535 bytes
// (the 16-bit length prefix used over TCP); the extra slack covers ODoH
// AEAD/encoding overhead. Bounding the read prevents a malicious or compromised
// upstream from forcing RouteDNS to buffer an arbitrarily large response body.
const maxDoHResponseSize = 65535 + 512

// maxDoHResponseHeaderSize is the largest HTTP header accepted from an upstream. The
// default in the HTTP libraries is 10 MB, which can use more than 10 times that in memory.
const maxDoHResponseHeaderSize = 64 * 1024

// maxDoHGetURL is the longest URL used in GET requests. Servers may close the
// connection if it's too long for them, which also fails other queries on it. Larger
// queries are sent with POST, which servers have to support as well (RFC 8484 4.1).
const maxDoHGetURL = 2048

// errResponseTooLarge is returned when an upstream HTTP response body exceeds
// maxDoHResponseSize.
var errResponseTooLarge = errors.New("upstream response body exceeds maximum size")

// readBoundedBody reads up to limit bytes from r. It returns errResponseTooLarge
// if the body is larger than limit rather than buffering it in full.
func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errResponseTooLarge
	}
	return b, nil
}

// DoHClientOptions contains options used by the DNS-over-HTTP resolver.
type DoHClientOptions struct {
	// Query method, either GET or POST. If empty, POST is used.
	Method string

	// Bootstrap address - IP to use for the service instead of looking up
	// the service's hostname with potentially plain DNS.
	BootstrapAddr string

	// Transport protocol to run HTTPS over. "quic" or "tcp", defaults to "tcp".
	Transport string

	// Local IP to use for outbound connections. If nil, a local address is chosen.
	LocalAddr   net.IP
	LocalAddrV4 net.IP
	LocalAddrV6 net.IP

	TLSConfig *tls.Config

	QueryTimeout time.Duration

	// IdleTimeout is the maximum amount of time an idle connection will remain
	// open before being closed. For TCP transport, defaults to 30 seconds if not set.
	// For QUIC transport, defaults to the quic-go library default if not set. Note
	// that for QUIC, the actual timeout is the minimum of client and server values.
	IdleTimeout time.Duration

	// Optional dialer, e.g. proxy
	Dialer Dialer

	Use0RTT bool

	// Linux network namespace for outbound connections.
	NetNS *NetNS

	// Linux socket options for fwmark and interface binding.
	SocketOptions SocketOptions
}

// DoHClient is a DNS-over-HTTP resolver with support for HTTP/2.
type DoHClient struct {
	id       string
	endpoint string
	template *uritemplates.UriTemplate
	// The endpoint a POST goes to. POST carries the query in the body, so the
	// template takes no values and expands to the same URL every time.
	postURL string
	client  *http.Client
	opt     DoHClientOptions
	metrics *listenerMetrics
}

var _ Resolver = &DoHClient{}

func NewDoHClient(id, endpoint string, opt DoHClientOptions) (*DoHClient, error) {
	// Validate options
	if opt.IdleTimeout < 0 {
		return nil, fmt.Errorf("idle-timeout must not be negative")
	}

	// Parse the URL template
	template, err := uritemplates.Parse(endpoint)
	if err != nil {
		return nil, err
	}

	// 0-RTT only exists on QUIC, and of the two methods only GET can be sent as
	// early data; quic-go holds anything else back until the handshake
	// completes. A config that asks for 0-RTT but can't have it used to be
	// accepted and then quietly ignored, which left the operator believing they
	// had it. Reject those instead, and pick the one method that works when none
	// was configured.
	if opt.Use0RTT {
		if opt.Transport != "quic" {
			return nil, fmt.Errorf("enable-0rtt requires transport 'quic', have '%s'", cmp.Or(opt.Transport, "tcp"))
		}
		if !slices.Contains(template.Names(), "dns") {
			return nil, fmt.Errorf("enable-0rtt requires a GET request, so the address must be a URL template containing the '{?dns}' parameter")
		}
		switch opt.Method {
		case "":
			opt.Method = "GET"
		case "GET":
		default:
			return nil, fmt.Errorf("enable-0rtt requires method 'GET', have '%s'", opt.Method)
		}
	}

	// Configure the HTTP Client and Transport based on connection options
	var client *http.Client
	switch opt.Transport {
	case "tcp", "":
		tr, err := dohTcpTransport(opt)
		if err != nil {
			return nil, err
		}
		client = &http.Client{Transport: tr}
	case "quic":
		tr, err := dohQuicTransport(endpoint, opt)
		if err != nil {
			return nil, err
		}
		client = &http.Client{Transport: tr}
	default:
		return nil, fmt.Errorf("unknown protocol: '%s'", opt.Transport)
	}

	// Upstreams could redirect to services in the local network, or to plain HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	if opt.Method == "" {
		opt.Method = "POST"
	}
	if opt.Method != "POST" && opt.Method != "GET" {
		return nil, fmt.Errorf("unsupported method '%s'", opt.Method)
	}
	if opt.QueryTimeout == 0 {
		opt.QueryTimeout = defaultQueryTimeout
	}

	postURL, err := template.Expand(map[string]any{})
	if err != nil {
		return nil, err
	}

	return &DoHClient{
		id:       id,
		endpoint: endpoint,
		template: template,
		postURL:  postURL,
		client:   client,
		opt:      opt,
		metrics:  newListenerMetrics("client", id),
	}, nil
}

// Resolve a DNS query.
func (d *DoHClient) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	// Packing a message is not always a read-only operation, make a copy
	q = q.Copy()
	log := logger(d.id, q, ci)

	log.Debug("querying upstream resolver",
		slog.String("resolver", d.endpoint),
		slog.String("upstream-protocol", "doh"),
		slog.String("method", d.opt.Method),
	)

	// Add padding before sending the query over HTTPS
	padQuery(q)

	// Pack the DNS query into wire format
	msg, err := q.Pack()
	if err != nil {
		d.metrics.err.Add("pack", 1)
		return nil, err
	}

	d.metrics.query.Add(1)

	ctx, cancel := context.WithTimeout(context.Background(), d.opt.QueryTimeout)
	defer cancel()

	// Build a DoH request and execute it
	req, err := d.buildRequest(ctx, msg, q.Opcode)
	if err != nil {
		return nil, err
	}
	resp, err := d.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Extract the DNS response from the HTTP response
	return d.responseFromHTTP(q, resp)
}

func (d *DoHClient) buildRequest(ctx context.Context, msg []byte, opcode int) (*http.Request, error) {
	switch d.opt.Method {
	case "POST":
		return d.buildPostRequest(ctx, msg)
	case "GET":
		return d.buildGetRequest(ctx, msg, opcode)
	default:
		return nil, errors.New("unsupported method")
	}
}

func (d *DoHClient) do(req *http.Request) (*http.Response, error) {
	resp, err := d.client.Do(req)
	if err != nil {
		d.metrics.err.Add(req.Method, 1)
		return nil, err
	}
	return resp, err
}

func (d *DoHClient) buildPostRequest(ctx context.Context, msg []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", d.postURL, bytes.NewReader(msg))
	if err != nil {
		d.metrics.err.Add("http", 1)
		return nil, err
	}
	req.Header.Add("accept", "application/dns-message")
	req.Header.Add("content-type", "application/dns-message")
	return req, nil
}

func (d *DoHClient) buildGetRequest(ctx context.Context, msg []byte, opcode int) (*http.Request, error) {
	// Encode the query as base64url
	b64 := base64.RawURLEncoding.EncodeToString(msg)

	// The URL must be a template. Process it with the "dns" param containing the encoded query.
	u, err := d.template.Expand(map[string]any{"dns": b64})
	if err != nil {
		d.metrics.err.Add("template", 1)
		return nil, err
	}

	if len(u) > maxDoHGetURL {
		return d.buildPostRequest(ctx, msg)
	}

	// Requests sent with MethodGet0RTT can go out in QUIC 0-RTT data, which is
	// replayable. Only QUERY and NOTIFY are safe to send that way (RFC 9250 4.5);
	// everything else is state-changing and would be rejected with 425 by a
	// conforming server anyway, so send it after the handshake instead.
	method := http.MethodGet
	if d.opt.Use0RTT && d.opt.Transport == "quic" && isReplayableOpcode(opcode) {
		method = http3.MethodGet0RTT
	}

	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		d.metrics.err.Add("http", 1)
		return nil, err
	}
	req.Header.Add("accept", "application/dns-message")
	return req, nil
}

func (d *DoHClient) String() string {
	return d.id
}

// Check the HTTP response status code and parse out the response DNS message.
func (d *DoHClient) responseFromHTTP(q *dns.Msg, resp *http.Response) (*dns.Msg, error) {
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		d.metrics.err.Add(httpStatusMetric(resp.StatusCode), 1)
		return nil, fmt.Errorf("unexpected status code %d", resp.StatusCode)
	}
	rb, err := readBoundedBody(resp.Body, maxDoHResponseSize)
	if err != nil {
		if errors.Is(err, errResponseTooLarge) {
			d.metrics.err.Add("toolarge", 1)
		} else {
			d.metrics.err.Add("read", 1)
		}
		return nil, err
	}
	a, err := unpackMsg(rb, maxResponseSize)
	if err != nil {
		d.metrics.err.Add("unpack", 1)
		return nil, err
	}
	if err := validateResponseQuestion(q, a); err != nil {
		d.metrics.err.Add("question", 1)
		return nil, err
	}
	d.metrics.response.Add(rCode(a), 1)
	return a, nil
}

// httpStatusMetric returns the name of the error metric for an HTTP status. There's
// only one for invalid ones, since metrics are never removed.
func httpStatusMetric(status int) string {
	if status < 100 || status > 599 {
		return "http-invalid"
	}
	return fmt.Sprintf("http%d", status)
}

func dohTcpTransport(opt DoHClientOptions) (http.RoundTripper, error) {
	idleTimeout := opt.IdleTimeout
	if idleTimeout == 0 {
		idleTimeout = defaultDoHIdleTimeout
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       opt.TLSConfig,
		DisableCompression:    true,
		DialContext:           (&net.Dialer{Timeout: connectTimeout}).DialContext,
		TLSHandshakeTimeout:   dohTLSHandshakeTimeout,
		ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout:       idleTimeout,
		Protocols:             new(http.Protocols),

		MaxResponseHeaderBytes: maxDoHResponseHeaderSize,
	}
	// With a custom tls.Config, HTTP2 isn't enabled by default in the HTTP
	// library. Turn it on for this transport.
	tr.Protocols.SetHTTP1(true)
	tr.Protocols.SetHTTP2(true)

	// Use a custom dialer if a bootstrap address, local address, proxy, netns, or socket options were provided
	if opt.BootstrapAddr != "" || opt.LocalAddr != nil || opt.LocalAddrV4 != nil || opt.LocalAddrV6 != nil || opt.Dialer != nil || opt.NetNS.isSet() || opt.SocketOptions.active() {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if opt.BootstrapAddr != "" {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				addr = net.JoinHostPort(opt.BootstrapAddr, port)
			}
			if opt.Dialer != nil {
				// The dialer (e.g. SOCKS5) creates the sockets reaching the
				// proxy itself and applies socket options to them, whether via
				// xsocket or not.
				var conn net.Conn
				var err error
				if opt.NetNS.usesXSocket() {
					// The proxy is reached through the xsocket-server, so use
					// the dialer directly without entering a namespace.
					conn, err = opt.Dialer.Dial(network, addr)
				} else {
					err = RunInNetNS(opt.NetNS, func() error {
						var e error
						conn, e = opt.Dialer.Dial(network, addr)
						return e
					})
				}
				return conn, err
			}
			addr = resolveEndpointAddr(addr)
			localAddr := selectLocalAddr(addr, opt.LocalAddr, opt.LocalAddrV4, opt.LocalAddrV6)
			if opt.NetNS.usesXSocket() {
				return dialXSocket(opt.NetNS.XSocket, network, addr, opt.SocketOptions, localAddr, connectTimeout)
			}
			d := net.Dialer{Timeout: connectTimeout, LocalAddr: &net.TCPAddr{IP: localAddr, Zone: localAddrZone(localAddr, addr)}, Control: opt.SocketOptions.dialerControl()}
			if opt.NetNS.isSet() {
				d.FallbackDelay = noFallbackDelay
			}
			var conn net.Conn
			err := RunInNetNS(opt.NetNS, func() error {
				var e error
				conn, e = d.DialContext(ctx, network, addr)
				return e
			})
			return conn, err
		}
	}
	return tr, nil
}

func dohQuicTransport(endpoint string, opt DoHClientOptions) (http.RoundTripper, error) {
	var tlsConfig *tls.Config
	if opt.TLSConfig == nil {
		tlsConfig = new(tls.Config)
	} else {
		tlsConfig = opt.TLSConfig.Clone()
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}

	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = u.Hostname()
	}

	quicConfig := &quic.Config{
		TokenStore: quic.NewLRUTokenStore(10, 10),
	}
	if opt.IdleTimeout > 0 {
		quicConfig.MaxIdleTimeout = opt.IdleTimeout
	}

	target := net.JoinHostPort(u.Hostname(), "0")
	if opt.BootstrapAddr != "" {
		target = net.JoinHostPort(opt.BootstrapAddr, "0")
	}

	// When both V4 and V6 local addresses are specified, create two QUIC transports
	// since a UDP socket bound to an IPv4 address cannot reach IPv6 endpoints and vice versa.
	if opt.LocalAddrV4 != nil && opt.LocalAddrV6 != nil {
		return dohDualStackQuicTransport(target, opt, tlsConfig, quicConfig)
	}

	lAddr := net.IPv4zero
	if opt.LocalAddr != nil {
		lAddr = opt.LocalAddr
	}
	if opt.LocalAddrV4 != nil {
		lAddr = opt.LocalAddrV4
	}
	if opt.LocalAddrV6 != nil {
		lAddr = opt.LocalAddrV6
	}

	// Initialize the local UDP connection, it'll be re-used for all connections
	udpConn, err := ListenUDPInNetNS(context.Background(), opt.NetNS, "udp", &net.UDPAddr{IP: lAddr, Port: 0, Zone: localAddrZone(lAddr, target)}, opt.SocketOptions)
	if err != nil {
		Log.Error("couldn't listen on UDP socket on local address", "error", err, "local", lAddr.String())
		return nil, err
	}
	quicTransport := &quic.Transport{Conn: udpConn}

	dialFunc := quicTransport.Dial
	if opt.Use0RTT {
		dialFunc = quicTransport.DialEarly
	}

	dialer := func(ctx context.Context, addr string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error) {
		if opt.BootstrapAddr != "" {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			addr = net.JoinHostPort(opt.BootstrapAddr, port)
		}
		rAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return nil, err
		}
		if err := checkXSocketZone(opt.NetNS, rAddr); err != nil {
			return nil, err
		}
		return dialFunc(ctx, rAddr, tlsConfig, config)
	}

	return newDoHQUICPool(tlsConfig, quicConfig, dialer), nil
}

// dohDualStackQuicTransport creates a dual-stack QUIC transport with separate
// UDP sockets for IPv4 and IPv6, selecting the appropriate one based on the
// resolved remote address family.
func dohDualStackQuicTransport(target string, opt DoHClientOptions, tlsConfig *tls.Config, quicConfig *quic.Config) (http.RoundTripper, error) {
	udpConn4, err := ListenUDPInNetNS(context.Background(), opt.NetNS, "udp4", &net.UDPAddr{IP: opt.LocalAddrV4, Port: 0}, opt.SocketOptions)
	if err != nil {
		return nil, err
	}
	qt4 := &quic.Transport{Conn: udpConn4}

	udpConn6, err := ListenUDPInNetNS(context.Background(), opt.NetNS, "udp6", &net.UDPAddr{IP: opt.LocalAddrV6, Port: 0, Zone: localAddrZone(opt.LocalAddrV6, target)}, opt.SocketOptions)
	if err != nil {
		return nil, err
	}
	qt6 := &quic.Transport{Conn: udpConn6}

	dialFunc4 := qt4.Dial
	dialFunc6 := qt6.Dial
	if opt.Use0RTT {
		dialFunc4 = qt4.DialEarly
		dialFunc6 = qt6.DialEarly
	}

	dialer := func(ctx context.Context, addr string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error) {
		if opt.BootstrapAddr != "" {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			addr = net.JoinHostPort(opt.BootstrapAddr, port)
		}
		rAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return nil, err
		}
		if err := checkXSocketZone(opt.NetNS, rAddr); err != nil {
			return nil, err
		}
		dialFunc := dialFunc4
		if rAddr.IP.To4() == nil {
			dialFunc = dialFunc6
		}
		return dialFunc(ctx, rAddr, tlsConfig, config)
	}

	return newDoHQUICPool(tlsConfig, quicConfig, dialer), nil
}

const (
	// Connections used by a DoH resolver with QUIC.
	maxDoHQUICConnections = 8

	// Another connection is used if all others have this many requests.
	minDoHQUICRequests = 10
)

// dohQUICPool sends requests over several connections. A http3.Transport only has
// one, and requests wait if the server doesn't accept more streams on it.
type dohQUICPool struct {
	transports [maxDoHQUICConnections]*http3.Transport

	mu       sync.Mutex
	requests [maxDoHQUICConnections]int // Open on each connection
}

func newDoHQUICPool(tlsConfig *tls.Config, quicConfig *quic.Config, dial func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error)) *dohQUICPool {
	p := new(dohQUICPool)
	for i := range p.transports {
		// Cache TLS sessions for resumption and 0-RTT. Not for all connections
		// together, since quic-go modifies a session when it's resumed.
		c := tlsConfig.Clone()
		c.ClientSessionCache = tls.NewLRUClientSessionCache(100)
		p.transports[i] = &http3.Transport{
			TLSClientConfig: c,
			QUICConfig:      quicConfig,
			Dial:            dial,

			MaxResponseHeaderBytes: maxDoHResponseHeaderSize,
		}
	}
	return p
}

func (p *dohQUICPool) RoundTrip(req *http.Request) (*http.Response, error) {
	i := p.add()
	resp, err := p.transports[i].RoundTrip(req)
	if err != nil {
		p.remove(i)
		return nil, err
	}
	resp.Body = &dohQUICBody{ReadCloser: resp.Body, remove: sync.OnceFunc(func() { p.remove(i) })}
	return resp, nil
}

// add a request to the first connection that has few, or the one with the fewest.
func (p *dohQUICPool) add() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	var fewest int
	for i, n := range p.requests {
		if n < p.requests[fewest] {
			fewest = i
		}
		if n < minDoHQUICRequests {
			break
		}
	}
	p.requests[fewest]++
	return fewest
}

func (p *dohQUICPool) remove(i int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requests[i]--
}

// dohQUICBody is the body of a response. The request is open until it's closed.
type dohQUICBody struct {
	io.ReadCloser
	remove func()
}

func (b *dohQUICBody) Close() error {
	defer b.remove()
	return b.ReadCloser.Close()
}
