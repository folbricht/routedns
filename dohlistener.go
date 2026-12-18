package rdns

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"expvar"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Read/Write timeout in the DoH server
const dohServerTimeout = 10 * time.Second

// maxDoHRequestSize is the largest POST request body the DoH server will buffer.
// A DNS message can't exceed 65535 bytes (the 16-bit length used over TCP), so
// this never rejects a legitimate query while preventing a client from driving
// the server into memory exhaustion with an oversized or slow-streamed body.
const maxDoHRequestSize = 65535

// maxHTTPHeaderSize is the largest request header accepted by the DoH, ODoH and
// admin listeners. The default is 1 MB for every open request, and with HTTP/2
// compression it takes a client very little data to fill that. This leaves room
// for DNS messages of about 11 KB in GET requests.
const maxHTTPHeaderSize = 16 << 10

// DoHListener is a DNS listener/server for DNS-over-HTTPS.
type DoHListener struct {
	mu         sync.Mutex
	httpServer *http.Server
	quicServer *http3.Server
	// quicTransport/quicConn back quicServer. quic-go does not close a
	// caller-supplied PacketConn, so they are closed explicitly in Stop().
	quicTransport *quic.Transport
	quicConn      *net.UDPConn

	id   string
	addr string
	r    Resolver
	opt  DoHListenerOptions

	metrics *dohListenerMetrics
}

var _ Listener = &DoHListener{}

// DoHListenerOptions contains options used by the DNS-over-HTTPS server.
type DoHListenerOptions struct {
	ListenOptions

	// Transport protocol to run HTTPS over. "quic" or "tcp", defaults to "tcp".
	Transport string

	TLSConfig *tls.Config

	// IP(v4/v6) subnet of known reverse proxies in front of this server.
	HTTPProxyNet *net.IPNet

	// Disable TLS on the server (insecure, for testing purposes only).
	NoTLS bool
	// Custom request handler used with the Oblivious listener
	customMux http.Handler
}

type dohListenerMetrics struct {
	listenerMetrics

	// HTTP method used for query.
	get  *expvar.Int
	post *expvar.Int
}

func newDohListenerMetrics(id string) *dohListenerMetrics {
	return &dohListenerMetrics{
		listenerMetrics: listenerMetrics{
			query:    getVarInt("listener", id, "query"),
			response: getVarMap("listener", id, "response"),
			err:      getVarMap("listener", id, "error"),
			drop:     getVarInt("listener", id, "drop"),
		},
		get:  getVarInt("listener", id, "get"),
		post: getVarInt("listener", id, "post"),
	}
}

// NewDoHListener returns an instance of a DNS-over-HTTPS listener.
func NewDoHListener(id, addr string, opt DoHListenerOptions, resolver Resolver) (*DoHListener, error) {
	switch opt.Transport {
	case "tcp", "":
		opt.Transport = "tcp"
	case "quic":
		opt.Transport = "quic"
	default:
		return nil, fmt.Errorf("unknown protocol: '%s'", opt.Transport)
	}

	l := &DoHListener{
		id:      id,
		addr:    addr,
		r:       resolver,
		opt:     opt,
		metrics: newDohListenerMetrics(id),
	}

	if opt.customMux == nil {
		mux := http.NewServeMux()
		mux.HandleFunc("/", l.dohHandler)
		l.opt.customMux = mux
	}
	return l, nil
}

// Start the DoH server.
func (s *DoHListener) Start() error {
	Log.Info("starting listener", "id", s.id, "protocol", "doh", "transport", s.opt.Transport, "addr", s.addr)
	if s.opt.Transport == "quic" {
		return s.startQUIC()
	}
	return s.startTCP()
}

// connOptions returns the options for connections. Proxies can connect if they're
// not in the allowed networks, the address they send is checked for every query.
func (s *DoHListener) connOptions() ListenOptions {
	opt := s.opt.ListenOptions
	if len(opt.AllowedNet) > 0 && s.opt.HTTPProxyNet != nil {
		opt.AllowedNet = append(slices.Clip(opt.AllowedNet), s.opt.HTTPProxyNet)
	}
	return opt
}

// Start the DoH server with TCP transport.
func (s *DoHListener) startTCP() error {
	httpServer := &http.Server{
		Addr:           s.addr,
		TLSConfig:      limitTCPHandshake(s.opt.TLSConfig),
		ReadTimeout:    dohServerTimeout,
		WriteTimeout:   dohServerTimeout,
		MaxHeaderBytes: maxHTTPHeaderSize,
		Handler:        s.opt.customMux,
	}
	s.mu.Lock()
	s.httpServer = httpServer
	s.mu.Unlock()

	ln, err := listenTCP(s.id, "tcp", s.addr, s.connOptions())
	if err != nil {
		return err
	}
	defer ln.Close()
	if s.opt.NoTLS {
		return httpServer.Serve(ln)
	}
	return httpServer.ServeTLS(ln, "", "")
}

// http3MaxUniStreams is the number of unidirectional streams a client can have
// open on a connection. HTTP/3 needs 3, plus one for streams of an unknown type
// which are closed right away. The default is 100, and each takes up a goroutine.
const http3MaxUniStreams = 4

// Start the DoH server with QUIC transport.
func (s *DoHListener) startQUIC() error {
	udpAddr, err := net.ResolveUDPAddr("udp", s.addr)
	if err != nil {
		return err
	}
	udpConn, err := ListenUDPInNetNS(context.Background(), s.opt.NetNS, "udp", udpAddr, s.opt.SocketOptions)
	if err != nil {
		return err
	}
	limiter := newConnLimiter(s.id, s.connOptions())
	transport := newQUICTransport(udpConn, limiter)
	tlsConf := http3.ConfigureTLSConfig(s.opt.TLSConfig)
	quicLn, err := transport.ListenEarly(tlsConf, &quic.Config{
		Allow0RTT:             true,
		MaxIdleTimeout:        5 * time.Minute,
		MaxIncomingUniStreams: http3MaxUniStreams,
	})
	if err != nil {
		udpConn.Close()
		return err
	}
	// Note: no QUICConfig here. It is only consulted when http3.Server builds
	// its own listener; ServeListener below uses the one configured above.
	quicServer := &http3.Server{
		TLSConfig:         s.opt.TLSConfig,
		Handler:           deadlineHandler(dohServerTimeout, s.opt.customMux),
		ReadHeaderTimeout: dohServerTimeout,
		MaxHeaderBytes:    maxHTTPHeaderSize,
	}
	s.mu.Lock()
	s.quicServer = quicServer
	s.quicTransport = transport
	s.quicConn = udpConn
	s.mu.Unlock()
	return quicServer.ServeListener(&limitedHTTP3Listener{EarlyListener: quicLn, limiter: limiter, tlsConfig: tlsConf})
}

// Stop the server.
func (s *DoHListener) Stop() error {
	Log.Info("stopping listener", "id", s.id, "protocol", "doh", "transport", s.opt.Transport, "addr", s.addr)
	s.mu.Lock()
	httpServer, quicServer := s.httpServer, s.quicServer
	quicTransport, quicConn := s.quicTransport, s.quicConn
	s.mu.Unlock()
	if s.opt.Transport == "quic" {
		if quicServer == nil {
			return nil
		}
		err := quicServer.Close()
		// quic-go's Transport.Close does not close a caller-supplied
		// PacketConn, so close both explicitly to avoid leaking the socket
		// on each rebuild.
		quicTransport.Close()
		quicConn.Close()
		return err
	}
	if httpServer == nil {
		return nil
	}
	return httpServer.Shutdown(context.Background())
}

func (s *DoHListener) String() string {
	return s.id
}

// deadlineHandler limits the time to read a request and to write the response,
// like ReadTimeout and WriteTimeout do in http.Server. http3.Server has neither.
func deadlineHandler(timeout time.Duration, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := http.NewResponseController(w)
		deadline := time.Now().Add(timeout)
		_ = c.SetReadDeadline(deadline)
		_ = c.SetWriteDeadline(deadline)
		h.ServeHTTP(w, r)
	})
}

func (s *DoHListener) dohHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		s.metrics.get.Add(1)
		s.getHandler(w, r)
	case "POST":
		s.metrics.post.Add(1)
		s.postHandler(w, r)
	default:
		s.metrics.err.Add("httpmethod", 1)
		http.Error(w, "only GET and POST allowed", http.StatusMethodNotAllowed)
	}
}

func (s *DoHListener) getHandler(w http.ResponseWriter, r *http.Request) {
	b64, ok := r.URL.Query()["dns"]
	if !ok {
		http.Error(w, "no dns query parameter found", http.StatusBadRequest)
		return
	}
	if len(b64) < 1 {
		http.Error(w, "no dns query value found", http.StatusBadRequest)
		return
	}
	b, err := base64.RawURLEncoding.DecodeString(b64[0])
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.parseAndRespond(b, w, r)
}

func (s *DoHListener) postHandler(w http.ResponseWriter, r *http.Request) {
	// Bound the request body so a client can't force the server to buffer an
	// arbitrarily large (or slowly streamed) POST body into memory before any
	// DNS-level validation. This protects both the TCP and QUIC transports,
	// which share this handler.
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDoHRequestSize))
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			s.metrics.err.Add("toolarge", 1)
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.parseAndRespond(b, w, r)
}

// Extract the client address from the HTTP headers, accounting for known
// reverse proxies.
func (s *DoHListener) extractClientAddress(r *http.Request) net.IP {
	client, _, _ := net.SplitHostPort(r.RemoteAddr)
	clientIP := net.ParseIP(client)

	// TODO: Prefer RFC 7239 Forwarded once https://github.com/golang/go/issues/30963
	//       is resolved and provides a safe parser.
	//
	// A request may carry more than one X-Forwarded-For header line; some
	// reverse proxies append a new line instead of extending the existing
	// one. Per RFC 7230 these are equivalent to a single comma-separated
	// value in receive order, so flatten them all. Header.Get would only
	// see the first (potentially attacker-supplied) line.
	xForwardedFor := strings.Join(r.Header.Values("X-Forwarded-For"), ", ")

	// Simple case: No proxy or empty X-Forwarded-For.
	if s.opt.HTTPProxyNet == nil || xForwardedFor == "" {
		return clientIP
	}

	// If our client is a reverse proxy then use the last entry in
	// X-Forwarded-For, i.e. the value the trusted proxy itself appended.
	// Locate it by the final comma rather than splitting the whole header:
	// an attacker behind a permissive proxy can pad the (client-controlled)
	// prefix arbitrarily, so splitting it would allocate over attacker input
	// and an overall length cap would discard the trusted last entry,
	// misattributing the request to the proxy's own address.
	last := xForwardedFor
	if i := strings.LastIndex(xForwardedFor, ","); i >= 0 {
		last = xForwardedFor[i+1:]
	}
	if clientIP != nil && s.opt.HTTPProxyNet.Contains(clientIP) {
		if ip := parseForwardedFor(strings.TrimSpace(last)); ip != nil {
			// Ignore XFF when the client is local to the proxy.
			if !ip.IsLoopback() {
				return ip
			}
		}
	}

	// TODO: Decide whether to go deeper into the XFF chain (eg. two reverse proxies).
	//       We have to be careful if we do, because then we're trusting an XFF that
	//       may have been provided externally.

	return clientIP
}

// Parse an address in X-Forwarded-For. Some proxies add the port of the client
// or, for link-local addresses, the zone.
func parseForwardedFor(s string) net.IP {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		addrPort, err := netip.ParseAddrPort(s)
		if err != nil {
			return nil
		}
		addr = addrPort.Addr()
	}
	return addr.AsSlice()
}

func (s *DoHListener) parseAndRespond(b []byte, w http.ResponseWriter, r *http.Request) {
	s.metrics.query.Add(1)

	// The client address and TLS name are filled in below, once the headers
	// have been parsed. The listener half is known here, so records logged
	// before then still identify the listener and the query.
	ci := ClientInfo{
		Listener:     s.id,
		DoHPath:      r.URL.Path,
		Protocol:     "doh",
		ListenerAddr: s.addr,
	}

	q, err := unpackMsg(b, maxQuerySize)
	if err != nil {
		s.metrics.err.Add("unpack", 1)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := validateQuery(q); err != nil {
		s.metrics.err.Add("invalidquery", 1)
		logger(s.id, q, ci).Warn("dropping invalid query", "error", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Over HTTP/3 a request can arrive in QUIC 0-RTT data, which is replayable.
	// Only QUERY and NOTIFY are safe to act on there (RFC 9250 4.5); anything
	// else changes state and must not be replayable, so ask the client to retry
	// once the handshake is done (RFC 8470). r.TLS reports an incomplete
	// handshake only for early data; on the TCP transport it is always complete.
	if r.TLS != nil && !r.TLS.HandshakeComplete && !isReplayableOpcode(q.Opcode) {
		s.metrics.err.Add("tooearly", 1)
		logger(s.id, q, ci).Warn("rejecting non-replayable opcode received as 0-RTT", "opcode", dns.OpcodeToString[q.Opcode])
		http.Error(w, "opcode not allowed in early data", http.StatusTooEarly)
		return
	}
	// Extract the remote host address from the HTTP headers.
	clientIP := s.extractClientAddress(r)
	if clientIP == nil {
		s.metrics.err.Add("remoteaddr", 1)
		http.Error(w, "Invalid RemoteAddr", http.StatusBadRequest)
		return
	}
	ci.SourceIP = clientIP
	if r.TLS != nil {
		ci.TLSServerName = r.TLS.ServerName
	}
	log := logger(s.id, q, ci)
	log.Debug("received query")

	a := new(dns.Msg)
	if isAllowed(s.opt.AllowedNet, ci.SourceIP) {
		log.Debug("forwarding query to resolver", "resolver", s.r.String())
		a, err = s.r.Resolve(q, ci)
		if err != nil {
			log.Warn("failed to resolve", "error", err)
			a = new(dns.Msg)
			a.SetRcode(q, dns.RcodeServerFailure)
		}
	} else {
		log.Debug("refusing client ip")
		a.SetRcode(q, dns.RcodeRefused)
	}

	// A nil response from the resolvers means "drop", return blank response
	if a == nil {
		s.metrics.drop.Add(1)
		w.WriteHeader(http.StatusForbidden)
		return
	}

	// Name servers must compress responses (RFC 1123 6.1.2.4)
	a.Compress = true
	stripEDNS0(q, a)

	// Pad the packet according to rfc8467 and rfc7830
	padAnswer(q, a, dns.MaxMsgSize)

	s.metrics.response.Add(rCode(a), 1)
	out, bufPtr, err := packToPool(a)
	if err != nil {
		s.metrics.err.Add("pack", 1)
		log.Warn("failed to encode response", "error", err)
		if out, bufPtr, err = packServfail(q, true); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("content-type", "application/dns-message")
	_, err = w.Write(out)
	putPackBufAfterWrite(bufPtr, err)
}
