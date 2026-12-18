package rdns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"expvar"
	"io"
	"net"
	"sync"
	"time"

	"log/slog"

	"github.com/miekg/dns"
	quic "github.com/quic-go/quic-go"
)

// Amount of data that clients can send on a stream or a connection of a QUIC
// listener before it's read. It can take up 200 times the memory if it arrives in
// small pieces. A stream can hold the largest query.
const (
	quicStreamWindow     = 2 + dns.MaxMsgSize
	quicConnectionWindow = 2 * quicStreamWindow
)

// DoQListener is a DNS listener/server for QUIC.
type DoQListener struct {
	id        string
	addr      string
	r         Resolver
	opt       DoQListenerOptions
	mu        sync.Mutex
	ln        *quic.EarlyListener
	transport *quic.Transport
	conn      *net.UDPConn
	log       *slog.Logger
	metrics   *doqListenerMetrics
}

var _ Listener = &DoQListener{}

// DoQListenerOptions contains options used by the QUIC server.
type DoQListenerOptions struct {
	ListenOptions

	TLSConfig *tls.Config
}

type doqListenerMetrics struct {
	listenerMetrics

	// Count of connections initiated.
	connection *expvar.Int
	// Count of streams seen in all connections.
	stream *expvar.Int
}

func newDoqListenerMetrics(id string) *doqListenerMetrics {
	return &doqListenerMetrics{
		listenerMetrics: listenerMetrics{
			query:    getVarInt("listener", id, "query"),
			response: getVarMap("listener", id, "response"),
			drop:     getVarInt("listener", id, "drop"),
			err:      getVarMap("listener", id, "error"),
		},
		connection: getVarInt("listener", id, "session"),
		stream:     getVarInt("listener", id, "stream"),
	}
}

// NewQUICListener returns an instance of a QUIC listener.
func NewQUICListener(id, addr string, opt DoQListenerOptions, resolver Resolver) *DoQListener {
	if opt.TLSConfig == nil {
		opt.TLSConfig = new(tls.Config)
	}
	opt.TLSConfig.NextProtos = []string{"doq"}
	l := &DoQListener{
		id:      id,
		addr:    addr,
		r:       resolver,
		opt:     opt,
		log:     Log.With("id", id, "protocol", "doq", "addr", addr),
		metrics: newDoqListenerMetrics(id),
	}
	return l
}

// Start the QUIC server.
func (s *DoQListener) Start() error {
	udpAddr, err := net.ResolveUDPAddr("udp", s.addr)
	if err != nil {
		return err
	}
	udpConn, err := ListenUDPInNetNS(context.Background(), s.opt.NetNS, "udp", udpAddr, s.opt.SocketOptions)
	if err != nil {
		return err
	}
	limiter := newConnLimiter(s.id, s.opt.ListenOptions)
	transport := newQUICTransport(udpConn, limiter)
	ln, err := transport.ListenEarly(s.opt.TLSConfig, &quic.Config{
		Allow0RTT:                      true,
		MaxIdleTimeout:                 5 * time.Minute,
		MaxIncomingUniStreams:          -1, // Not used in DoQ
		InitialStreamReceiveWindow:     quicStreamWindow,
		MaxStreamReceiveWindow:         quicStreamWindow,
		InitialConnectionReceiveWindow: quicConnectionWindow,
		MaxConnectionReceiveWindow:     quicConnectionWindow,
	})
	if err != nil {
		udpConn.Close()
		return err
	}
	// Publish the handles under the lock; Stop() runs on another goroutine
	// and reads them to tear the listener down.
	s.mu.Lock()
	s.conn = udpConn
	s.transport = transport
	s.ln = ln
	s.mu.Unlock()
	s.log.Info("starting listener")

	for {
		connection, err := ln.Accept(context.Background())
		if err != nil {
			// The listener was closed by Stop(); return cleanly so the
			// caller's Start() unblocks instead of spinning on Accept.
			if errors.Is(err, quic.ErrServerClosed) {
				return nil
			}
			s.log.Warn("failed to accept", "error", err)
			continue
		}
		s.log.Debug("started connection")
		go func() { s.handleConnection(connection, limiter) }()
	}
}

// Stop the server.
func (s *DoQListener) Stop() error {
	s.log.Info("stopping listener")
	s.mu.Lock()
	ln, transport, conn := s.ln, s.transport, s.conn
	s.mu.Unlock()
	if ln == nil {
		// Start() hasn't bound yet; nothing to stop. The supervisor retries
		// Stop() until Start() has published its handles.
		return nil
	}
	err := ln.Close()
	// quic-go's Transport.Close does not close a caller-supplied PacketConn,
	// so close both explicitly to avoid leaking the socket on each rebuild.
	transport.Close()
	conn.Close()
	return err
}

func (s *DoQListener) handleConnection(connection *quic.Conn, limiter *connLimiter) {
	tlsServerName := connection.ConnectionState().TLS.ServerName

	ci := ClientInfo{
		Listener:      s.id,
		TLSServerName: tlsServerName,
		Protocol:      "doq",
		ListenerAddr:  s.addr,
	}
	ci.SourceIP = quicClientIP(connection)
	// No query yet, so this logger carries only the connection context.
	log := logger(s.id, nil, ci)

	log.Debug("accepting incoming connection")
	limiter.addQUIC(connection, s.opt.TLSConfig, DOQExcessiveLoad)
	s.metrics.connection.Add(1)

	for {
		stream, err := connection.AcceptStream(context.Background())
		if err != nil {
			break
		}
		log.Debug("opening stream", "stream", stream.StreamID())
		go func() {
			s.handleStream(stream, connection, ci)
			log.Debug("closing stream", "stream", stream.StreamID())
		}()
	}
}

// quicClientIP returns the current address of a client. It can change while the
// connection is open.
func quicClientIP(connection *quic.Conn) net.IP {
	if addr, ok := connection.RemoteAddr().(*net.UDPAddr); ok {
		return addr.IP
	}
	return nil
}

func (s *DoQListener) handleStream(stream *quic.Stream, connection *quic.Conn, ci ClientInfo) {
	// DNS over QUIC uses one stream per query/response.
	defer finishStream(stream)

	// Until the query has been decoded there is nothing to name it by, so
	// the read and decode failures below are reported with the connection
	// context alone.
	log := logger(s.id, nil, ci)
	s.metrics.stream.Add(1)

	// The deadline covers the whole query read, including the length prefix.
	// Without it a client that opens a stream and sends nothing would pin
	// this goroutine for as long as it keeps the connection alive.
	_ = stream.SetReadDeadline(time.Now().Add(time.Second)) // TODO: configurable timeout

	// DoQ requires a length prefix, like TCP
	var length uint16
	if err := binary.Read(stream, binary.BigEndian, &length); err != nil {
		s.metrics.err.Add("read", 1)
		log.Warn("failed to read query", "error", err)
		stream.CancelRead(DOQRequestCancelled)
		return
	}

	// Read the raw query. The buffer grows with the data received, clients can
	// announce a large query and not send it.
	b, err := io.ReadAll(io.LimitReader(stream, int64(length)))
	if err == nil && len(b) < int(length) {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		s.metrics.err.Add("read", 1)
		log.Warn("failed to read query", "error", err)
		stream.CancelRead(DOQRequestCancelled)
		return
	}

	// The client could have moved to another address since it connected
	ci.SourceIP = quicClientIP(connection)
	if !isAllowed(s.opt.AllowedNet, ci.SourceIP) {
		log.Debug("refusing client ip", "client", ci.SourceIP)
		s.metrics.drop.Add(1)
		return
	}

	// Decode the query
	q, err := unpackMsg(b, maxQuerySize)
	if err != nil {
		s.metrics.err.Add("unpack", 1)
		log.Warn("failed to decode query", "error", err)
		return
	}
	log = logger(s.id, q, ci)
	if err := validateQuery(q); err != nil {
		s.metrics.err.Add("invalidquery", 1)
		log.Warn("dropping invalid query", "error", err)
		return
	}
	log.Debug("received query")
	s.metrics.query.Add(1)

	// Receiving a edns-tcp-keepalive EDNS(0) option is a fatal error according to the RFC
	edns0 := q.IsEdns0()
	if edns0 != nil {
		for _, opt := range edns0.Option {
			if opt.Option() == dns.EDNS0TCPKEEPALIVE {
				log.Warn("received edns-tcp-keepalive, aborting")
				s.metrics.err.Add("keepalive", 1)
				return
			}
		}
	}

	// RFC 9250 4.5: only QUERY and NOTIFY may be acted on in 0-RTT, since 0-RTT
	// data is replayable and everything else is state-changing. Hold the
	// transaction until the handshake completes rather than refusing it; that
	// keeps legitimate clients working while a replayed first flight, which can
	// never complete a handshake, never reaches the resolver at all. Once the
	// handshake is done the channel is closed, so this is a no-op for every
	// stream that did not arrive as early data.
	if !isReplayableOpcode(q.Opcode) {
		select {
		case <-connection.HandshakeComplete():
		case <-connection.Context().Done():
			s.metrics.err.Add("tooearly", 1)
			log.Warn("dropping non-replayable opcode, handshake did not complete", "opcode", dns.OpcodeToString[q.Opcode])
			return
		}
	}

	// Resolve the query using the next hop
	a, err := s.r.Resolve(q, ci)
	if err != nil {
		log.Warn("failed to resolve", "error", err)
		a = new(dns.Msg)
		a.SetRcode(q, dns.RcodeServerFailure)
	}

	// A nil response from the resolvers means "drop", close the stream without
	// answering. The deferred Close above ends the stream, which is all a DoQ
	// client sees. Without this the Pack below dereferences a nil message and
	// the panic, being in this per-stream goroutine, takes the process down.
	if a == nil {
		log.Debug("dropping query")
		s.metrics.drop.Add(1)
		return
	}

	// Name servers must compress responses (RFC 1123 6.1.2.4)
	a.Compress = true
	stripEDNS0(q, a)

	// Pad the response (RFC 9250 5.4)
	padAnswer(q, a, dns.MaxMsgSize)

	p, bufPtr, err := packToPool(a)
	if err == nil && len(p) > dns.MaxMsgSize { // Doesn't fit in the length prefix
		putPackBuf(bufPtr)
		err = errors.New("response too large")
	}
	if err != nil {
		log.Warn("failed to encode response", "error", err)
		s.metrics.err.Add("encode", 1)
		if p, bufPtr, err = packServfail(q, true); err != nil {
			return
		}
	}
	defer putPackBuf(bufPtr)

	// Add a length prefix. That goes in front of what was just packed, so it
	// needs a buffer of its own rather than room in the one holding the message.
	outPtr := packBufPool.Get().(*[]byte)
	out := binary.BigEndian.AppendUint16((*outPtr)[:0], uint16(len(p)))
	out = append(out, p...)
	adoptPackBuf(outPtr, out)

	// Send the response
	_ = stream.SetWriteDeadline(time.Now().Add(time.Second)) // TODO: configurable timeout
	_, err = stream.Write(out)
	putPackBufAfterWrite(outPtr, err)
	if err != nil {
		s.metrics.err.Add("send", 1)
		log.Warn("failed to send response", "error", err)
	}
	s.metrics.response.Add(rCode(a), 1)
}

// finishStream closes a stream in both directions. It counts against the limit of
// the client until the end of it was received, which can be later than the query.
// Only clients that don't end it are told to stop sending, others would see an
// error when they do.
func finishStream(stream *quic.Stream) {
	stream.Close()
	_ = stream.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 64)
	for {
		if _, err := stream.Read(b); err != nil {
			break
		}
	}
	stream.CancelRead(DOQNoError)
}

func (s *DoQListener) String() string {
	return s.id
}
