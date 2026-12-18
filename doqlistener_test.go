package rdns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	quic "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

// TestDoQListenerStartStop verifies that Stop() unblocks Start(). This guards
// two bugs: the value-receiver bug (where the listener bound in Start() was
// invisible to Stop()) and the Accept loop spinning on ErrServerClosed after
// the listener is closed. Either one leaves Start() running forever.
func TestDoQListenerStartStop(t *testing.T) {
	addr, err := getUDPLnAddress()
	require.NoError(t, err)

	tlsServerConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)

	s := NewQUICListener("test-doq", addr, DoQListenerOptions{TLSConfig: tlsServerConfig}, new(TestResolver))

	stopped := make(chan error, 1)
	go func() { stopped <- s.Start() }()

	// Once there's a response, the listener is accepting connections
	waitForListener(t, "udp", addr)
	requireRcode(t, dns.RcodeSuccess, newTestClient(t, "doq", addr, "testdata/ca.crt", "", ""))

	require.NoError(t, s.Stop())

	select {
	case err := <-stopped:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Start did not return after Stop; listener is spinning on Accept")
	}
}

// TestDoQListenerStopRaceDuringStart calls Stop() concurrently with Start()
// binding the socket (the scenario the netns supervisor creates). It must be
// race-free under -race (s.ln is written by Start and read by Stop) and Start()
// must return. No queries are sent, so TestResolver is not touched.
func TestDoQListenerStopRaceDuringStart(t *testing.T) {
	upstream := new(TestResolver)

	addr, err := getUDPLnAddress()
	require.NoError(t, err)

	tlsServerConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)

	s := NewQUICListener("test-doq", addr, DoQListenerOptions{TLSConfig: tlsServerConfig}, upstream)

	stopped := make(chan error, 1)
	go func() { stopped <- s.Start() }()

	// Hammer Stop() (racing Start's bind) and retry until Start returns; Stop
	// is a no-op until the listener is published.
	deadline := time.After(5 * time.Second)
	for {
		_ = s.Stop()
		select {
		case err := <-stopped:
			require.NoError(t, err)
			return
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			require.FailNow(t, "Start did not return while Stop was retried")
		}
	}
}

// TestDoQListener0RTTBlocksNonReplayableOpcode is the regression test for the
// RFC 9250 4.5 violation reported in #599: a DNS UPDATE sent as 0-RTT data was
// forwarded to the upstream resolver, putting a state-changing transaction on a
// replayable transport.
//
// The server here is silenced as soon as the client resumes, so the client can
// never see the handshake flight it would have to respond to and the server's
// handshake never completes. That is the shape of a replayed first flight: an
// attacker can resend captured 0-RTT packets but cannot produce the handshake
// that follows. Nothing non-replayable may reach the resolver.
//
// A QUERY is written on the same connection, right after the UPDATE, as a
// control. Its arrival proves the earlier UPDATE datagram was delivered too.
// Without that control the test would pass just as happily if the server had
// never seen anything at all.
func TestDoQListener0RTTBlocksNonReplayableOpcode(t *testing.T) {
	var queries, updates atomic.Int32
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			if q.Opcode == dns.OpcodeUpdate {
				updates.Add(1)
			} else {
				queries.Add(1)
			}
			a := new(dns.Msg)
			a.SetReply(q)
			return a, nil
		},
	}

	addr := startTestListener(t, "doq", ListenOptions{}, false, upstream)
	relay := newEarlyDataRelay(t, addr)
	tlsClientConfig := doqTestClientConfig(t)
	quicConfig := &quic.Config{Allow0RTT: true}

	// Warm-up connection: complete a handshake and collect a session ticket.
	warmup, err := quic.DialAddrEarly(context.Background(), relay.addr, tlsClientConfig, quicConfig)
	require.NoError(t, err)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	writeDoQQuery(t, warmup, q)
	require.Eventually(t, func() bool { return queries.Load() == 1 }, 5*time.Second, 20*time.Millisecond)
	warmup.CloseWithError(0, "")

	// Resume. Everything written now goes out as 0-RTT data.
	relay.armCutoff()
	resumed, err := quic.DialAddrEarly(context.Background(), relay.addr, tlsClientConfig, quicConfig)
	require.NoError(t, err)
	defer resumed.CloseWithError(0, "")

	update := new(dns.Msg)
	update.SetUpdate("replay.lab.")
	writeDoQQuery(t, resumed, update)
	writeDoQQuery(t, resumed, q)

	// The control must arrive, otherwise the rest of the test proves nothing.
	require.Eventually(t, func() bool { return queries.Load() == 2 }, 5*time.Second, 20*time.Millisecond,
		"0-RTT QUERY never reached the resolver; this test is inconclusive")

	require.Positive(t, relay.dropped.Load(), "cutoff never engaged; the client could still complete its handshake")

	// Give a late UPDATE every chance to show up before declaring it blocked.
	time.Sleep(250 * time.Millisecond)
	require.Zero(t, updates.Load(), "UPDATE received as 0-RTT was forwarded upstream")
}

// TestDoQListener0RTTAllowsNonReplayableOpcodeAfterHandshake covers the other
// half of the rule: an UPDATE in 0-RTT is held, not refused. A well-behaved
// client completes its handshake a moment later, and the transaction then
// proceeds normally.
func TestDoQListener0RTTAllowsNonReplayableOpcodeAfterHandshake(t *testing.T) {
	upstream := new(TestResolver)

	addr := startTestListener(t, "doq", ListenOptions{}, false, upstream)
	tlsClientConfig := doqTestClientConfig(t)
	quicConfig := &quic.Config{Allow0RTT: true}

	warmup, err := quic.DialAddrEarly(context.Background(), addr, tlsClientConfig, quicConfig)
	require.NoError(t, err)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	writeDoQQuery(t, warmup, q)
	require.Eventually(t, func() bool { return upstream.HitCount() == 1 }, 5*time.Second, 20*time.Millisecond)
	warmup.CloseWithError(0, "")

	resumed, err := quic.DialAddrEarly(context.Background(), addr, tlsClientConfig, quicConfig)
	require.NoError(t, err)
	defer resumed.CloseWithError(0, "")

	update := new(dns.Msg)
	update.SetUpdate("replay.lab.")
	writeDoQQuery(t, resumed, update)

	require.Eventually(t, func() bool { return upstream.HitCount() == 2 }, 5*time.Second, 20*time.Millisecond,
		"UPDATE was dropped instead of being held until the handshake completed")
}

func doqTestClientConfig(t *testing.T) *tls.Config {
	t.Helper()
	c := resumableTestTLSConfig(t)
	c.NextProtos = []string{"doq"}
	return c
}

// resumableTestTLSConfig returns a client config with a session cache, which is
// what makes 0-RTT resumption possible in these tests.
func resumableTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	c, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	c.ServerName = "localhost"
	c.ClientSessionCache = tls.NewLRUClientSessionCache(10)
	return c
}

// writeDoQQuery opens a stream and writes a length-prefixed DNS message. The
// stream is returned for a caller that wants to read the answer back; tests
// that only need to know the query arrived observe the upstream resolver
// instead, since a connection whose handshake never completes cannot be read
// from reliably.
func writeDoQQuery(t *testing.T, connection *quic.Conn, m *dns.Msg) *quic.Stream {
	t.Helper()
	stream, err := connection.OpenStreamSync(context.Background())
	require.NoError(t, err)
	p, err := m.Pack()
	require.NoError(t, err)
	out := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(out, uint16(len(p)))
	copy(out[2:], p)
	_, err = stream.Write(out)
	require.NoError(t, err)
	require.NoError(t, stream.Close())
	return stream
}

// An answer too large for the buffer the listener packs into comes back whole.
// The length prefix is built beside the packed message rather than around it,
// so a message that outgrows that buffer has to arrive with its prefix and its
// bytes still agreeing.
func TestDoQListenerLargeAnswer(t *testing.T) {
	const records = 20
	upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		for i := range records {
			a.Answer = append(a.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{strings.Repeat(string(rune('a'+i)), 255)},
			})
		}
		return a, nil
	}}

	addr := startTestListener(t, "doq", ListenOptions{}, false, upstream)
	connection, err := quic.DialAddr(context.Background(), addr, doqTestClientConfig(t), nil)
	require.NoError(t, err)
	defer connection.CloseWithError(0, "")

	q := new(dns.Msg)
	q.SetQuestion("large.example.com.", dns.TypeTXT)
	stream := writeDoQQuery(t, connection, q)

	require.NoError(t, stream.SetReadDeadline(time.Now().Add(5*time.Second)))
	var length [2]byte
	_, err = io.ReadFull(stream, length[:])
	require.NoError(t, err)
	n := binary.BigEndian.Uint16(length[:])
	require.Greater(t, int(n), 2048, "the answer has to outgrow the pooled buffer to test anything")

	body := make([]byte, n)
	_, err = io.ReadFull(stream, body)
	require.NoError(t, err)

	a := new(dns.Msg)
	require.NoError(t, a.Unpack(body))
	require.Len(t, a.Answer, records)
}

// Memory is only used for data that was received, not for what the length prefix says.
func TestDoQListenerIncompleteQuery(t *testing.T) {
	const streams = 100
	upstream := new(TestResolver)
	addr := startTestListener(t, "doq", ListenOptions{}, false, upstream)
	connection, err := quic.DialAddr(t.Context(), addr, doqTestClientConfig(t), nil)
	require.NoError(t, err)
	defer connection.CloseWithError(0, "")

	received := getVarInt("listener", "test-listener-doq", "stream")
	expected := received.Value() + streams
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var last *quic.Stream
	for range streams {
		last, err = connection.OpenStreamSync(t.Context())
		require.NoError(t, err)
		_, err = last.Write([]byte{0xff, 0xff, 0})
		require.NoError(t, err)
	}
	require.Eventually(t, func() bool { return received.Value() == expected }, time.Second, time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	runtime.ReadMemStats(&after)
	require.Less(t, int64(after.HeapAlloc)-int64(before.HeapAlloc), int64(streams*dns.MaxMsgSize/2))

	// The query is dropped if the rest doesn't follow
	require.NoError(t, last.Close())
	require.NoError(t, last.SetReadDeadline(time.Now().Add(5*time.Second)))
	b, err := io.ReadAll(last)
	require.NoError(t, err)
	require.Empty(t, b)
	require.Zero(t, upstream.HitCount())
}

// Streams are available again once the query on them is done, even if the client
// ends them later or never.
func TestDoQListenerFinishesStreams(t *testing.T) {
	const maxStreams = 100 // Default in quic-go
	addr := startTestListener(t, "doq", ListenOptions{}, false, new(TestResolver))
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	p, err := q.Pack()
	require.NoError(t, err)
	query := append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...)

	for name, finish := range map[string]func(*quic.Stream) error{
		"late end": (*quic.Stream).Close,
		"no end":   func(*quic.Stream) error { return nil },
		"more data": func(stream *quic.Stream) error {
			_, err := stream.Write(query)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			connection, err := quic.DialAddr(t.Context(), addr, doqTestClientConfig(t), nil)
			require.NoError(t, err)
			defer connection.CloseWithError(0, "")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			for range 2 * maxStreams {
				stream, err := connection.OpenStreamSync(ctx)
				require.NoError(t, err)
				_, err = stream.Write(query)
				require.NoError(t, err)
				_, err = io.ReadAll(stream)
				require.NoError(t, err)
				require.NoError(t, finish(stream))
			}
		})
	}
}

// Clients can't send more than a query on a stream before it's read.
func TestDoQListenerReceiveWindow(t *testing.T) {
	release := make(chan struct{})
	addr := startTestListener(t, "doq", ListenOptions{}, false, &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			<-release
			return q, nil
		},
	})
	defer close(release)
	connection, err := quic.DialAddr(t.Context(), addr, doqTestClientConfig(t), nil)
	require.NoError(t, err)
	defer connection.CloseWithError(0, "")
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	p, err := q.Pack()
	require.NoError(t, err)

	stream, err := connection.OpenStreamSync(t.Context())
	require.NoError(t, err)
	require.NoError(t, stream.SetWriteDeadline(time.Now().Add(200*time.Millisecond)))
	b := append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...)
	n, err := stream.Write(append(b, make([]byte, 1<<20)...))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Less(t, n, 2*quicStreamWindow)
}

// earlyDataRelay is a UDP proxy that can silence the server. Everything the
// client sends is always forwarded; once armed, nothing the server sends is
// delivered back. The client can then never see the server's handshake flight,
// so it never sends its Finished and the server's handshake never completes.
// Anything the server acts on in that state came from the replayable 0-RTT
// first flight.
//
// Silencing the server rather than the client is what makes this deterministic:
// no client datagram is ever dropped, so the 0-RTT queries and any
// retransmission of them reach the server regardless of when the cutoff engages.
type earlyDataRelay struct {
	addr     string
	conn     *net.UDPConn
	toServer *net.UDPConn
	client   atomic.Pointer[net.UDPAddr]
	armed    atomic.Bool
	dropped  atomic.Int32
}

func newEarlyDataRelay(t *testing.T, upstreamAddr string) *earlyDataRelay {
	t.Helper()
	upstream, err := net.ResolveUDPAddr("udp", upstreamAddr)
	require.NoError(t, err)
	toServer, err := net.DialUDP("udp", nil, upstream)
	require.NoError(t, err)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	require.NoError(t, err)
	r := &earlyDataRelay{addr: conn.LocalAddr().String(), conn: conn, toServer: toServer}
	t.Cleanup(func() { conn.Close(); toServer.Close() })
	go r.clientToServer()
	go r.serverToClient()
	return r
}

func (r *earlyDataRelay) armCutoff() { r.armed.Store(true) }

func (r *earlyDataRelay) clientToServer() {
	buf := make([]byte, 2048)
	for {
		n, addr, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		r.client.Store(addr)
		if _, err := r.toServer.Write(buf[:n]); err != nil {
			return
		}
	}
}

func (r *earlyDataRelay) serverToClient() {
	buf := make([]byte, 2048)
	for {
		n, err := r.toServer.Read(buf)
		if err != nil {
			return
		}
		if r.armed.Load() {
			r.dropped.Add(1)
			continue
		}
		if client := r.client.Load(); client != nil {
			_, _ = r.conn.WriteToUDP(buf[:n], client)
		}
	}
}

// A nil response means "drop". Every other listener already handles it; DoQ
// was added later and never picked the convention up, so it packed the nil
// message and brought the process down with it. A drop group behind a DoQ
// listener is a shipped configuration, see client-blocklist-drop.toml, which
// made this reachable by any client the operator had deliberately blocked.
func TestDoQListenerDropsNilResponse(t *testing.T) {
	var seen atomic.Int32
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			// The first query is dropped, the second answered, so the test can
			// tell "survived the drop" apart from "died quietly".
			if seen.Add(1) == 1 {
				return nil, nil
			}
			a := new(dns.Msg)
			a.SetReply(q)
			return a, nil
		},
	}

	addr := startTestListener(t, "doq", ListenOptions{}, false, upstream)
	conn, err := quic.DialAddr(context.Background(), addr, doqTestClientConfig(t), nil)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	// The dropped query gets a closed stream and no data.
	dropped := writeDoQQuery(t, conn, q)
	require.NoError(t, dropped.SetReadDeadline(time.Now().Add(5*time.Second)))
	n, err := dropped.Read(make([]byte, 1))
	require.Zero(t, n, "a dropped query must not be answered")
	require.Error(t, err)

	// The listener has to still be serving, which it cannot be if the drop
	// took the process down.
	answered := writeDoQQuery(t, conn, q)
	require.NoError(t, answered.SetReadDeadline(time.Now().Add(5*time.Second)))
	var length [2]byte
	_, err = io.ReadFull(answered, length[:])
	require.NoError(t, err, "the listener stopped serving after a dropped query")
	body := make([]byte, binary.BigEndian.Uint16(length[:]))
	_, err = io.ReadFull(answered, body)
	require.NoError(t, err)
	reply := new(dns.Msg)
	require.NoError(t, reply.Unpack(body))
	require.Equal(t, dns.RcodeSuccess, reply.Rcode)
}

// Clients can only open as many unidirectional streams as the protocol needs.
func TestQUICListenerUniStreams(t *testing.T) {
	serverConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)
	adminAddr, err := getUDPLnAddress()
	require.NoError(t, err)
	admin, err := NewAdminListener("test-admin-streams", adminAddr, AdminListenerOptions{TLSConfig: serverConfig, Transport: "quic"})
	require.NoError(t, err)
	go admin.Start()
	t.Cleanup(func() { admin.Stop() })
	waitForListener(t, "udp", adminAddr)

	tests := map[string]struct {
		addr, proto string
		limit       int
	}{
		"doq":   {startTestListener(t, "doq", ListenOptions{}, false, new(TestResolver)), "doq", 0},
		"doh":   {startTestListener(t, "doh-quic", ListenOptions{}, false, new(TestResolver)), "h3", http3MaxUniStreams},
		"admin": {adminAddr, "h3", http3MaxUniStreams},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			tlsConfig := doqTestClientConfig(t)
			tlsConfig.NextProtos = []string{test.proto}
			connection, err := quic.DialAddr(t.Context(), test.addr, tlsConfig, nil)
			require.NoError(t, err)
			defer connection.CloseWithError(0, "")
			for range test.limit {
				_, err := connection.OpenUniStream()
				require.NoError(t, err)
			}
			_, err = connection.OpenUniStream()
			require.ErrorAs(t, err, new(*quic.StreamLimitReachedError))
		})
	}
}

// Queries are only answered while the client uses an address in allowed-net.
func TestDoQListenerMigration(t *testing.T) {
	upstream := new(TestResolver)
	_, allowed, err := net.ParseCIDR("127.0.0.1/32")
	require.NoError(t, err)
	addr := startTestListener(t, "doq", ListenOptions{AllowedNet: []*net.IPNet{allowed}}, false, upstream)
	serverAddr, err := net.ResolveUDPAddr("udp", addr)
	require.NoError(t, err)

	newTransport := func(ip string) *quic.Transport {
		conn, err := net.ListenPacket("udp", ip+":0")
		require.NoError(t, err)
		tr := &quic.Transport{Conn: conn}
		t.Cleanup(func() { tr.Close(); conn.Close() })
		return tr
	}
	conn, err := newTransport("127.0.0.1").Dial(t.Context(), serverAddr, doqTestClientConfig(t), nil)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	ask := func() int {
		stream := writeDoQQuery(t, conn, q)
		require.NoError(t, stream.SetReadDeadline(time.Now().Add(5*time.Second)))
		b, err := io.ReadAll(stream)
		require.NoError(t, err)
		return len(b)
	}
	require.NotZero(t, ask())
	require.Equal(t, 1, upstream.HitCount())

	path, err := conn.AddPath(newTransport("127.0.0.2"))
	require.NoError(t, err)
	require.NoError(t, path.Probe(t.Context()))
	require.NoError(t, path.Switch())
	ask() // The server only changes the address after it received a packet from it
	hits := upstream.HitCount()
	require.Zero(t, ask())
	require.Equal(t, hits, upstream.HitCount())
}
