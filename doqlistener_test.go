package rdns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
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
	upstream := new(TestResolver)

	addr, err := getUDPLnAddress()
	require.NoError(t, err)

	tlsServerConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)

	s := NewQUICListener("test-doq", addr, DoQListenerOptions{TLSConfig: tlsServerConfig}, upstream)

	stopped := make(chan error, 1)
	go func() { stopped <- s.Start() }()

	// Give the listener a moment to bind and start accepting.
	time.Sleep(500 * time.Millisecond)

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

	addr := startTestDoQListener(t, upstream)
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
	time.Sleep(time.Second)
	require.Zero(t, updates.Load(), "UPDATE received as 0-RTT was forwarded upstream")
}

// TestDoQListener0RTTAllowsNonReplayableOpcodeAfterHandshake covers the other
// half of the rule: an UPDATE in 0-RTT is held, not refused. A well-behaved
// client completes its handshake a moment later, and the transaction then
// proceeds normally.
func TestDoQListener0RTTAllowsNonReplayableOpcodeAfterHandshake(t *testing.T) {
	upstream := new(TestResolver)

	addr := startTestDoQListener(t, upstream)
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

// startTestDoQListener brings up a DoQ listener on a free port and returns its
// address. It is stopped when the test ends.
func startTestDoQListener(t *testing.T, upstream Resolver) string {
	t.Helper()
	addr, err := getUDPLnAddress()
	require.NoError(t, err)

	tlsServerConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)

	s := NewQUICListener("test-doq", addr, DoQListenerOptions{TLSConfig: tlsServerConfig}, upstream)
	go func() { _ = s.Start() }()
	t.Cleanup(func() { s.Stop() })
	time.Sleep(500 * time.Millisecond)
	return addr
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

	addr := startTestDoQListener(t, upstream)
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

// Responses to queries with EDNS0 are padded.
func TestDoQListenerPadding(t *testing.T) {
	addr := startTestDoQListener(t, new(TestResolver))
	connection, err := quic.DialAddr(context.Background(), addr, doqTestClientConfig(t), nil)
	require.NoError(t, err)
	defer connection.CloseWithError(0, "")

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.SetEdns0(4096, false)
	stream := writeDoQQuery(t, connection, q)

	require.NoError(t, stream.SetReadDeadline(time.Now().Add(5*time.Second)))
	var length [2]byte
	_, err = io.ReadFull(stream, length[:])
	require.NoError(t, err)
	require.Equal(t, uint16(ResponsePaddingBlockSize), binary.BigEndian.Uint16(length[:]))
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

	addr := startTestDoQListener(t, upstream)
	conn, err := quic.DialAddr(context.Background(), addr, doqTestClientConfig(t), nil)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	// The dropped query gets a closed stream and no data.
	dropped, err := conn.OpenStreamSync(context.Background())
	require.NoError(t, err)
	writeDoQQueryToStream(t, dropped, q)
	require.NoError(t, dropped.SetReadDeadline(time.Now().Add(5*time.Second)))
	n, err := dropped.Read(make([]byte, 1))
	require.Zero(t, n, "a dropped query must not be answered")
	require.Error(t, err)

	// The listener has to still be serving, which it cannot be if the drop
	// took the process down.
	answered, err := conn.OpenStreamSync(context.Background())
	require.NoError(t, err)
	writeDoQQueryToStream(t, answered, q)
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

// writeDoQQueryToStream writes a length-prefixed DNS message to an existing
// stream, for tests that need to read the response back off it.
func writeDoQQueryToStream(t *testing.T, stream *quic.Stream, m *dns.Msg) {
	t.Helper()
	p, err := m.Pack()
	require.NoError(t, err)
	out := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(out, uint16(len(p)))
	copy(out[2:], p)
	_, err = stream.Write(out)
	require.NoError(t, err)
	require.NoError(t, stream.Close())
}
