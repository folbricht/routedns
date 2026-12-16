package rdns

import (
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testDialer func(address string) (*dns.Conn, error)

func (d testDialer) Dial(address string) (*dns.Conn, error) {
	return d(address)
}

func TestPipelineQueryTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		df := func(address string) (*dns.Conn, error) {
			time.Sleep(2 * time.Second)
			return nil, errors.New("failed")
		}
		p := NewPipeline("test", "localhost:53", testDialer(df), time.Second, 0)
		defer func() { // Let the pipeline terminate
			close(p.requests)
			time.Sleep(2 * time.Second)
		}()

		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)

		// Send some queries to start the pipeline
		_, _ = p.Resolve(q.Copy())
		_, _ = p.Resolve(q.Copy())

		// Make sure we get a timeout error and it took the right amount to come back
		start := time.Now()
		_, err := p.Resolve(q.Copy())
		require.ErrorAs(t, err, &QueryTimeoutError{})
		require.Equal(t, time.Second, time.Since(start))
	})
}

// Queries whose responses never arrive must not accumulate in the in-flight map.
func TestPipelineInFlightCleanup(t *testing.T) {
	server, client := net.Pipe()
	go func() { // upstream that reads queries but never answers
		buf := make([]byte, 4096)
		for {
			if _, err := server.Read(buf); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { server.Close() })

	df := func(address string) (*dns.Conn, error) {
		return &dns.Conn{Conn: client}, nil
	}
	p := NewPipeline("test", "localhost:53", testDialer(df), 50*time.Millisecond, 0)

	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A query per caller, as every client makes one to pack into.
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			_, err := p.Resolve(q)
			require.Error(t, err)
		}()
	}
	wg.Wait()

	p.inFlight.mu.Lock()
	n := len(p.inFlight.requests)
	p.inFlight.mu.Unlock()
	require.Equal(t, 0, n, "in-flight map should be empty after all callers timed out")
}

// A response that echoes back a matching Question must be accepted.
func TestPipelineQuestionMatch(t *testing.T) {
	server, client := net.Pipe()
	go func() { // upstream that echoes the question and adds an answer
		conn := &dns.Conn{Conn: server}
		query, err := conn.ReadMsg()
		if err != nil {
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(query)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, 1),
		}}
		_ = conn.WriteMsg(resp)
	}()
	t.Cleanup(func() { server.Close() })

	df := func(address string) (*dns.Conn, error) {
		return &dns.Conn{Conn: client}, nil
	}
	p := NewPipeline("test", "localhost:53", testDialer(df), time.Second, 0)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	a, err := p.Resolve(q)
	require.NoError(t, err)
	require.Len(t, a.Answer, 1)
}

// A response that's too large only fails its own query, the connection stays open.
func TestPipelineLargeResponse(t *testing.T) {
	name := strings.Repeat("a.", 120)
	large := repeatRecord(t, name, dns.TypeA, "192.0.2.1", 4000)
	server, client := net.Pipe()
	t.Cleanup(func() { server.Close() })
	go func() {
		conn := &dns.Conn{Conn: server}
		for {
			query, err := conn.ReadMsg()
			if err != nil {
				return
			}
			if qName(query) == "small." {
				_ = conn.WriteMsg(new(dns.Msg).SetReply(query))
				continue
			}
			binary.BigEndian.PutUint16(large, query.Id)
			_, _ = conn.Write(large)
		}
	}()

	var dials atomic.Int32
	df := func(address string) (*dns.Conn, error) {
		dials.Add(1)
		return &dns.Conn{Conn: client}, nil
	}
	p := NewPipeline("test", "localhost:53", testDialer(df), time.Second, 0)

	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	_, err := p.Resolve(q)
	require.Equal(t, errMsgTooLarge, err)

	q = new(dns.Msg)
	q.SetQuestion("small.", dns.TypeA)
	_, err = p.Resolve(q)
	require.NoError(t, err)
	require.EqualValues(t, 1, dials.Load())
}

// A spoofed response with QDCOUNT=0 must be rejected even when the transaction
// ID matches, instead of silently bypassing the RFC 5452 9.1 / RFC 7858 3.3
// anti-spoofing question check.
func TestPipelineRejectEmptyQuestion(t *testing.T) {
	server, client := net.Pipe()
	go func() { // upstream that replies with a matching ID but no Question
		conn := &dns.Conn{Conn: server}
		query, err := conn.ReadMsg()
		if err != nil {
			return
		}
		resp := new(dns.Msg)
		resp.Id = query.Id // matching transaction ID, as a spoofer would brute-force
		resp.Response = true
		// Deliberately no Question section (QDCOUNT=0).
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, 1),
		}}
		_ = conn.WriteMsg(resp)
	}()
	t.Cleanup(func() { server.Close() })

	df := func(address string) (*dns.Conn, error) {
		return &dns.Conn{Conn: client}, nil
	}
	p := NewPipeline("test", "localhost:53", testDialer(df), time.Second, 0)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	_, err := p.Resolve(q)
	require.Error(t, err, "response with empty question section must be rejected")
}

// The idle timeout tears down a connection that has gone quiet, so the next
// query has to dial again. Without a configurable value this could only be
// exercised by waiting out the 10s default.
func TestPipelineIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &testUpstream{handler: func(conn, query int, q *dns.Msg) *dns.Msg { return nil }}
		p := NewPipeline("test", "localhost:53", testDialer(u.dial), time.Second, 3*time.Second)
		defer u.stop(p)

		for range 2 { // Both on the same connection
			_, err := p.Resolve(testResponseQuery())
			require.ErrorAs(t, err, &QueryTimeoutError{})
			require.EqualValues(t, 1, u.dials.Load())
		}

		time.Sleep(2 * time.Second)
		_, err := p.Resolve(testResponseQuery())
		require.ErrorAs(t, err, &QueryTimeoutError{})
		require.EqualValues(t, 2, u.dials.Load())
	})
}

// If the upstream stops reading, the connection is replaced after the idle timeout.
func TestPipelineWriteTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := &testUpstream{handler: func(conn, query int, q *dns.Msg) *dns.Msg { return q }}
		stalled, client := net.Pipe()
		defer stalled.Close()
		dial := func(addr string) (*dns.Conn, error) {
			if client != nil {
				conn := &dns.Conn{Conn: client}
				client = nil
				return conn, nil
			}
			return u.dial(addr)
		}
		p := NewPipeline("test", "localhost:53", testDialer(dial), time.Second, 3*time.Second)
		defer u.stop(p)

		_, err := p.Resolve(testResponseQuery())
		require.ErrorAs(t, err, &QueryTimeoutError{})
		time.Sleep(3 * time.Second)
		_, err = p.Resolve(testResponseQuery())
		require.NoError(t, err)
	})
}

// A zero idle timeout keeps the package default rather than expiring
// connections immediately.
func TestPipelineIdleTimeoutDefault(t *testing.T) {
	p := NewPipeline("test", "localhost:53", testDialer(func(string) (*dns.Conn, error) {
		return nil, errors.New("not dialed")
	}), 0, 0)
	require.Equal(t, defaultIdleTimeout, p.idle)
	require.Equal(t, defaultQueryTimeout, p.timeout)
}

// The queue sends a query out under an ID of its own choosing, since the IDs
// clients pick collide on a shared connection, and the answer has to come back
// under the one the client asked with. Two queries carrying the same ID are
// told apart and each gets its own answer.
func TestPipelineRestoresQueryID(t *testing.T) {
	server, client := net.Pipe()
	// Collected rather than sent over a channel: the upstream goroutine outlives
	// the assertions below, and a query arriving after them must not find a
	// closed channel or a full one.
	var mu sync.Mutex
	var upstreamIDs []uint16
	go func() { // upstream answering each query with the name it asked for
		conn := &dns.Conn{Conn: server}
		for {
			query, err := conn.ReadMsg()
			if err != nil {
				return
			}
			mu.Lock()
			upstreamIDs = append(upstreamIDs, query.Id)
			mu.Unlock()
			resp := new(dns.Msg)
			resp.SetReply(query)
			resp.Answer = []dns.RR{&dns.TXT{
				Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{query.Question[0].Name},
			}}
			_ = conn.WriteMsg(resp)
		}
	}()
	t.Cleanup(func() { server.Close() })

	df := func(address string) (*dns.Conn, error) {
		return &dns.Conn{Conn: client}, nil
	}
	p := NewPipeline("test", "localhost:53", testDialer(df), time.Second, 0)

	// Both queries carry the same ID, which is what a listener serving two
	// clients at once hands over.
	const sharedID = 0x1234
	type result struct {
		a   *dns.Msg
		err error
	}
	results := make(chan result, 2)
	for _, name := range []string{"one.example.com.", "two.example.com."} {
		go func() {
			q := new(dns.Msg)
			q.SetQuestion(name, dns.TypeTXT)
			q.Id = sharedID
			a, err := p.Resolve(q)
			results <- result{a, err}
		}()
	}

	for range 2 {
		got := <-results
		require.NoError(t, got.err)
		require.Equal(t, uint16(sharedID), got.a.Id, "the answer must carry the ID the client asked with")
		require.Len(t, got.a.Answer, 1)
		// The answer has to be the one for the question that was asked, not
		// the other query's, which is what the queue's own IDs are for.
		require.Equal(t, got.a.Question[0].Name, got.a.Answer[0].Header().Name)
	}

	// The IDs on the wire are the queue's, not the one both clients used.
	mu.Lock()
	defer mu.Unlock()
	var sawShared int
	for _, id := range upstreamIDs {
		if id == sharedID {
			sawShared++
		}
	}
	require.LessOrEqual(t, sawShared, 1, "both queries went out under the client's colliding ID")
}

// Queries that can't be sent fail by themselves, without closing the connection that's also
// used by other queries.
func TestPipelineInvalidQuery(t *testing.T) {
	// All of these can be received from a client
	invalidRecord := &dns.HTTPS{SVCB: dns.SVCB{
		Hdr:    dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET},
		Target: ".",
		Value:  []dns.SVCBKeyValue{&dns.SVCBAlpn{Alpn: []string{""}}},
	}}
	large := func(size int) dns.RR {
		return &dns.NULL{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeNULL, Class: dns.ClassINET}, Data: strings.Repeat("a", size)}
	}
	tests := map[string]struct {
		protocol string
		extra    []dns.RR
	}{
		"not encodable, udp":         {"udp", []dns.RR{invalidRecord}},
		"not encodable, tcp":         {"tcp", []dns.RR{invalidRecord}},
		"not encodable, dot":         {"dot", []dns.RR{invalidRecord}},
		"not encodable, dtls":        {"dtls", []dns.RR{invalidRecord}},
		"larger than datagram, udp":  {"udp", []dns.RR{large(65480)}},
		"larger than datagram, dtls": {"dtls", []dns.RR{large(65480)}},
		"larger than message, udp":   {"udp", []dns.RR{large(40000), large(40000)}},
		"larger than message, tcp":   {"tcp", []dns.RR{large(40000), large(40000)}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			// The upstream holds back the first response
			received, release := make(chan struct{}), make(chan struct{})
			addr := startTestListener(t, test.protocol, ListenOptions{}, false, &TestResolver{
				ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					close(received)
					<-release
					return nxdomain(q), nil
				},
			})
			c := newTestClient(t, test.protocol, addr, "testdata/ca.crt", "", "")
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			result := make(chan error, 1)
			go func() {
				_, err := c.Resolve(q, ClientInfo{})
				result <- err
			}()
			<-received

			invalid := q.Copy()
			invalid.Extra = test.extra
			_, err := c.Resolve(invalid, ClientInfo{})
			require.Error(t, err)
			require.NotErrorAs(t, err, &QueryTimeoutError{})

			close(release)
			require.NoError(t, <-result)
		})
	}
}

// Queries that can't be sent on the current connection are sent on a new one.
func TestPipelineReconnect(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			addr := startTestListener(t, network, ListenOptions{}, false, new(TestResolver))
			var dials atomic.Int32
			p := NewPipeline("test", addr, testDialer(func(address string) (*dns.Conn, error) {
				conn, err := GenericDNSClient{Net: network}.Dial(address)
				if err == nil && dials.Add(1) == 1 {
					conn.Conn = failingConn{conn.Conn}
					if network == "udp" {
						conn.Conn = packetConnWrapper{conn.Conn}
					}
				}
				return conn, err
			}), time.Second, 0)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			_, err := p.Resolve(q)
			require.NoError(t, err)
			require.EqualValues(t, 2, dials.Load())
		})
	}
}

// failingConn can't be written to.
type failingConn struct {
	net.Conn
}

func (c failingConn) Write([]byte) (int, error) { return 0, net.ErrWriteToConnected }

// testUpstream is an upstream for a pipeline. The handler gets the number of the connection and
// of the query on it, both starting with 1. There's no response if it returns nil.
type testUpstream struct {
	dials   atomic.Int32
	handler func(conn, query int, q *dns.Msg) *dns.Msg
}

// closeConnection can be returned by the handler of a testUpstream.
var closeConnection = new(dns.Msg)

func (u *testUpstream) dial(string) (*dns.Conn, error) {
	server, client := net.Pipe()
	i := int(u.dials.Add(1))
	go func() {
		defer server.Close()
		conn := &dns.Conn{Conn: server}
		for n := 1; ; n++ {
			q, err := conn.ReadMsg()
			if err != nil {
				return
			}
			a := u.handler(i, n, q)
			if a == closeConnection {
				return
			}
			if a != nil {
				_ = conn.WriteMsg(a)
			}
		}
	}()
	return &dns.Conn{Conn: client}, nil
}

// stop ends a pipeline once its connection was closed by the idle timeout.
func (u *testUpstream) stop(p *Pipeline) {
	time.Sleep(time.Minute)
	close(p.requests)
}

// Queries without a response when the connection closes are sent again, but only once.
func TestPipelineRetry(t *testing.T) {
	const queries = 5
	tests := map[string]struct {
		opcode int
		closed int // Number of connections that are closed
		dials  int
		failed bool
	}{
		"closed once":    {closed: 1, dials: 2},
		"closed twice":   {closed: 2, dials: 2, failed: true},
		"notify":         {opcode: dns.OpcodeNotify, closed: 1, dials: 2},
		"dynamic update": {opcode: dns.OpcodeUpdate, closed: 1, dials: 1, failed: true},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				u := &testUpstream{handler: func(conn, query int, q *dns.Msg) *dns.Msg {
					if conn > test.closed {
						return nxdomain(q)
					}
					if query == queries || conn > 1 { // With others not sent yet on the second
						return closeConnection
					}
					return nil
				}}
				p := NewPipeline("test", "localhost:53", testDialer(u.dial), 2*time.Second, 0)
				defer u.stop(p)

				start := time.Now()
				var wg sync.WaitGroup
				for i := range queries {
					wg.Go(func() {
						q := testResponseQuery()
						q.Opcode = test.opcode
						q.Id = uint16(i)
						a, err := p.Resolve(q)
						if test.failed {
							assert.Error(t, err)
							assert.Zero(t, time.Since(start))
							return
						}
						if assert.NoError(t, err) {
							assert.EqualValues(t, i, a.Id)
						}
					})
				}
				wg.Wait()
				require.EqualValues(t, test.dials, u.dials.Load())
			})
		})
	}
}

// If there can't be a new connection, all queries fail after the first attempt to open one.
func TestPipelineRetryConnectFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const queries = 5
		u := &testUpstream{handler: func(conn, query int, q *dns.Msg) *dns.Msg {
			if query == queries {
				return closeConnection
			}
			return nil
		}}
		refused := errors.New("refused")
		p := NewPipeline("test", "localhost:53", testDialer(func(address string) (*dns.Conn, error) {
			if u.dials.Load() > 0 {
				u.dials.Add(1)
				return nil, refused
			}
			return u.dial(address)
		}), 2*time.Second, 0)
		defer u.stop(p)

		var wg sync.WaitGroup
		for range queries {
			wg.Go(func() {
				_, err := p.Resolve(testResponseQuery())
				assert.ErrorIs(t, err, refused)
			})
		}
		wg.Wait()
		require.EqualValues(t, 2, u.dials.Load())
	})
}

// Queries that time out before there's a new connection aren't sent on it.
func TestPipelineRetryTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var received atomic.Int32
		u := &testUpstream{handler: func(conn, query int, q *dns.Msg) *dns.Msg {
			if conn == 1 {
				return closeConnection
			}
			received.Add(1)
			return nxdomain(q)
		}}
		p := NewPipeline("test", "localhost:53", testDialer(func(address string) (*dns.Conn, error) {
			if u.dials.Load() > 0 {
				time.Sleep(3 * time.Second)
			}
			return u.dial(address)
		}), 2*time.Second, 0)
		defer u.stop(p)

		start := time.Now()
		_, err := p.Resolve(testResponseQuery())
		require.ErrorAs(t, err, &QueryTimeoutError{})
		require.Equal(t, 2*time.Second, time.Since(start))

		time.Sleep(2 * time.Second)
		require.EqualValues(t, 2, u.dials.Load())
		require.Zero(t, received.Load())
		_, err = p.Resolve(testResponseQuery())
		require.NoError(t, err)
		require.EqualValues(t, 2, u.dials.Load())
	})
}
