package rdns

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// waitForGoroutines polls runtime.NumGoroutine until it drops to at most
// the target or the deadline expires. require.Eventually cannot be used
// here because it evaluates the condition in a separate goroutine, which
// itself inflates the count.
func waitForGoroutines(t *testing.T, target int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= target {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.LessOrEqual(t, runtime.NumGoroutine(), target, "probe goroutines did not terminate")
}

// TestFastestTCPNoGoroutineLeak verifies that probe goroutines always
// terminate and close their sockets even when the caller stops reading
// after the first result (wait-all=false). Previously the unbuffered
// result channel caused N-1 goroutines per query to block forever on
// send, leaking goroutines and any successfully-dialed sockets.
func TestFastestTCPNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()

	// Local TCP listener that accepts every probe so all goroutines
	// reach the channel-send path with an open socket.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	var accepted, closed int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(&accepted, 1)
			go func() {
				defer c.Close()
				// Read returns once the peer closes the connection.
				var buf [1]byte
				c.Read(buf[:])
				atomic.AddInt32(&closed, 1)
			}()
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	// Upstream resolver returns several A records pointing at the listener.
	const numRecords = 8
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			for i := 0; i < numRecords; i++ {
				a.Answer = append(a.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
					A:   net.ParseIP("127.0.0.1"),
				})
			}
			return a, nil
		},
	}

	r := NewFastestTCP("test-fastest", upstream, FastestTCPOptions{Port: port})

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	a, err := r.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Len(t, a.Answer, numRecords)

	// Every accepted probe connection must be closed by the probe side.
	require.Eventually(t, func() bool {
		return atomic.LoadInt32(&accepted) > 0 &&
			atomic.LoadInt32(&closed) == atomic.LoadInt32(&accepted)
	}, 2*time.Second, 10*time.Millisecond, "probe sockets were not closed")

	// Stop the accept loop, then verify all goroutines spawned during the
	// test have exited.
	ln.Close()
	waitForGoroutines(t, before, 2*time.Second)
}

// Only the first fastestTCPMaxProbes records in a response are probed, the rest
// is returned without.
func TestFastestTCPProbeCap(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer ln.Close()

	const numRecords = fastestTCPMaxProbes + 20
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			for i := 0; i < numRecords; i++ {
				a.Answer = append(a.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
					A:   net.ParseIP("127.0.0.1"),
				})
			}
			return a, nil
		},
	}

	port := ln.Addr().(*net.TCPAddr).Port
	r := NewFastestTCP("test-fastest", upstream, FastestTCPOptions{Port: port, WaitAll: true, SuccessTTLMin: 60})

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	a, err := r.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Len(t, a.Answer, numRecords)

	// All probes are done, the connections are waiting to be accepted
	require.NoError(t, ln.SetDeadline(time.Now().Add(100*time.Millisecond)))
	var probes int
	for {
		c, err := ln.Accept()
		if err != nil {
			break
		}
		c.Close()
		probes++
	}
	require.Equal(t, fastestTCPMaxProbes, probes)

	// The TTL is only updated in records that were probed
	for i, rr := range a.Answer {
		require.Equal(t, i < fastestTCPMaxProbes, rr.Header().Ttl == 60)
	}
}

// Responses are returned without probing if there are too many probes already
func TestFastestTCPMaxActiveProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg).SetReply(q)
			for i := range 32 {
				a.Answer = append(a.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET},
					A:   net.IPv4(192, 0, 2, byte(i)),
				})
			}
			return a, nil
		}}
		var probes atomic.Int64
		r := NewFastestTCP("test-fastest", upstream, FastestTCPOptions{})
		r.dial = func(ctx context.Context, _, _ string) (net.Conn, error) { // hosts that don't reply
			probes.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		for range 2 { // the limit applies again after the first probes are done
			probes.Store(0)
			for range 100 {
				go r.Resolve(q, ClientInfo{})
			}
			time.Sleep(time.Second)
			require.Equal(t, int64(fastestTCPMaxActiveProbes), probes.Load())

			start := time.Now()
			a, err := r.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Len(t, a.Answer, 32)
			require.Zero(t, time.Since(start))
			time.Sleep(10 * time.Second)
		}
	})
}

// A dropped query (nil response, nil error) must be passed through
// without dereferencing the response.
func TestFastestTCPDroppedQuery(t *testing.T) {
	r := NewFastestTCP("test-ftcp", NewDropResolver("test-drop"), FastestTCPOptions{})

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	a, err := r.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Nil(t, a)
}

func TestFastestTCPOrder(t *testing.T) {
	const (
		cname = "example.com. 10 IN CNAME a.example.com."
		ip1   = "a.example.com. 10 IN A 192.0.2.1"
		ip2   = "a.example.com. 10 IN A 192.0.2.2"
		ip3   = "a.example.com. 10 IN A 192.0.2.3"
		ip6a  = "a.example.com. 10 IN AAAA 2001:db8::1"
		ip6b  = "a.example.com. 10 IN AAAA 2001:db8::2"
	)
	type probe struct {
		after time.Duration
		err   error
	}
	const ms = time.Millisecond
	refused := errors.New("connection refused")

	tests := map[string]struct {
		opt    FastestTCPOptions
		qtype  uint16
		answer []string
		probes map[string]probe // Expected ones
		order  []int            // Indexes of the records in the answer, nil if it's not modified
		time   time.Duration
	}{
		"fastest first": {
			qtype:  dns.TypeA,
			answer: []string{cname, ip1, ip2, ip3},
			probes: map[string]probe{"192.0.2.1:443": {after: 30 * ms}, "192.0.2.2:443": {after: 20 * ms}, "192.0.2.3:443": {after: 10 * ms}},
			order:  []int{0, 3, 1, 2},
			time:   10 * ms,
		},
		"fastest already first": {
			qtype:  dns.TypeA,
			answer: []string{cname, ip1, ip2},
			probes: map[string]probe{"192.0.2.1:443": {after: 10 * ms}, "192.0.2.2:443": {after: 20 * ms}},
			order:  []int{0, 1, 2},
			time:   10 * ms,
		},
		"wait for all": {
			opt:    FastestTCPOptions{WaitAll: true},
			qtype:  dns.TypeA,
			answer: []string{cname, ip1, ip2, ip3},
			probes: map[string]probe{"192.0.2.1:443": {after: 30 * ms}, "192.0.2.2:443": {after: 20 * ms}, "192.0.2.3:443": {after: 10 * ms}},
			order:  []int{0, 3, 2, 1},
			time:   30 * ms,
		},
		"ipv6, other port": {
			opt:    FastestTCPOptions{Port: 80},
			qtype:  dns.TypeAAAA,
			answer: []string{ip6a, ip6b},
			probes: map[string]probe{"[2001:db8::1]:80": {after: 20 * ms}, "[2001:db8::2]:80": {after: 10 * ms}},
			order:  []int{1, 0},
			time:   10 * ms,
		},
		"fastest fails": {
			qtype:  dns.TypeA,
			answer: []string{ip1, ip2},
			probes: map[string]probe{"192.0.2.1:443": {after: 10 * ms, err: refused}, "192.0.2.2:443": {after: 20 * ms}},
			time:   10 * ms,
		},
		"slower one fails": {
			qtype:  dns.TypeA,
			answer: []string{ip1, ip2},
			probes: map[string]probe{"192.0.2.1:443": {after: 20 * ms, err: refused}, "192.0.2.2:443": {after: 10 * ms}},
			order:  []int{1, 0},
			time:   10 * ms,
		},
		"wait for all, one fails": {
			opt:    FastestTCPOptions{WaitAll: true},
			qtype:  dns.TypeA,
			answer: []string{ip1, ip2},
			probes: map[string]probe{"192.0.2.1:443": {after: 20 * ms, err: refused}, "192.0.2.2:443": {after: 10 * ms}},
			time:   20 * ms,
		},
		"no response": {
			qtype:  dns.TypeA,
			answer: []string{ip1, ip2},
			probes: map[string]probe{"192.0.2.1:443": {after: time.Hour}, "192.0.2.2:443": {after: time.Hour}},
			time:   2 * time.Second,
		},
		"wait for all, one doesn't respond": {
			opt:    FastestTCPOptions{WaitAll: true},
			qtype:  dns.TypeA,
			answer: []string{ip1, ip2},
			probes: map[string]probe{"192.0.2.1:443": {after: time.Hour}, "192.0.2.2:443": {after: 10 * ms}},
			time:   2 * time.Second,
		},
		"one address": {
			qtype:  dns.TypeA,
			answer: []string{cname, ip1},
		},
		"not a query for addresses": {
			qtype:  dns.TypeHTTPS,
			answer: []string{ip1, ip2},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				upstream := &TestResolver{
					ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
						a := new(dns.Msg)
						a.SetReply(q)
						for _, s := range test.answer {
							rr, err := dns.NewRR(s)
							require.NoError(t, err)
							a.Answer = append(a.Answer, rr)
						}
						return a, nil
					},
				}
				test.opt.SuccessTTLMin = 60
				r := NewFastestTCP("test-fastest", upstream, test.opt)
				var probes atomic.Int32
				r.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
					probes.Add(1)
					p, ok := test.probes[address]
					if !ok {
						return nil, errors.New("unexpected address " + address)
					}
					select {
					case <-time.After(p.after):
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					c, _ := net.Pipe()
					return c, p.err
				}

				q := new(dns.Msg)
				q.SetQuestion("example.com.", test.qtype)
				start := time.Now()
				a, err := r.Resolve(q, ClientInfo{})
				require.NoError(t, err)
				require.Equal(t, test.time, time.Since(start))
				require.EqualValues(t, len(test.probes), probes.Load())

				// The minimum TTL only applies to addresses, and only if they were probed successfully
				var expected []dns.RR
				for i := range test.answer {
					ttl := uint32(10)
					if test.order != nil {
						i = test.order[i]
						ttl = 60
					}
					rr, err := dns.NewRR(test.answer[i])
					require.NoError(t, err)
					if rr.Header().Rrtype == test.qtype {
						rr.Header().Ttl = ttl
					}
					expected = append(expected, rr)
				}
				require.Equal(t, expected, a.Answer)
			})
		})
	}
}
