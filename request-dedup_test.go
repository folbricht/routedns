package rdns

import (
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestRequestDedup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var ci ClientInfo
		r := &TestResolver{
			ResolveFunc: func(*dns.Msg, ClientInfo) (*dns.Msg, error) {
				time.Sleep(time.Second)
				return nil, nil
			},
		}

		g := NewRequestDedup("test-dedup", r)
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)

		// Send a batch of queries
		var wg sync.WaitGroup
		for range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := g.Resolve(q, ci)
				require.NoError(t, err)
			}()
		}
		wg.Wait()

		// Only one request should have hit the resolver
		require.Equal(t, 1, r.HitCount())
	})
}

// Queries are only combined if they'd get the same answer.
func TestRequestDedupKey(t *testing.T) {
	query := func(modify func(q *dns.Msg)) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		modify(q)
		return q
	}
	ecs := func(family uint16, ip string, mask uint8) *dns.Msg {
		return query(func(q *dns.Msg) {
			q.SetEdns0(4096, false)
			q.IsEdns0().Option = []dns.EDNS0{
				&dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART},
				&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: family, SourceNetmask: mask, Address: net.ParseIP(ip)},
			}
		})
	}
	queries := []*dns.Msg{
		query(func(q *dns.Msg) {}),
		query(func(q *dns.Msg) { q.Question[0].Name = "example.org." }),
		query(func(q *dns.Msg) { q.Question[0].Qtype = dns.TypeAAAA }),
		query(func(q *dns.Msg) { q.Question[0].Qclass = dns.ClassCHAOS }),
		query(func(q *dns.Msg) { q.CheckingDisabled = true }),
		query(func(q *dns.Msg) { q.RecursionDesired = false }),
		query(func(q *dns.Msg) { q.SetEdns0(4096, true) }),
		ecs(1, "192.0.2.0", 24),
		ecs(1, "192.0.2.0", 25),
		ecs(1, "198.51.100.0", 24),
		ecs(2, "2001:db8::", 64),
		ecs(2, "2001:db8::", 65),
		ecs(2, "2001:db8:1::", 64),
		ecs(2, "2001:db8::1", 64),
	}

	synctest.Test(t, func(t *testing.T) {
		r := &TestResolver{
			ResolveFunc: func(q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
				time.Sleep(time.Second)
				return nil, nil
			},
		}
		g := NewRequestDedup("test-dedup", r)

		// Send all of them twice, at the same time
		var wg sync.WaitGroup
		for range 2 {
			for _, q := range queries {
				wg.Go(func() { g.Resolve(q, ClientInfo{}) })
			}
		}
		wg.Wait()
		require.Equal(t, len(queries), r.HitCount())

		// Never combined with others, not even the same ones
		update := query(func(q *dns.Msg) { q.Opcode = dns.OpcodeUpdate })
		twoQuestions := query(func(q *dns.Msg) { q.Question = append(q.Question, q.Question[0]) })
		hits := r.HitCount()
		for _, q := range []*dns.Msg{queries[0], update, update, twoQuestions, twoQuestions} {
			wg.Go(func() { g.Resolve(q, ClientInfo{}) })
		}
		wg.Wait()
		require.Equal(t, hits+5, r.HitCount())
	})
}

func TestRequestDedupRestoresIdAndQuestion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var ci ClientInfo
		r := &TestResolver{
			ResolveFunc: func(q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
				time.Sleep(time.Second)
				a := new(dns.Msg)
				a.SetReply(q)
				return a, nil
			},
		}
		g := NewRequestDedup("test-dedup", r)

		type result struct {
			a   *dns.Msg
			err error
		}
		c1, c2 := make(chan result, 1), make(chan result, 1)

		// Query 1: Id=100, mixed-case name
		q1 := new(dns.Msg)
		q1.SetQuestion("Example.COM.", dns.TypeA)
		q1.Id = 100
		go func() { a, err := g.Resolve(q1, ci); c1 <- result{a, err} }()
		synctest.Wait() // q1 is the leader, now blocked upstream

		// Query 2: Id=200, different case — must coalesce onto q1
		q2 := new(dns.Msg)
		q2.SetQuestion("example.com.", dns.TypeA)
		q2.Id = 200
		go func() { a, err := g.Resolve(q2, ci); c2 <- result{a, err} }()
		synctest.Wait() // q2 is parked on req.done

		// Only the leader hit upstream
		require.Equal(t, 1, r.HitCount())

		r1, r2 := <-c1, <-c2
		require.NoError(t, r1.err)
		require.NoError(t, r2.err)

		// Each caller gets its own transaction ID and Question section back
		require.Equal(t, uint16(100), r1.a.Id)
		require.Equal(t, "Example.COM.", r1.a.Question[0].Name)
		require.Equal(t, uint16(200), r2.a.Id)
		require.Equal(t, "example.com.", r2.a.Question[0].Name)
	})
}

func TestRequestDedupPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &TestResolver{
			ResolveFunc: func(*dns.Msg, ClientInfo) (*dns.Msg, error) {
				time.Sleep(time.Second)
				panic("failed")
			},
		}
		g := NewRequestDedup("test-dedup", r)
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)

		go func() {
			defer func() { recover() }() // like an HTTP server
			g.Resolve(q, ClientInfo{})
		}()
		synctest.Wait()

		// The second query waits for the first
		_, err := g.Resolve(q, ClientInfo{})
		require.Error(t, err)
		require.Equal(t, 1, r.HitCount())

		// Others are sent upstream again
		synctest.Wait()
		require.Panics(t, func() { g.Resolve(q, ClientInfo{}) })
	})
}
