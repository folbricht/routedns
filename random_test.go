package rdns

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestRandom(t *testing.T) {
	var ci ClientInfo
	r1 := new(TestResolver)
	r2 := new(TestResolver)

	g := NewRandom("test-random", RandomOptions{ResetAfter: time.Hour}, r1, r2)
	failovers := g.metrics.failover.Value()
	q := new(dns.Msg)
	q.SetQuestion("test.com.", dns.TypeA)

	// Successful queries are spread over both resolvers and don't count as failovers
	for i := 0; i < 10; i++ {
		_, err := g.Resolve(q, ci)
		require.NoError(t, err)
	}
	require.Equal(t, 10, r1.HitCount()+r2.HitCount())
	require.Equal(t, failovers, g.metrics.failover.Value())
	require.Equal(t, int64(2), g.metrics.available.Value())

	// Break the first resolver. It gets deactivated on the first failure, which
	// is one failover, and every subsequent query goes to the second one. Send
	// enough queries to be sure the first one is picked.
	r1.SetFail(true)
	before := r2.HitCount()
	for i := 0; i < 100; i++ {
		_, err := g.Resolve(q, ci)
		require.NoError(t, err)
	}
	require.Equal(t, before+100, r2.HitCount())
	require.Equal(t, failovers+1, g.metrics.failover.Value())
	require.Equal(t, int64(1), g.metrics.available.Value())

	// With both broken queries fail, but the last one stays active
	r2.SetFail(true)
	before = r1.HitCount()
	_, err := g.Resolve(q, ci)
	require.Error(t, err)
	require.Equal(t, before, r1.HitCount())
	require.Equal(t, failovers+1, g.metrics.failover.Value())
	require.Equal(t, int64(1), g.metrics.available.Value())

	// And can be used as soon as it works again
	r2.SetFail(false)
	_, err = g.Resolve(q, ci)
	require.NoError(t, err)
}

// Queries that are refused are sent to the other resolvers, once each.
func TestRandomRefused(t *testing.T) {
	refuse := func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		return responseWithCode(q, dns.RcodeRefused), nil
	}
	r1 := &TestResolver{ResolveFunc: refuse}
	r2 := &TestResolver{ResolveFunc: refuse}
	g := NewRandom("test-random", RandomOptions{ResetAfter: time.Hour}, r1, r2)
	q := new(dns.Msg)
	q.SetQuestion("test.com.", dns.TypeA)

	a, err := g.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, dns.RcodeRefused, a.Rcode)
	require.Equal(t, 1, r1.HitCount())
	require.Equal(t, 1, r2.HitCount())
	require.Len(t, g.resolvers, 2)
}

// Responses that count as a failure are an error for the group as well if there are no other
// resolvers, so a group in front of it can fail over.
func TestRandomAllFail(t *testing.T) {
	servfail := func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		return responseWithCode(q, dns.RcodeServerFailure), nil
	}
	r1 := &TestResolver{ResolveFunc: servfail}
	r2 := &TestResolver{ResolveFunc: servfail}
	g := NewRandom("test-random", RandomOptions{ResetAfter: time.Hour, ServfailError: true}, r1, r2)
	q := new(dns.Msg)
	q.SetQuestion("test.com.", dns.TypeA)
	for range 2 {
		_, err := g.Resolve(q, ClientInfo{})
		require.Error(t, err)
	}
	require.Equal(t, 3, r1.HitCount()+r2.HitCount())
}

// It's a failure if a query was refused only because the other resolver isn't working.
func TestRandomFailedAndRefused(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("test.com.", dns.TypeA)
	for range 20 { // In different order
		failing := &TestResolver{shouldFail: true}
		refusing := &TestResolver{
			ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
				return responseWithCode(q, dns.RcodeRefused), nil
			},
		}
		g := NewRandom("test-random", RandomOptions{ResetAfter: time.Hour}, failing, refusing)
		_, err := g.Resolve(q, ClientInfo{})
		require.Error(t, err)
		require.Equal(t, 1, failing.HitCount())
		require.Equal(t, 1, refusing.HitCount())
	}
}

// Resolvers can be in a group more than once, to be picked more often.
func TestRandomReactivate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r1 := new(TestResolver)
		r2 := new(TestResolver)
		g := NewRandom("test-random", RandomOptions{ResetAfter: time.Minute}, r1, r1, r2)
		failovers := g.metrics.failover.Value()
		active := func() []Resolver {
			g.mu.RLock()
			defer g.mu.RUnlock()
			return slices.Clone(g.resolvers)
		}
		g.deactivate(r1)
		require.Equal(t, []Resolver{r2}, active())
		g.deactivate(r1) // Already is
		g.deactivate(r2) // The last one
		require.Equal(t, failovers+1, g.metrics.failover.Value())
		require.Equal(t, []Resolver{r2}, active())

		time.Sleep(time.Minute)
		synctest.Wait()
		require.ElementsMatch(t, []Resolver{r1, r1, r2}, active())
	})
}
