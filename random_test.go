package rdns

import (
	"testing"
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

	// With both broken, the group runs out of resolvers and fails
	r2.SetFail(true)
	_, err := g.Resolve(q, ci)
	require.Error(t, err)
	require.Equal(t, failovers+2, g.metrics.failover.Value())
	require.Equal(t, int64(0), g.metrics.available.Value())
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
	require.Len(t, g.active, 2)
}

// If all of the resolvers failed, they're still used.
func TestRandomNoneActive(t *testing.T) {
	r1 := new(TestResolver)
	r2 := new(TestResolver)
	g := NewRandom("test-random", RandomOptions{ResetAfter: time.Hour}, r1, r2)
	q := new(dns.Msg)
	q.SetQuestion("test.com.", dns.TypeA)

	r1.SetFail(true)
	r2.SetFail(true)
	for i := range 2 {
		_, err := g.Resolve(q, ClientInfo{})
		require.Error(t, err)
		require.Empty(t, g.active)
		require.Equal(t, i+1, r1.HitCount())
		require.Equal(t, i+1, r2.HitCount())
	}

	r2.SetFail(false)
	for range 10 {
		_, err := g.Resolve(q, ClientInfo{})
		require.NoError(t, err)
	}
	require.Equal(t, 12, r2.HitCount())
}
