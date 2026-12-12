package rdns

import (
	"errors"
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

	// With both broken, queries fail but the last resolver stays active
	r2.SetFail(true)
	_, err := g.Resolve(q, ci)
	require.Error(t, err)
	require.Equal(t, failovers+1, g.metrics.failover.Value())
	require.Equal(t, int64(1), g.metrics.available.Value())

	// And is used as soon as it works again
	r2.SetFail(false)
	_, err = g.Resolve(q, ci)
	require.NoError(t, err)
}

// A query is sent to each resolver once, even if the first ones are active again by the time
// the others have failed.
func TestRandomResetAfter(t *testing.T) {
	for _, resetAfter := range []time.Duration{-time.Second, 0, time.Second, time.Minute} {
		t.Run(resetAfter.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				timeout := func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					time.Sleep(2 * time.Second)
					return nil, errors.New("timeout")
				}
				var resolvers []Resolver
				for range 3 {
					resolvers = append(resolvers, &TestResolver{ResolveFunc: timeout})
				}
				g := NewRandom("test-random", RandomOptions{ResetAfter: resetAfter}, resolvers...)
				q := new(dns.Msg)
				q.SetQuestion("test.com.", dns.TypeA)
				_, err := g.Resolve(q, ClientInfo{})
				require.Error(t, err)
				for _, r := range resolvers {
					require.Equal(t, 1, r.(*TestResolver).HitCount())
				}

				// All of them are active again after the time
				time.Sleep(resetAfter + time.Second)
				require.EqualValues(t, 3, g.metrics.available.Value())
			})
		})
	}
}
