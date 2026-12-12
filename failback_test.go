package rdns

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestFailBack(t *testing.T) {
	// Build 2 resolvers that count the number of invocations
	var ci ClientInfo
	r1 := new(TestResolver)
	r2 := new(TestResolver)

	g := NewFailBack("test-fb", FailBackOptions{ResetAfter: 100 * time.Millisecond}, r1, r2)
	q := new(dns.Msg)
	q.SetQuestion("test.com.", dns.TypeA)

	// Send the first couple of queries. The first resolver should be active and be used for both
	_, err := g.Resolve(q, ci)
	require.NoError(t, err)
	_, err = g.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 2, r1.HitCount())
	require.Equal(t, 0, r2.HitCount())

	// Set the 1st to failure
	r1.SetFail(true)

	// The next one should hit both stores (1st will fail, 2nd succeed)
	_, err = g.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 3, r1.HitCount())
	require.Equal(t, 1, r2.HitCount())

	// Fix the 1st resolver and wait for it to be active again
	r1.SetFail(false)
	require.Eventually(t, func() bool {
		_, active := g.current(0)
		return active == 0
	}, 5*time.Second, 10*time.Millisecond)

	_, err = g.Resolve(q, ci)
	require.NoError(t, err)
	_, err = g.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 5, r1.HitCount())
	require.Equal(t, 1, r2.HitCount())
}

func TestFailBackDrop(t *testing.T) {
	var ci ClientInfo
	r1 := NewDropResolver("test-drop")
	r2 := new(TestResolver)

	g := NewFailBack("test-fb", FailBackOptions{ResetAfter: time.Second}, r1, r2)
	q := new(dns.Msg)
	q.SetQuestion("test.com.", dns.TypeA)

	// The query should be dropped, so no failover
	_, err := g.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 0, r2.HitCount())
}

// Return SERVFAIL if all available resolvers return that
func TestFailBackSERVFAILAll(t *testing.T) {
	fail := func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		return servfail(q), nil
	}
	r1 := &TestResolver{ResolveFunc: fail}
	r2 := &TestResolver{ResolveFunc: fail}

	g := NewFailBack("test-fb", FailBackOptions{ResetAfter: time.Second, ServfailError: true}, r1, r2)
	q := new(dns.Msg)
	q.SetQuestion("test.com.", dns.TypeA)

	a, err := g.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, dns.RcodeServerFailure, a.Rcode)
	require.Equal(t, 1, r1.HitCount())
	require.Equal(t, 1, r2.HitCount())
}

// Make sure that the ServfailError option triggers a failover
func TestFailBackServfailOKOption(t *testing.T) {
	var ci ClientInfo
	opt := StaticResolverOptions{
		RCode: dns.RcodeServerFailure,
	}
	failResolver, err := NewStaticResolver("test-static", opt)
	require.NoError(t, err)
	goodResolver := new(TestResolver)

	// With ServfailError == false
	g1 := NewFailBack("test-fb", FailBackOptions{ResetAfter: time.Second}, failResolver, goodResolver)
	q := new(dns.Msg)
	q.SetQuestion("test.com.", dns.TypeA)

	a, err := g1.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, dns.RcodeServerFailure, a.Rcode)
	require.Equal(t, 0, goodResolver.HitCount())

	// With ServfailError == true
	g2 := NewFailBack("test-fb", FailBackOptions{ResetAfter: time.Second, ServfailError: true}, failResolver, goodResolver)

	a, err = g2.Resolve(q, ci)
	require.NoError(t, err)
	require.NotEqual(t, dns.RcodeServerFailure, a.Rcode)
	require.Equal(t, 1, goodResolver.HitCount())
}

// Without a time, failures only affect the same query.
func TestFailBackNoResetAfter(t *testing.T) {
	for _, resetAfter := range []time.Duration{-time.Second, 0} {
		t.Run(resetAfter.String(), func(t *testing.T) {
			r1, r2, r3 := new(TestResolver), new(TestResolver), new(TestResolver)
			r1.SetFail(true)
			r2.SetFail(true)
			g := NewFailBack("test-fb", FailBackOptions{ResetAfter: resetAfter}, r1, r2, r3)
			q := new(dns.Msg)
			q.SetQuestion("test.com.", dns.TypeA)
			for i := 1; i <= 10; i++ {
				_, err := g.Resolve(q, ClientInfo{})
				require.NoError(t, err)
				require.Equal(t, i, r1.HitCount())
				require.Equal(t, i, r2.HitCount())
				require.Equal(t, i, r3.HitCount())
			}
		})
	}
}
