package rdns

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// The first route that matches is used.
func TestRouter(t *testing.T) {
	router := NewRouter("my-router")
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	_, err := router.Resolve(q, ClientInfo{})
	require.ErrorContains(t, err, "no route")

	var resolvers []*TestResolver
	for _, name := range []string{`\.test\.$`, `^example\.`, `^example\.com\.$`} {
		r := new(TestResolver)
		route, err := NewRoute(name, "", nil, nil, "", "", "", "", "", "", "", r)
		require.NoError(t, err)
		router.Add(route)
		resolvers = append(resolvers, r)
	}
	_, err = router.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, 0, resolvers[0].HitCount())
	require.Equal(t, 1, resolvers[1].HitCount())
	require.Equal(t, 0, resolvers[2].HitCount())

	// Failures don't make it use the next one
	resolvers[1].SetFail(true)
	_, err = router.Resolve(q, ClientInfo{})
	require.Error(t, err)
	require.Equal(t, 0, resolvers[2].HitCount())
}
