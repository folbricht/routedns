package rdns

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A query without a client IP (internal DNSSEC/prefetch lookups, anonymous
// ODoH) must not crash a CIDR client-blocklist that contains an IPv6 prefix.
// See: nil SourceIP previously panicked in the IPv6 trie.
func TestClientBlocklistNilSourceIP(t *testing.T) {
	loader := NewStaticLoader([]string{
		"127.0.0.0/24",
		"2a03:2880:f101:83::0/64",
	})
	db, err := NewCidrDB("testlist", loader)
	require.NoError(t, err)

	r := &TestResolver{}
	b, err := NewClientBlocklist("test-cb", r, ClientBlocklistOptions{BlocklistDB: db})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	// ClientInfo{} has a nil SourceIP. This must pass through to the
	// inner resolver instead of panicking.
	a, err := b.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.NotNil(t, a)
	require.Equal(t, 1, r.HitCount())
}

// A query carrying a blocked client IP is still refused (normal behavior
// unchanged by the nil guard).
func TestClientBlocklistMatch(t *testing.T) {
	loader := NewStaticLoader([]string{
		"192.168.0.0/16",
		"2a03:2880:f101:83::0/64",
	})
	db, err := NewCidrDB("testlist", loader)
	require.NoError(t, err)

	r := &TestResolver{}
	b, err := NewClientBlocklist("test-cb", r, ClientBlocklistOptions{BlocklistDB: db})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	// Blocked client -> REFUSED, inner resolver not called.
	a, err := b.Resolve(q, ClientInfo{SourceIP: net.ParseIP("192.168.1.1")})
	require.NoError(t, err)
	require.Equal(t, dns.RcodeRefused, a.Rcode)
	require.Equal(t, 0, r.HitCount())

	// Allowed client -> passed through.
	a, err = b.Resolve(q, ClientInfo{SourceIP: net.ParseIP("10.0.0.1")})
	require.NoError(t, err)
	require.NotNil(t, a)
	require.Equal(t, 1, r.HitCount())
}

// With use-ecs, the last ECS option is the one that counts. A client could have sent its own
// ahead of the one added by a forwarder.
func TestClientBlocklistECS(t *testing.T) {
	db, err := NewCidrDB("testlist", NewStaticLoader([]string{"192.168.0.0/16"}))
	require.NoError(t, err)

	const blocked, allowed = "192.168.1.1", "10.0.0.1"
	tests := map[string]struct {
		clientIP string
		ecs      []string
		useECS   bool
		refused  bool
	}{
		"blocked option":                  {allowed, []string{blocked}, true, true},
		"allowed option":                  {blocked, []string{allowed}, true, false},
		"allowed option, blocked by last": {allowed, []string{allowed, blocked}, true, true},
		"blocked option, allowed by last": {allowed, []string{blocked, allowed}, true, false},
		"no option":                       {blocked, nil, true, true},
		"use-ecs disabled":                {allowed, []string{blocked}, false, false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			b, err := NewClientBlocklist("test-cb", &TestResolver{}, ClientBlocklistOptions{
				BlocklistDB: db,
				UseECS:      test.useECS,
			})
			require.NoError(t, err)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			q.SetEdns0(1232, false)
			for _, ip := range test.ecs {
				q.IsEdns0().Option = append(q.IsEdns0().Option, ecsOption(1, ip, 32))
			}
			a, err := b.Resolve(q, ClientInfo{SourceIP: net.ParseIP(test.clientIP)})
			require.NoError(t, err)
			require.Equal(t, test.refused, a.Rcode == dns.RcodeRefused)
		})
	}
}

// Concurrent queries while the refresh loop swaps and closes the
// database. Run with -race to verify the matching is synchronized
// with the swap.
func TestClientBlocklistConcurrentRefresh(t *testing.T) {
	loader := NewStaticLoader([]string{"192.168.0.0/16"})
	db, err := NewCidrDB("testlist", loader)
	require.NoError(t, err)

	b, err := NewClientBlocklist("test-cb", &TestResolver{}, ClientBlocklistOptions{
		BlocklistDB:      db,
		BlocklistRefresh: time.Millisecond,
	})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				_, err := b.Resolve(q, ClientInfo{SourceIP: net.ParseIP("192.168.1.1")})
				require.NoError(t, err)
				_, err = b.Resolve(q, ClientInfo{SourceIP: net.ParseIP("10.0.0.1")})
				require.NoError(t, err)
			}
		}()
	}
	wg.Wait()
}
