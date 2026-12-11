package rdns

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Queries without a client IP (internal DNSSEC/prefetch lookups, ODoH) are never blocked.
func TestClientBlocklistMatch(t *testing.T) {
	db, err := NewCidrDB("testlist", NewStaticLoader([]string{
		"192.168.0.0/16",
		"2a03:2880:f101:83::0/64",
	}))
	require.NoError(t, err)

	tests := []struct {
		ip       string // No client IP if empty
		inverted bool
		blocked  bool
	}{
		{"192.168.1.1", false, true},
		{"2a03:2880:f101:83::1", false, true},
		{"10.0.0.1", false, false},
		{"", false, false},
		{"192.168.1.1", true, false},
		{"2a03:2880:f101:83::1", true, false},
		{"10.0.0.1", true, true},
		{"", true, false},
	}
	for _, test := range tests {
		for _, withResolver := range []bool{false, true} {
			r, blocklistResolver := new(TestResolver), new(TestResolver)
			opt := ClientBlocklistOptions{BlocklistDB: db, Inverted: test.inverted}
			if withResolver {
				opt.BlocklistResolver = blocklistResolver
			}
			b, err := NewClientBlocklist("test-cb", r, opt)
			require.NoError(t, err)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			a, err := b.Resolve(q, ClientInfo{SourceIP: net.ParseIP(test.ip)})
			require.NoError(t, err)

			var hits, blocklistHits int
			switch {
			case !test.blocked:
				hits = 1
			case withResolver:
				blocklistHits = 1
			default:
				require.Equal(t, dns.RcodeRefused, a.Rcode)
			}
			require.Equal(t, hits, r.HitCount(), "%+v", test)
			require.Equal(t, blocklistHits, blocklistResolver.HitCount(), "%+v", test)
		}
	}
}

// With use-ecs, the last ECS option is the one that counts. A client could have sent its own
// ahead of the one added by a forwarder.
func TestClientBlocklistECS(t *testing.T) {
	db, err := NewCidrDB("testlist", NewStaticLoader([]string{"192.168.0.0/16", "0.0.0.0"}))
	require.NoError(t, err)

	const blocked, allowed, noAddress = "192.168.1.1", "10.0.0.1", "0.0.0.0"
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
		"no address, blocked client":      {blocked, []string{noAddress}, true, true},
		"no address, allowed client":      {allowed, []string{noAddress}, true, false},
		"no address in last option":       {allowed, []string{blocked, noAddress}, true, false},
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
				mask := uint8(32)
				if ip == noAddress {
					mask = 0
				}
				q.IsEdns0().Option = append(q.IsEdns0().Option, ecsOption(1, ip, mask))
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
