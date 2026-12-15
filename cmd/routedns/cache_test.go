package main

import (
	"fmt"
	"testing"

	rdns "github.com/folbricht/routedns"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// The size can be set in the group or in the backend.
func TestCacheSize(t *testing.T) {
	for name, g := range map[string]group{
		"group":            {CacheSize: 1},
		"group, backend":   {CacheSize: 1, Backend: &cacheBackend{Type: "memory"}},
		"backend":          {Backend: &cacheBackend{Type: "memory", Size: 1}},
		"backend override": {CacheSize: 100, Backend: &cacheBackend{Type: "memory", Size: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			upstream := &countingResolver{name: "upstream"}
			resolvers := map[string]rdns.Resolver{"upstream": upstream}
			g.Type, g.Resolvers = "cache", []string{"upstream"}
			require.NoError(t, instantiateGroup("cache-size", g, resolvers))
			for i := range 20 {
				q := new(dns.Msg)
				q.SetQuestion(fmt.Sprintf("%d.example.com.", i%10), dns.TypeA)
				_, err := resolvers["cache-size"].Resolve(q, rdns.ClientInfo{})
				require.NoError(t, err)
			}
			require.EqualValues(t, 20, upstream.hits.Load())
		})
	}
}
