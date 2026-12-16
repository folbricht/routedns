package rdns

import (
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A dropped query (nil response, nil error) must be passed through
// without dereferencing the response.
func TestPrefetchDroppedQuery(t *testing.T) {
	r := NewPrefetch("test-prefetch", NewDropResolver("test-drop"), PrefetchOptions{})

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	a, err := r.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Nil(t, a)
}

func TestPrefetchPassthrough(t *testing.T) {
	r := NewPrefetch("test-prefetch", &TestResolver{}, PrefetchOptions{})

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	a, err := r.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.NotNil(t, a)
}

func TestPrefetchThreshold(t *testing.T) {
	respond := func(rcode int, ttl uint32, truncated bool) *TestResolver {
		return &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := responseWithCode(q, rcode)
			a.Truncated = truncated
			a.Answer = []dns.RR{testTTLRecord(ttl)}
			return a, nil
		}}
	}
	noRecords := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		return responseWithCode(q, dns.RcodeSuccess), nil
	}}

	tests := map[string]struct {
		upstream *TestResolver
		queries  int
		prefetch bool
	}{
		"threshold":       {respond(dns.RcodeSuccess, 60, false), 3, true},
		"below threshold": {respond(dns.RcodeSuccess, 60, false), 2, false},
		"low ttl":         {respond(dns.RcodeSuccess, 1, false), 3, false},
		"nxdomain":        {respond(dns.RcodeNameError, 60, false), 3, false},
		"truncated":       {respond(dns.RcodeSuccess, 60, true), 3, false},
		"no records":      {noRecords, 3, false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			r := NewPrefetch("test-prefetch", test.upstream, PrefetchOptions{PrefetchThreshold: 3})
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			other := new(dns.Msg)
			other.SetQuestion("example.com.", dns.TypeAAAA)
			for range test.queries {
				_, err := r.Resolve(q, ClientInfo{})
				require.NoError(t, err)
			}
			_, err := r.Resolve(other, ClientInfo{})
			require.NoError(t, err)

			prefetchQ, ttl := r.queryCache.Get(lruKeyFromQuery(q).string())
			if test.prefetch {
				require.Equal(t, q.Question, prefetchQ.Question)
				require.InDelta(t, 60, ttl.Seconds(), 5)
			} else {
				require.Nil(t, prefetchQ)
			}
			prefetchQ, _ = r.queryCache.Get(lruKeyFromQuery(other).string())
			require.Nil(t, prefetchQ)
		})
	}
}

func TestPrefetchRefresh(t *testing.T) {
	respond := func(modify func(a *dns.Msg)) func(*dns.Msg, ClientInfo) (*dns.Msg, error) {
		return func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			a.Answer = []dns.RR{testTTLRecord(60)}
			modify(a)
			return a, nil
		}
	}
	tests := map[string]struct {
		upstream func(*dns.Msg, ClientInfo) (*dns.Msg, error)
		ttl      time.Duration // 0 if it's no longer prefetched after that
	}{
		"success":   {respond(func(a *dns.Msg) { a.Answer[0].Header().Ttl = 30 }), 30 * time.Second},
		"low ttl":   {respond(func(a *dns.Msg) { a.Answer[0].Header().Ttl = 1 }), 0},
		"nxdomain":  {respond(func(a *dns.Msg) { a.Rcode = dns.RcodeNameError }), 0},
		"truncated": {respond(func(a *dns.Msg) { a.Truncated = true }), 0},
		"failed":    {func(*dns.Msg, ClientInfo) (*dns.Msg, error) { return nil, errors.New("failed") }, 0},
		"dropped":   {func(*dns.Msg, ClientInfo) (*dns.Msg, error) { return nil, nil }, 0},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			upstream := &TestResolver{ResolveFunc: respond(func(a *dns.Msg) {})}
			r := NewPrefetch("test-prefetch", upstream, PrefetchOptions{PrefetchThreshold: 2})
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			key := lruKeyFromQuery(q).string()

			// Not requested often enough
			_, err := r.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			refreshed, _ := r.refresh(t.Context(), key)
			require.Nil(t, refreshed)
			require.Equal(t, 1, upstream.HitCount())

			_, err = r.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			upstream.ResolveFunc = test.upstream
			refreshed, ttl := r.refresh(t.Context(), key)
			require.Equal(t, 3, upstream.HitCount())
			require.Equal(t, test.ttl, ttl)
			require.Equal(t, test.ttl > 0, refreshed != nil)

			// No longer requested
			r.nameCache.Remove(key)
			refreshed, _ = r.refresh(t.Context(), key)
			require.Nil(t, refreshed)
			require.Equal(t, 3, upstream.HitCount())
		})
	}
}

func TestPrefetchQuery(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	require.Equal(t, q, prefetchQuery(q))

	q.SetEdns0(1232, true)
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART, Data: make([]byte, 400)}}
	expected := q.Copy()
	q.Answer = []dns.RR{testTTLRecord(60)}
	q.Ns = []dns.RR{testTTLRecord(60)}
	q.Extra = append(q.Extra, testTTLRecord(60))
	prefetchQ := prefetchQuery(q)
	require.Equal(t, expected.String(), prefetchQ.String())
	require.NotSame(t, q.IsEdns0(), prefetchQ.IsEdns0())

	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART, Data: make([]byte, 600)}}
	require.Nil(t, prefetchQuery(q))
}

func TestExpirationCacheShards(t *testing.T) {
	old := runtime.GOMAXPROCS(4)
	t.Cleanup(func() {
		runtime.GOMAXPROCS(old)
	})

	require.Equal(t, uint(4), expirationCacheShards(0))
	require.Equal(t, uint(4), expirationCacheShards(100))
	require.Equal(t, uint(0), expirationCacheShards(1))

	runtime.GOMAXPROCS(1)
	require.Equal(t, uint(0), expirationCacheShards(100))
}
