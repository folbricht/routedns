package rdns

import (
	"context"
	"runtime"
	"sync/atomic"
	"time"

	expirationcache "github.com/0xERR0R/expiration-cache"
	"github.com/miekg/dns"
)

// Prefetch monitors queries and initiates queries for any that are requested
// frequently by the client. Requires a cache behind it to be meaningful.
type Prefetch struct {
	id         string
	resolver   Resolver
	options    PrefetchOptions
	nameCache  *expirationcache.ExpirationLRUCache[atomic.Uint64]
	queryCache *expirationcache.ExpirationLRUCache[dns.Msg]
}

var _ Resolver = &Prefetch{}

type PrefetchOptions struct {
	PrefetchWindow    time.Duration
	PrefetchThreshold uint64
	PrefetchCacheSize int
	PrefetchMaxItems  int
}

// Queries with a larger OPT record are not prefetched. Leaves enough space for padding.
const maxPrefetchOPTSize = 512

func NewPrefetch(id string, resolver Resolver, opt PrefetchOptions) *Prefetch {
	return newPrefetchWithShards(id, resolver, opt, 0)
}

// newPrefetchWithShards builds a Prefetch, allowing the cache shard count to be
// overridden. A shards value of 0 selects the default (GOMAXPROCS-based) sizing
// via expirationCacheShards; a non-zero value forces that count, which is used
// by benchmarks to compare sharded against unsharded caches.
func newPrefetchWithShards(id string, resolver Resolver, opt PrefetchOptions, shards uint) *Prefetch {
	if opt.PrefetchWindow == 0 {
		opt.PrefetchWindow = time.Hour
	}
	if opt.PrefetchThreshold == 0 {
		opt.PrefetchThreshold = 5
	}
	if opt.PrefetchCacheSize == 0 {
		opt.PrefetchCacheSize = opt.PrefetchMaxItems * 3
	}

	nameShards := shards
	queryShards := shards
	if shards == 0 {
		nameShards = expirationCacheShards(opt.PrefetchCacheSize)
		queryShards = expirationCacheShards(opt.PrefetchMaxItems)
	}

	r := &Prefetch{
		id:       id,
		resolver: resolver,
		options:  opt,
	}
	r.nameCache = expirationcache.NewCache[atomic.Uint64](context.Background(), expirationcache.Options{
		MaxSize: uint(opt.PrefetchCacheSize),
		Shards:  nameShards,
	})
	r.queryCache = expirationcache.NewCacheWithOnExpired(context.Background(), expirationcache.Options{
		MaxSize: uint(opt.PrefetchMaxItems),
		Shards:  queryShards,
	},
		r.refresh,
	)

	return r
}

func expirationCacheShards(maxSize int) uint {
	gomaxprocs := runtime.GOMAXPROCS(0)
	if gomaxprocs <= 1 || maxSize == 1 {
		return 0
	}
	return uint(gomaxprocs)
}

func (r *Prefetch) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	answer, err := r.resolver.Resolve(q, ci)
	if err != nil || answer == nil { // a nil response with no error means the query was dropped
		return answer, err
	}

	// Check the response can be used for prefetch, return if not
	if (answer.Rcode != dns.RcodeSuccess) || answer.Truncated {
		return answer, nil
	}
	min, ok := minTTL(answer)
	if !ok || min < 2 {
		return answer, nil
	}

	// Generate a key for both caches
	key := lruKeyFromQuery(q).string()

	// Update the hit-counter for this query
	var v *atomic.Uint64
	if v, _ = r.nameCache.Get(key); v == nil {
		v = new(atomic.Uint64)
	}
	v.Add(1)
	r.nameCache.Put(key, v, r.options.PrefetchWindow)

	// Add to the query cache if we reached the threshold
	if count := v.Load(); count >= r.options.PrefetchThreshold {
		if prefetchQ := prefetchQuery(q); prefetchQ != nil {
			ttl := time.Duration(time.Duration(min) * time.Second)
			r.queryCache.Put(key, prefetchQ, ttl)
		}
	}
	return answer, err
}

// prefetchQuery returns a copy of the query with just the parts that have an effect on
// the response, since it's kept for some time and queries can be large. Returns nil if
// the OPT record is still too large.
func prefetchQuery(q *dns.Msg) *dns.Msg {
	prefetchQ := &dns.Msg{MsgHdr: q.MsgHdr, Question: []dns.Question{q.Question[0]}}
	if edns0 := q.IsEdns0(); edns0 != nil {
		if dns.Len(edns0) > maxPrefetchOPTSize {
			return nil
		}
		prefetchQ.Extra = []dns.RR{dns.Copy(edns0)}
	}
	return prefetchQ
}

// refresh is called for queries whose response has expired. It sends them again if they're
// still requested frequently. Returns the query and the TTL of the response, or nil if it
// should no longer be prefetched.
func (r *Prefetch) refresh(_ context.Context, key string) (*dns.Msg, time.Duration) {
	// Check if the query is still eligible for prefetch by looking it up in the nameCache
	v, _ := r.nameCache.Get(key)
	if v == nil || v.Load() < r.options.PrefetchThreshold {
		// No longer eligible for prefetch
		return nil, 0
	}

	// Grab the query from the query cache
	q, _ := r.queryCache.Get(key)
	if q == nil {
		return nil, 0
	}
	ci := ClientInfo{Listener: "prefetch"}
	logger(r.id, q, ci).Debug("prefetching")

	// Send the query again, the response should be cached by the resolver.
	// A nil response with no error means the query was dropped.
	answer, err := r.resolver.Resolve(q, ci)
	if err != nil || answer == nil {
		return nil, 0
	}

	// Check the response can be used for prefetch
	if (answer.Rcode != dns.RcodeSuccess) || answer.Truncated {
		return nil, 0
	}
	min, ok := minTTL(answer)
	if !ok || min < 2 {
		return nil, 0
	}
	return q, time.Duration(min) * time.Second
}

func (r *Prefetch) String() string {
	return r.id
}
