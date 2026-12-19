package rdns

import (
	"expvar"
	"math"
	"math/rand"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Cache stores results received from its upstream resolver for
// up to TTL seconds in memory.
type Cache struct {
	CacheOptions
	id       string
	resolver Resolver
	metrics  *cacheMetrics
	backend  CacheBackend
}

type cacheMetrics struct {
	// Cache hit count.
	hit *expvar.Int
	// Cache miss count.
	miss *expvar.Int
	// Current cache entry count.
	entries *expvar.Int
}

var _ Resolver = &Cache{}

type CacheOptions struct {
	// Time period the cache garbage collection runs. Defaults to one minute if set to 0.
	//
	// Deprecated: Pass a configured cache backend instead.
	GCPeriod time.Duration

	// Max number of responses to keep in the cache. Defaults to 0 which means no limit. If
	// the limit is reached, the least-recently used entry is removed from the cache.
	//
	// Deprecated: Pass a configured cache backend instead.
	Capacity int

	// TTL to use for negative responses that do not have an SOA record, default 60
	NegativeTTL uint32

	// Define upper limits on cache TTLs based on RCODE, regardless of SOA. For example this
	// allows settings a limit on how long NXDOMAIN (code 3) responses can be kept in the cache.
	CacheRcodeMaxTTL map[int]uint32

	// Allows control over the order of answer RRs in cached responses. Default is to keep
	// the order if nil.
	ShuffleAnswerFunc AnswerShuffleFunc

	// If enabled, will return NXDOMAIN for every name query under another name that is
	// already cached as NXDOMAIN. For example, if example.com is in the cache with
	// NXDOMAIN, a query for www.example.com will also immediately return NXDOMAIN.
	// See RFC8020.
	HardenBelowNXDOMAIN bool

	// Query name that will trigger a cache flush. Disabled if empty.
	FlushQuery string

	// If a query is received for a record with less that PrefetchTrigger TTL left, the
	// cache will send another query to upstream. The goal is to automatically refresh
	// the record in the cache.
	PrefetchTrigger uint32

	// Only records with at least PrefetchEligible seconds TTL are eligible to be prefetched.
	PrefetchEligible uint32

	// Cache backend used to store records.
	Backend CacheBackend
}

// Queries with a larger OPT record are not cached. Leaves enough space for padding.
const maxCacheOPTSize = 1024

// cacheAge returns how long a record has been in the cache, in seconds, from
// the time it was stored. Both arguments are unix nanoseconds.
//
// A record timestamped ahead of now counts as brand new rather than wrapping
// into a huge age. That happens on a backwards clock step, and on a cache file
// or a shared Redis written by a machine whose clock runs ahead.
func cacheAge(now, stored int64) uint32 {
	if now <= stored {
		return 0
	}
	return uint32((now - stored) / int64(time.Second))
}

// ageCachedAnswer prepares a decoded cache entry to be served as the response
// to q: it restores the query's ID and the case of its question, then takes
// the time the entry spent in the cache off every record's TTL.
//
// It reports false if any record has aged out, in which case the answer is
// left partly adjusted and must not be served. Whether the entry is also
// dropped from the store is up to the caller: a backend that expires records
// itself has nothing to do.
func ageCachedAnswer(answer, q *dns.Msg, age uint32) bool {
	answer.Id = q.Id
	answer.Question = q.Question // restore the case used in the question

	// Go through all the answers, NS, and Extra and adjust the TTL. OPT
	// records have a TTL of 0 and are ignored.
	for _, rr := range [][]dns.RR{answer.Answer, answer.Ns, answer.Extra} {
		for _, a := range rr {
			if _, ok := a.(*dns.OPT); ok {
				continue
			}
			h := a.Header()
			if age >= h.Ttl {
				return false
			}
			h.Ttl -= age
		}
	}
	return true
}

type CacheBackend interface {
	// Store a response. The query and the message belong to the caller and may
	// be modified once Store returns, so a backend has to encode or copy what
	// it needs before then rather than holding on to them.
	//
	// Packing a message is not read-only: dns.Msg.Pack writes the extended
	// rcode into an OPT record in Extra, if there is one. A backend encodes
	// during Store, so the caller must not hand over a message whose records
	// another goroutine is reading at the same time.
	Store(query *dns.Msg, item *cacheAnswer)

	// Lookup a cached response
	Lookup(q *dns.Msg) (answer *dns.Msg, prefetchEligible bool, ok bool)

	// Return the number of items in the cache
	Size() int

	// Flush all records in the store
	Flush()

	Close() error
}

// NewCache returns a new instance of a Cache resolver.
func NewCache(id string, resolver Resolver, opt CacheOptions) *Cache {
	c := &Cache{
		CacheOptions: opt,
		id:           id,
		resolver:     resolver,
		metrics: &cacheMetrics{
			hit:     getVarInt("cache", id, "hit"),
			miss:    getVarInt("cache", id, "miss"),
			entries: getVarInt("cache", id, "entries"),
		},
	}
	if c.NegativeTTL == 0 {
		c.NegativeTTL = 60
	}
	if opt.Backend == nil {
		opt.Backend = NewMemoryBackend(MemoryBackendOptions{
			Capacity: opt.Capacity,
			GCPeriod: opt.GCPeriod,
		})
	}
	c.backend = opt.Backend

	// Regularly query the cache size and emit metrics
	go func() {
		for {
			time.Sleep(time.Minute)
			total := c.backend.Size()
			c.metrics.entries.Set(int64(total))
		}
	}()

	return c
}

// Resolve a DNS query by first checking an internal cache for existing
// results
func (r *Cache) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	// While multiple questions in one DNS message is part of the standard,
	// it's not actually supported by servers. If we do get one of those,
	// just pass it through and bypass caching. The same goes for anything that
	// isn't a query, like NOTIFY, since the cache doesn't tell them apart.
	if len(q.Question) > 1 || q.Opcode != dns.OpcodeQuery {
		return r.resolver.Resolve(q, ci)
	}

	// The options are part of the key, which takes too long if there are thousands.
	if edns0 := q.IsEdns0(); edns0 != nil && dns.Len(edns0) > maxCacheOPTSize {
		return r.resolver.Resolve(q, ci)
	}

	log := logger(r.id, q, ci)

	// Flush the cache if the magic query name is received and flushing is enabled.
	if r.FlushQuery != "" && strings.EqualFold(r.FlushQuery, q.Question[0].Name) {
		log.Info("flushing cache")
		r.backend.Flush()
		a := new(dns.Msg)
		return a.SetReply(q), nil
	}

	// Returned an answer from the cache if one exists
	a, prefetchEligible, ok := r.answerFromCache(q)
	if ok {
		log.Debug("cache-hit")
		r.metrics.hit.Add(1)

		// If prefetch is enabled and the TTL has fallen below the trigger time, send
		// a concurrent query upstream (to refresh the cached record)
		if prefetchEligible && r.CacheOptions.PrefetchTrigger > 0 {
			if min, ok := minTTL(a); ok && min < r.CacheOptions.PrefetchTrigger {
				prefetchQ := lowerCaseQuery(q).Copy()
				go func() {
					// Built here rather than captured: capturing the
					// caller's logger would move it to the heap on every
					// query, prefetching or not.
					logger(r.id, prefetchQ, ci).Debug("prefetching record")

					// Send the same query upstream
					prefetchA, err := r.resolver.Resolve(prefetchQ, ci)
					if err != nil || prefetchA == nil {
						return
					}

					// Don't cache truncated responses
					if prefetchA.Truncated {
						return
					}

					// If the prefetched record has a lower TTL than what we had already, there
					// is no point in storing it in the cache. This can happen when the upstream
					// resolver also uses caching.
					if prefetchAMin, ok := minTTL(prefetchA); !ok || prefetchAMin < min {
						return
					}

					// Put the upstream response into the cache and return it.
					r.storeInCache(prefetchQ, prefetchA)
				}()
			}
		}

		return a, nil
	}
	r.metrics.miss.Add(1)

	log.Debug("cache-miss, forwarding", "resolver", r.resolver.String())

	// Get a response from upstream. The query is keyed on again below to store
	// the answer, which is safe because a resolver may not modify what it is
	// given; see the Resolver interface. The response is used for all spellings
	// of the name, so it can't depend on the one in this query.
	a, err := r.resolver.Resolve(lowerCaseQuery(q), ci)
	if err != nil || a == nil {
		return nil, err
	}
	a.Question = q.Question

	// Don't cache truncated responses
	if a.Truncated {
		return a, nil
	}

	// Put the upstream response into the cache and return it. Backends encode
	// the message during Store and don't retain it, so the copy other elements
	// like the replacer would otherwise need isn't made here.
	r.storeInCache(q, a)
	return a, nil
}

func (r *Cache) String() string {
	return r.id
}

// Parent domains with more labels aren't looked up for HardenBelowNXDOMAIN. Names
// can have 127, and each lookup is a request if the cache is in Redis.
const maxHardenLabels = 10

// Returns an answer from the cache with its TTL updated or false in case of a cache-miss.
func (r *Cache) answerFromCache(q *dns.Msg) (*dns.Msg, bool, bool) {
	a, prefetchEligible, ok := r.backend.Lookup(q)
	if ok {
		if r.ShuffleAnswerFunc != nil {
			r.ShuffleAnswerFunc(a)
		}
		return a, prefetchEligible, true
	}

	// We couldn't find it in the cache, but a parent domain may already be with NXDOMAIN.
	// Return that instead if enabled.
	if r.HardenBelowNXDOMAIN {
		name := q.Question[0].Name
		newQ := q.Copy()
		labels := dns.CountLabel(name)
		for i, end := dns.NextLabel(name, 0); !end; i, end = dns.NextLabel(name, i) {
			labels--
			if labels > maxHardenLabels {
				continue
			}
			newQ.Question[0].Name = name[i:]
			if a, _, ok := r.backend.Lookup(newQ); ok {
				// With a CNAME in the answer, it's the target that doesn't exist. Without
				// a SOA it's not from the zone, but a blocklist for example, and only
				// about this name.
				if a.Rcode == dns.RcodeNameError && len(a.Answer) == 0 && hasSOA(a) {
					return nxdomain(q), false, true
				}
				break
			}
		}
	}

	return nil, false, false
}

func hasSOA(a *dns.Msg) bool {
	return slices.ContainsFunc(a.Ns, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeSOA })
}

func (r *Cache) storeInCache(query, answer *dns.Msg) {
	now := time.Now()

	// Prepare an item for the cache, without expiry for now
	item := &cacheAnswer{Msg: answer, Timestamp: now}

	// Find the lowest TTL in the response, this determines the expiry for the whole answer in the cache.
	min, ok := minTTL(answer)

	// Calculate expiry for the whole record. Negative answers may not have a SOA to use the TTL from.
	// FORMERR is about how a query was put together rather than what it asked for, so it isn't cached.
	switch answer.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError, dns.RcodeRefused, dns.RcodeNotImplemented:
		if ok {
			item.Expiry = now.Add(time.Duration(min) * time.Second)
			item.PrefetchEligible = min >= r.CacheOptions.PrefetchEligible
		} else {
			item.Expiry = now.Add(time.Duration(r.NegativeTTL) * time.Second)
		}
	case dns.RcodeServerFailure:
		// According to RFC2308, a SERVFAIL response must not be cached for longer than 5 minutes.
		if r.NegativeTTL < 300 {
			item.Expiry = now.Add(time.Duration(r.NegativeTTL) * time.Second)
		} else {
			item.Expiry = now.Add(300 * time.Second)
		}
	default:
		return
	}

	// Set the RCODE-based limit if one was configured
	if rcodeLimit, ok := r.CacheOptions.CacheRcodeMaxTTL[answer.Rcode]; ok {
		limit := now.Add(time.Duration(rcodeLimit) * time.Second)
		if item.Expiry.After(limit) {
			item.Expiry = limit
		}
	}

	// Store it in the cache
	r.backend.Store(query, item)
}

// Find the lowest TTL in all resource records (except OPT).
func minTTL(answer *dns.Msg) (uint32, bool) {
	var (
		min   uint32 = math.MaxUint32
		found bool
	)
	for _, rr := range [][]dns.RR{answer.Answer, answer.Ns, answer.Extra} {
		for _, a := range rr {
			if _, ok := a.(*dns.OPT); ok {
				continue
			}
			h := a.Header()
			if h.Ttl < min {
				min = h.Ttl
				found = true
			}
		}
	}
	return min, found
}

// Shuffles the order of answer A/AAAA RRs. Used to allow for some control
// over the records in the cache.
type AnswerShuffleFunc func(*dns.Msg)

// Randomly re-order the A/AAAA answer records.
func AnswerShuffleRandom(msg *dns.Msg) {
	if len(msg.Answer) < 2 {
		return
	}
	// idx holds the indexes of A and AAAA records in the answer
	idx := make([]int, 0, len(msg.Answer))
	for i, rr := range msg.Answer {
		if rr.Header().Rrtype == dns.TypeA || rr.Header().Rrtype == dns.TypeAAAA {
			idx = append(idx, i)
		}
	}
	rand.Shuffle(len(idx), func(i, j int) {
		msg.Answer[idx[i]], msg.Answer[idx[j]] = msg.Answer[idx[j]], msg.Answer[idx[i]]
	})
}

// Round-robin shuffling has to remember how far the answer to each question
// has been rotated: the cache hands out a copy of what it stored on every hit
// and never reorders the stored one, so the count cannot live in the answer.
//
// A shuffler belongs to the cache it was made for rather than to the process,
// so two caches rotate their answers independently, and it counts for at most
// maxShuffleKeys questions. Losing a count only restarts that question's
// rotation, which costs one client one repeated ordering, so there is nothing
// to be gained by choosing which one goes.
const maxShuffleKeys = 10000

type roundRobinShuffler struct {
	mu    sync.RWMutex
	reads map[lruKey]*uint64
}

// NewAnswerShuffleRoundRobin returns a shuffle function that moves the A and
// AAAA records of an answer one place further along each time it is called for
// the same question.
func NewAnswerShuffleRoundRobin() AnswerShuffleFunc {
	s := &roundRobinShuffler{reads: make(map[lruKey]*uint64)}
	return s.shuffle
}

func (s *roundRobinShuffler) shuffle(msg *dns.Msg) {
	if len(msg.Answer) < 2 {
		return
	}

	// Build a list of pointers to A/AAAA records in the message
	var aRecords []*dns.RR
	for i, rr := range msg.Answer {
		if rr.Header().Rrtype == dns.TypeA || rr.Header().Rrtype == dns.TypeAAAA {
			aRecords = append(aRecords, &msg.Answer[i])
		}
	}
	if len(aRecords) < 2 {
		return
	}

	// Rotate the A/AAAA records
	n := uint64(len(aRecords))
	shiftBy := s.next(lruKeyFromQuery(msg))%n + 1
	rotated := make([]dns.RR, n)
	for i, rr := range aRecords {
		rotated[(uint64(i)+shiftBy)%n] = *rr
	}
	for i, rr := range aRecords {
		*rr = rotated[i]
	}
}

// next returns how many times the answer to this question has been handed out
// before, counting this one. A question already being counted is the common
// case by far and only reads the map, so answers to different questions are
// shuffled at the same time rather than in turn.
func (s *roundRobinShuffler) next(key lruKey) uint64 {
	s.mu.RLock()
	count, ok := s.reads[key]
	s.mu.RUnlock()
	if ok {
		return atomic.AddUint64(count, 1)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if count, ok := s.reads[key]; ok { // another query got there first
		return atomic.AddUint64(count, 1)
	}
	if len(s.reads) >= maxShuffleKeys {
		// Make room for it. Every count is worth the same, so the one that goes
		// is whichever the map hands over first.
		for k := range s.reads {
			delete(s.reads, k)
			break
		}
	}
	s.reads[key] = new(uint64)
	return 0
}
