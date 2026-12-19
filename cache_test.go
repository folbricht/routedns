package rdns

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestCache(t *testing.T) {
	t.Parallel() // Has to wait for TTLs
	var ci ClientInfo
	q := new(dns.Msg)
	answerTTL := uint32(3600)
	r := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			a.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{
						Name:   q.Question[0].Name,
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    answerTTL,
					},
					A: net.IP{127, 0, 0, 1},
				},
			}
			return a, nil
		},
	}

	opt := CacheOptions{
		GCPeriod: time.Minute,
	}
	c := NewCache("test-cache", r, opt)

	// First query should be a cache-miss and be passed on to the upstream resolver
	q.SetQuestion("example.com.", dns.TypeA)
	a, err := c.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 1, r.HitCount())
	require.Equal(t, uint32(3600), a.Answer[0].Header().Ttl)

	time.Sleep(time.Second)

	// Second one should come from the cache and should have a lower TTL
	a, err = c.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 1, r.HitCount())
	require.True(t, a.Answer[0].Header().Ttl < answerTTL)

	// Capital chars in the query should be preserved when serving from the cache
	q.SetQuestion("Example.com.", dns.TypeA)
	a, err = c.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 1, r.HitCount())
	require.Equal(t, "Example.com.", a.Question[0].Name)

	// Different question should go through to upstream again, low TTL
	answerTTL = 1
	q.SetQuestion("example2.com.", dns.TypeA)
	a, err = c.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 2, r.HitCount())
	require.Equal(t, answerTTL, a.Answer[0].Header().Ttl)

	time.Sleep(time.Second)

	// TTL should have expired now, so this should be a cache-miss and be sent upstream
	q.SetQuestion("example2.com.", dns.TypeA)
	_, err = c.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 3, r.HitCount())

}

// A cache backend that keeps what's stored in it, and returns a fixed response.
type testCacheBackend struct {
	stored           []*cacheAnswer
	answer           *dns.Msg
	prefetchEligible bool
}

func (b *testCacheBackend) Store(_ *dns.Msg, item *cacheAnswer) {
	b.stored = append(b.stored, item)
}

func (b *testCacheBackend) Lookup(*dns.Msg) (*dns.Msg, bool, bool) {
	return b.answer, b.prefetchEligible, b.answer != nil
}

func (b *testCacheBackend) Size() int    { return len(b.stored) }
func (b *testCacheBackend) Flush()       {}
func (b *testCacheBackend) Close() error { return nil }

// Returns a record for a name with the given TTL.
func testTTLRecord(ttl uint32) dns.RR {
	return &dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   net.IP{127, 0, 0, 1},
	}
}

// How long responses are cached for.
func TestCacheTTL(t *testing.T) {
	const notCached = -1
	opt := CacheOptions{
		NegativeTTL:      30,
		PrefetchEligible: 20,
		CacheRcodeMaxTTL: map[int]uint32{dns.RcodeRefused: 10},
	}
	longNegative := CacheOptions{NegativeTTL: 3600}

	tests := map[string]struct {
		opt               CacheOptions
		rcode             int
		answer, ns, extra []uint32 // TTLs of the records
		ttl               int      // Expected, in seconds
		eligible          bool
	}{
		"one record":             {opt: opt, answer: []uint32{60}, ttl: 60, eligible: true},
		"lowest in answer":       {opt: opt, answer: []uint32{90, 60, 120}, ttl: 60, eligible: true},
		"lowest in ns":           {opt: opt, answer: []uint32{90}, ns: []uint32{60}, extra: []uint32{120}, ttl: 60, eligible: true},
		"lowest in extra":        {opt: opt, answer: []uint32{90}, ns: []uint32{120}, extra: []uint32{60}, ttl: 60, eligible: true},
		"prefetch-eligible":      {opt: opt, answer: []uint32{20}, ttl: 20, eligible: true},
		"not prefetch-eligible":  {opt: opt, answer: []uint32{19}, ttl: 19},
		"no records":             {opt: opt, ttl: 30},
		"no records, default":    {ttl: 60},
		"nxdomain":               {opt: opt, rcode: dns.RcodeNameError, ns: []uint32{60}, ttl: 60, eligible: true},
		"nxdomain, no records":   {opt: opt, rcode: dns.RcodeNameError, ttl: 30},
		"formerr":                {opt: opt, rcode: dns.RcodeFormatError, ttl: notCached},
		"notimp":                 {opt: opt, rcode: dns.RcodeNotImplemented, ttl: 30},
		"rcode limit":            {opt: opt, rcode: dns.RcodeRefused, ns: []uint32{60}, ttl: 10, eligible: true},
		"rcode limit, lower ttl": {opt: opt, rcode: dns.RcodeRefused, ns: []uint32{5}, ttl: 5},
		"servfail":               {opt: opt, rcode: dns.RcodeServerFailure, ns: []uint32{60}, ttl: 30},
		"servfail limit":         {opt: longNegative, rcode: dns.RcodeServerFailure, ttl: 300},
		"other rcode":            {opt: opt, rcode: dns.RcodeNotZone, answer: []uint32{60}, ttl: notCached},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			r := &TestResolver{
				ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					a := responseWithCode(q, test.rcode)
					for _, ttl := range test.answer {
						a.Answer = append(a.Answer, testTTLRecord(ttl))
					}
					for _, ttl := range test.ns {
						a.Ns = append(a.Ns, testTTLRecord(ttl))
					}
					for _, ttl := range test.extra {
						a.Extra = append(a.Extra, testTTLRecord(ttl))
					}
					a.SetEdns0(4096, false) // Doesn't have a TTL
					return a, nil
				},
			}
			backend := new(testCacheBackend)
			test.opt.Backend = backend
			c := NewCache("test-cache", r, test.opt)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			_, err := c.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			if test.ttl == notCached {
				require.Empty(t, backend.stored)
				return
			}
			require.Len(t, backend.stored, 1)
			item := backend.stored[0]
			require.Equal(t, time.Duration(test.ttl)*time.Second, item.Expiry.Sub(item.Timestamp))
			require.Equal(t, test.eligible, item.PrefetchEligible)
		})
	}
}

// Responses are removed from the cache once they're expired, even if their records aren't.
func TestCacheExpiry(t *testing.T) {
	backend := NewMemoryBackend(MemoryBackendOptions{GCPeriod: 20 * time.Millisecond})
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	store := func(expiry time.Duration) {
		a := new(dns.Msg)
		a.SetReply(q)
		a.Answer = []dns.RR{testTTLRecord(3600)}
		now := time.Now()
		backend.Store(q, &cacheAnswer{Msg: a, Timestamp: now, Expiry: now.Add(expiry)})
	}

	store(time.Hour)
	time.Sleep(50 * time.Millisecond)
	_, _, ok := backend.Lookup(q)
	require.True(t, ok)

	// Not found, even if it has yet to be removed
	store(-time.Second)
	_, _, ok = backend.Lookup(q)
	require.False(t, ok)

	// Removed without being looked up
	store(-time.Second)
	require.Eventually(t, func() bool { return backend.Size() == 0 }, 5*time.Second, 5*time.Millisecond)
}

func TestCachePrefetch(t *testing.T) {
	respond := func(modify func(a *dns.Msg)) func(*dns.Msg, ClientInfo) (*dns.Msg, error) {
		return func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			a.Answer = []dns.RR{testTTLRecord(3600)}
			modify(a)
			return a, nil
		}
	}
	refreshed := respond(func(a *dns.Msg) {})

	tests := map[string]struct {
		trigger  uint32
		ttl      uint32 // Time left
		eligible bool
		upstream func(*dns.Msg, ClientInfo) (*dns.Msg, error)
		// Expected
		queries, stored int
	}{
		"below trigger":   {10, 9, true, refreshed, 1, 1},
		"at trigger":      {10, 10, true, refreshed, 0, 0},
		"not eligible":    {10, 9, false, refreshed, 0, 0},
		"disabled":        {0, 9, true, refreshed, 0, 0},
		"same ttl":        {10, 9, true, respond(func(a *dns.Msg) { a.Answer[0].Header().Ttl = 9 }), 1, 1},
		"lower ttl":       {10, 9, true, respond(func(a *dns.Msg) { a.Answer[0].Header().Ttl = 8 }), 1, 0},
		"no records":      {10, 9, true, respond(func(a *dns.Msg) { a.Answer = nil }), 1, 0},
		"truncated":       {10, 9, true, respond(func(a *dns.Msg) { a.Truncated = true }), 1, 0},
		"failed upstream": {10, 9, true, func(*dns.Msg, ClientInfo) (*dns.Msg, error) { return nil, errors.New("failed") }, 1, 0},
		"dropped":         {10, 9, true, func(*dns.Msg, ClientInfo) (*dns.Msg, error) { return nil, nil }, 1, 0},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			cached := new(dns.Msg)
			cached.SetReply(q)
			cached.Answer = []dns.RR{testTTLRecord(test.ttl)}
			backend := &testCacheBackend{answer: cached, prefetchEligible: test.eligible}
			r := &TestResolver{ResolveFunc: test.upstream}
			c := NewCache("test-cache", r, CacheOptions{Backend: backend, PrefetchTrigger: test.trigger})

			synctest.Test(t, func(t *testing.T) {
				a, err := c.Resolve(q, ClientInfo{})
				require.NoError(t, err)
				require.Equal(t, cached, a)

				synctest.Wait()
				require.Equal(t, test.queries, r.HitCount())
				require.Len(t, backend.stored, test.stored)
			})
		})
	}
}

func TestCacheFlush(t *testing.T) {
	r := new(TestResolver)
	c := NewCache("test-cache", r, CacheOptions{FlushQuery: "flush.cache."})
	resolve := func(name string, hits int) {
		t.Helper()
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeTXT)
		a, err := c.Resolve(q, ClientInfo{})
		require.NoError(t, err)
		require.Equal(t, q.Id, a.Id)
		require.Equal(t, dns.RcodeSuccess, a.Rcode)
		require.Equal(t, hits, r.HitCount())
	}
	resolve("example.com.", 1)
	resolve("example.com.", 1)
	resolve("flush.cache.", 1) // Not sent upstream
	resolve("example.com.", 2)
	resolve("example.com.", 2)
	resolve("Flush.Cache.", 2)
	resolve("example.com.", 3)
	resolve("not.flush.cache.", 4)
	resolve("example.com.", 4)
}

// Queries with more than one question aren't cached.
func TestCacheMultipleQuestions(t *testing.T) {
	r := new(TestResolver)
	c := NewCache("test-cache", r, CacheOptions{})
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.Question = append(q.Question, dns.Question{Name: "example.org.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	for i := range 2 {
		_, err := c.Resolve(q, ClientInfo{})
		require.NoError(t, err)
		require.Equal(t, i+1, r.HitCount())
	}
}

func TestCacheHardenBelowNXDOMAIN(t *testing.T) {
	tests := map[string]struct {
		disabled bool
		name     string
		qtype    uint16
		match    bool
	}{
		"below":                  {name: "www.gone.test.", qtype: dns.TypeA, match: true},
		"further below":          {name: "a.b.gone.test.", qtype: dns.TypeA, match: true},
		"far below":              {name: strings.Repeat("a.", 20) + "gone.test.", qtype: dns.TypeA, match: true},
		"different case":         {name: "www.Gone.test.", qtype: dns.TypeA, match: true},
		"below existing name":    {name: "www.exists.test.", qtype: dns.TypeA},
		"existing name between":  {name: "www.exists.gone.test.", qtype: dns.TypeA},
		"next to it":             {name: "other.test.", qtype: dns.TypeA},
		"same suffix":            {name: "notgone.test.", qtype: dns.TypeA},
		"dot in the label":       {name: `www\.gone.test.`, qtype: dns.TypeA},
		"not cached for type":    {name: "www.gone.test.", qtype: dns.TypeAAAA},
		"below alias of missing": {name: "www.alias.test.", qtype: dns.TypeA},
		"below blocked name":     {name: "www.blocked.test.", qtype: dns.TypeA},
		"disabled":               {name: "www.gone.test.", qtype: dns.TypeA, disabled: true},
	}
	soa, err := dns.NewRR("test. 60 IN SOA ns.test. admin.test. 1 2 3 4 60")
	require.NoError(t, err)
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			r := &TestResolver{
				ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					a := new(dns.Msg)
					a.SetReply(q)
					switch qName(q) {
					case "gone.test.":
						a.Rcode = dns.RcodeNameError
						a.Ns = []dns.RR{soa}
					case "blocked.test.":
						a.Rcode = dns.RcodeNameError
					case "alias.test.":
						a.Rcode = dns.RcodeNameError
						a.Ns = []dns.RR{soa}
						a.Answer = []dns.RR{&dns.CNAME{
							Hdr:    dns.RR_Header{Name: "alias.test.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
							Target: "missing.test.",
						}}
					}
					return a, nil
				},
			}
			c := NewCache("test-cache", r, CacheOptions{HardenBelowNXDOMAIN: !test.disabled})
			resolve := func(name string, qtype uint16) *dns.Msg {
				q := new(dns.Msg)
				q.SetQuestion(name, qtype)
				a, err := c.Resolve(q, ClientInfo{})
				require.NoError(t, err)
				require.Equal(t, q.Question, a.Question)
				return a
			}
			for _, name := range []string{"exists.gone.test.", "gone.test.", "exists.test.", "alias.test.", "blocked.test."} {
				resolve(name, dns.TypeA)
			}
			hits := r.HitCount()
			a := resolve(test.name, test.qtype)
			if test.match {
				require.Equal(t, dns.RcodeNameError, a.Rcode)
				require.Equal(t, hits, r.HitCount())
			} else {
				require.Equal(t, dns.RcodeSuccess, a.Rcode)
				require.Equal(t, hits+1, r.HitCount())
			}
		})
	}
}

// The number of lookups for parent domains is limited, those with few labels are used.
func TestCacheHardenLookups(t *testing.T) {
	b := &countingBackend{CacheBackend: NewMemoryBackend(MemoryBackendOptions{})}
	defer b.Close()
	c := NewCache("test-cache", new(TestResolver), CacheOptions{HardenBelowNXDOMAIN: true, Backend: b})
	_, err := c.Resolve(new(dns.Msg).SetQuestion(strings.Repeat("a.", 100)+"test.", dns.TypeA), ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, 1+maxHardenLabels, b.lookups)
}

type countingBackend struct {
	CacheBackend
	lookups int
}

func (b *countingBackend) Lookup(q *dns.Msg) (*dns.Msg, bool, bool) {
	b.lookups++
	return b.CacheBackend.Lookup(q)
}

// Only the order of A and AAAA records changes.
func TestRandomShuffle(t *testing.T) {
	first := make(map[string]int)
	for range 100 {
		msg := new(dns.Msg)
		var err error
		msg.Answer, err = parseRecords([]string{
			"example.com. 60 IN CNAME a.test.",
			"a.test. 60 IN A 192.0.2.1",
			"a.test. 60 IN A 192.0.2.2",
			"a.test. 60 IN TXT text",
			"a.test. 60 IN AAAA 2001:db8::1",
		})
		require.NoError(t, err)
		before := slices.Clone(msg.Answer)
		AnswerShuffleRandom(msg)
		require.ElementsMatch(t, before, msg.Answer)
		require.Equal(t, before[0], msg.Answer[0])
		require.Equal(t, before[3], msg.Answer[3])
		first[msg.Answer[1].String()]++
	}
	require.Len(t, first, 3)
}

func TestRoundRobinShuffle(t *testing.T) {
	msg := &dns.Msg{
		Question: []dns.Question{
			{Name: "example.com."},
		},
		Answer: []dns.RR{
			&dns.CNAME{
				Hdr: dns.RR_Header{
					Name:   "test",
					Rrtype: dns.TypeCNAME,
					Class:  dns.ClassINET,
				},
				Target: "test",
			},
			&dns.A{
				Hdr: dns.RR_Header{
					Name:   "test",
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
				},
				A: net.IP{0, 0, 0, 1},
			},
			&dns.A{
				Hdr: dns.RR_Header{
					Name:   "test",
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
				},
				A: net.IP{0, 0, 0, 2},
			},
		},
	}

	shuffle := NewAnswerShuffleRoundRobin()

	// Shift the A records once
	msg1 := msg.Copy()
	shuffle(msg1)

	require.Equal(t, dns.TypeCNAME, msg.Answer[0].Header().Rrtype)
	require.Equal(t, dns.TypeA, msg.Answer[1].Header().Rrtype)
	require.Equal(t, dns.TypeA, msg.Answer[2].Header().Rrtype)

	a1 := msg1.Answer[1].(*dns.A)
	a2 := msg1.Answer[2].(*dns.A)
	require.Equal(t, net.IP{0, 0, 0, 2}, a1.A)
	require.Equal(t, net.IP{0, 0, 0, 1}, a2.A)

	// Shift the A records again
	msg2 := msg.Copy()
	shuffle(msg2)

	a1 = msg2.Answer[1].(*dns.A)
	a2 = msg2.Answer[2].(*dns.A)
	require.Equal(t, net.IP{0, 0, 0, 1}, a1.A)
	require.Equal(t, net.IP{0, 0, 0, 2}, a2.A)
}

// The response to something other than a regular query must not be used for those.
func TestCacheOtherQueries(t *testing.T) {
	tests := map[string]struct {
		modify func(q *dns.Msg)
		cached bool
	}{
		"query":  {func(q *dns.Msg) {}, true},
		"no rd":  {func(q *dns.Msg) { q.RecursionDesired = false }, true},
		"notify": {func(q *dns.Msg) { q.Opcode = dns.OpcodeNotify }, false},
		"update": {func(q *dns.Msg) { q.Opcode = dns.OpcodeUpdate }, false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			r := &TestResolver{
				ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					a := new(dns.Msg)
					if q.Opcode != dns.OpcodeQuery || !q.RecursionDesired {
						return a.SetRcode(q, dns.RcodeRefused), nil
					}
					return a.SetReply(q), nil
				},
			}
			c := NewCache("test-cache", r, CacheOptions{})

			other := new(dns.Msg)
			other.SetQuestion("example.com.", dns.TypeA)
			test.modify(other)
			regular := new(dns.Msg)
			regular.SetQuestion("example.com.", dns.TypeA)

			for range 2 {
				_, err := c.Resolve(other, ClientInfo{})
				require.NoError(t, err)
			}
			require.Equal(t, test.cached, r.HitCount() == 1)
			a, err := c.Resolve(regular, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, dns.RcodeSuccess, a.Rcode)
			require.Equal(t, dns.OpcodeQuery, a.Opcode)

			// Same the other way around
			hits := r.HitCount()
			a, err = c.Resolve(other, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, other.Opcode, a.Opcode)
			require.Equal(t, test.cached, r.HitCount() == hits)
		})
	}
}

// Truncated responses should not be cached
func TestCacheLargeOptions(t *testing.T) {
	r := &TestResolver{ResolveFunc: func(q *dns.Msg, _ ClientInfo) (*dns.Msg, error) {
		a := new(dns.Msg).SetReply(q)
		a.Answer = []dns.RR{testTTLRecord(60)}
		return a, nil
	}}
	c := NewCache("test-cache-options", r, CacheOptions{})
	for _, test := range []struct{ size, hits int }{{900, 1}, {1100, 2}} {
		r.hitCount.Store(0)
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		q.SetEdns0(1232, false)
		q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{Padding: make([]byte, test.size)}}
		for range 2 {
			_, err := c.Resolve(q, ClientInfo{})
			require.NoError(t, err)
		}
		require.Equal(t, test.hits, r.HitCount())
	}
}

func TestCacheNoTruncated(t *testing.T) {
	var ci ClientInfo
	q := new(dns.Msg)
	r := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			a.Truncated = true
			return a, nil
		},
	}

	c := NewCache("test-cache", r, CacheOptions{})

	// Both queries should hit the upstream resolver
	q.SetQuestion("example.com.", dns.TypeA)
	_, err := c.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 1, r.HitCount())
	_, err = c.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 2, r.HitCount())
}

// Each shuffler counts on its own, so two caches rotate the answers to the
// same question independently instead of stepping on one another.
func TestRoundRobinShuffleIndependent(t *testing.T) {
	answer := func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("example.com.", dns.TypeA)
		for i := range 3 {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IP{0, 0, 0, byte(i + 1)},
			})
		}
		return m
	}
	first := func(shuffle AnswerShuffleFunc) byte {
		m := answer()
		shuffle(m)
		return m.Answer[0].(*dns.A).A[3]
	}

	// Three addresses come back in turn, the whole rotation before repeating.
	a := NewAnswerShuffleRoundRobin()
	require.Equal(t, []byte{3, 2, 1, 3}, []byte{first(a), first(a), first(a), first(a)})

	// A second shuffler has counted nothing and starts the rotation over.
	b := NewAnswerShuffleRoundRobin()
	require.Equal(t, []byte{3, 2}, []byte{first(b), first(b)}, "the second shuffler counts on its own")
}

// The count is kept for a bounded number of questions, so a resolver seeing
// endless distinct names does not grow a map without end.
func TestRoundRobinShuffleBounded(t *testing.T) {
	s := &roundRobinShuffler{reads: make(map[lruKey]*uint64)}
	for i := range maxShuffleKeys + 5000 {
		m := new(dns.Msg)
		m.SetQuestion(fmt.Sprintf("host-%d.example.com.", i), dns.TypeA)
		m.Answer = []dns.RR{
			&dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IP{0, 0, 0, 1}},
			&dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IP{0, 0, 0, 2}},
		}
		s.shuffle(m)
	}
	require.Equal(t, maxShuffleKeys, len(s.reads))

	// A question already counted keeps counting rather than displacing another.
	before := len(s.reads)
	m := new(dns.Msg)
	m.SetQuestion("host-0.example.com.", dns.TypeA)
	m.Answer = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IP{0, 0, 0, 1}},
		&dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IP{0, 0, 0, 2}},
	}
	s.shuffle(m)
	require.LessOrEqual(t, len(s.reads), before+1)
}

// The response is cached for all spellings of a name, so the one in the query must not
// have an effect on it.
func TestCacheNameCase(t *testing.T) {
	names := make(chan string, 2)
	r := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			names <- q.Question[0].Name
			a := new(dns.Msg).SetReply(q)
			a.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IP{192, 0, 2, 1},
			}}
			return a, nil
		},
	}
	for _, g := range []Resolver{
		NewCache("test-cache-case", r, CacheOptions{PrefetchTrigger: 90, PrefetchEligible: 10}),
		NewRequestDedup("test-dedup-case", r),
	} {
		q := new(dns.Msg)
		q.SetQuestion("WWW.Example.com.", dns.TypeA)
		query := q.Copy()
		for range 2 { // the second one is a prefetch in the cache
			a, err := g.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, query.Question, a.Question)
			require.Equal(t, query.Question, q.Question)
			require.Equal(t, "www.example.com.", <-names)
		}
	}
}
