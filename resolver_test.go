package rdns

import (
	"errors"
	"expvar"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func init() {
	// Silence the logger while running tests
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// TestResolver is a configurable resolver used for testing. It counts the
// number of queries, can be set to fail, and the resolve function can be
// defined externally.
type TestResolver struct {
	ResolveFunc func(*dns.Msg, ClientInfo) (*dns.Msg, error)
	// hitCount is atomic because Fastest (and similar groups) abandon
	// slower resolvers' goroutines, which keep calling Resolve after
	// the group has returned, concurrently with the test reading
	// HitCount().
	hitCount   atomic.Int64
	shouldFail bool
}

func (r *TestResolver) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	r.hitCount.Add(1)
	if r.shouldFail {
		return nil, errors.New("failed")
	}
	if r.ResolveFunc != nil {
		return r.ResolveFunc(q, ci)
	}
	return q, nil
}

func (r *TestResolver) String() string {
	return "TestResolver()"
}

func (r *TestResolver) HitCount() int {
	return int(r.hitCount.Load())
}

func (r *TestResolver) SetFail(f bool) {
	r.shouldFail = f
}

// metricValue returns the value of a counter in a metric, 0 if there's none yet. Metrics are
// shared by everything with the same ID, so tests can only look at how they change.
func metricValue(m *expvar.Map, key string) int64 {
	if v, ok := m.Get(key).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// A response without records is a failure with empty-error, unless it was made that way by
// a blocklist.
func TestIsSuccessResponse(t *testing.T) {
	const (
		a     = dns.TypeA
		cname = dns.TypeCNAME
		soa   = dns.TypeSOA
		hinfo = dns.TypeHINFO
		any   = dns.TypeANY
	)
	tests := map[string]struct {
		rcode         int
		qtype         uint16
		answer        []uint16 // Record types
		ede           []uint16 // Extended error codes
		servfailError bool
		emptyError    bool
		expected      bool
	}{
		"servfail":                     {rcode: dns.RcodeServerFailure, qtype: a, expected: true},
		"servfail, servfail-error":     {rcode: dns.RcodeServerFailure, qtype: a, servfailError: true, expected: false},
		"refused":                      {rcode: dns.RcodeRefused, qtype: a, expected: false},
		"not implemented":              {rcode: dns.RcodeNotImplemented, qtype: a, expected: false},
		"nxdomain":                     {rcode: dns.RcodeNameError, qtype: a, expected: true},
		"nxdomain, empty-error":        {rcode: dns.RcodeNameError, qtype: a, emptyError: true, expected: false},
		"nxdomain blocked":             {rcode: dns.RcodeNameError, qtype: a, ede: []uint16{dns.ExtendedErrorCodeBlocked}, emptyError: true, expected: true},
		"empty":                        {qtype: a, expected: true},
		"empty, empty-error":           {qtype: a, emptyError: true, expected: false},
		"empty blocked":                {qtype: a, ede: []uint16{dns.ExtendedErrorCodeBlocked}, emptyError: true, expected: true},
		"empty censored":               {qtype: a, ede: []uint16{dns.ExtendedErrorCodeCensored}, emptyError: true, expected: true},
		"empty filtered":               {qtype: a, ede: []uint16{dns.ExtendedErrorCodeFiltered}, emptyError: true, expected: true},
		"empty prohibited":             {qtype: a, ede: []uint16{dns.ExtendedErrorCodeProhibited}, emptyError: true, expected: false},
		"empty, other error":           {qtype: a, ede: []uint16{dns.ExtendedErrorCodeOther}, emptyError: true, expected: false},
		"empty, unknown error":         {qtype: a, ede: []uint16{9999}, emptyError: true, expected: false},
		"empty, several errors":        {qtype: a, ede: []uint16{dns.ExtendedErrorCodeOther, dns.ExtendedErrorCodeBlocked}, emptyError: true, expected: true},
		"answer":                       {qtype: a, answer: []uint16{a}, emptyError: true, expected: true},
		"answer after alias":           {qtype: a, answer: []uint16{cname, a}, emptyError: true, expected: true},
		"alias without answer":         {qtype: a, answer: []uint16{cname}, emptyError: true, expected: false},
		"alias asked for":              {qtype: cname, answer: []uint16{cname}, emptyError: true, expected: true},
		"only soa":                     {qtype: a, answer: []uint16{soa}, emptyError: true, expected: false},
		"any":                          {qtype: any, answer: []uint16{a}, emptyError: true, expected: true},
		"any refused with hinfo":       {qtype: any, answer: []uint16{hinfo}, emptyError: true, expected: false},
		"any with hinfo and an answer": {qtype: any, answer: []uint16{hinfo, a}, emptyError: true, expected: true},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("example.com.", test.qtype)
			msg.Rcode = test.rcode
			for _, rrtype := range test.answer {
				msg.Answer = append(msg.Answer, &dns.ANY{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: rrtype}})
			}
			msg.SetEdns0(4096, false)
			for _, code := range test.ede {
				msg.IsEdns0().Option = append(msg.IsEdns0().Option, &dns.EDNS0_EDE{InfoCode: code})
			}
			require.Equal(t, test.expected, isSuccessResponse(msg, test.servfailError, test.emptyError))
		})
	}

	// The query was dropped
	require.True(t, isSuccessResponse(nil, true, true))
}

// A resolver that blocks a query is not skipped, even if the client doesn't use EDNS0 and
// wouldn't receive the extended error.
func TestEmptyErrorBlocked(t *testing.T) {
	var hits atomic.Int32
	addr := startTestListener(t, "udp", ListenOptions{}, false, &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			hits.Add(1)
			a := nxdomain(q)
			return a, blockedTemplate(t).Apply(a, EDNS0EDEInput{q, nil})
		},
	})
	r1 := newTestClient(t, "udp", addr, "", "", "")
	r2 := newTestClient(t, "udp", addr, "", "", "")
	groups := map[string]Resolver{
		"random":       NewRandom("test-random", RandomOptions{EmptyError: true}, r1, r2),
		"fail-back":    NewFailBack("test-fb", FailBackOptions{EmptyError: true}, r1, r2),
		"fail-rotate":  NewFailRotate("test-fr", FailRotateOptions{EmptyError: true}, r1, r2),
		"load-balance": NewLoadBalance("test-lb", LoadBalanceOptions{EmptyError: true}, r1, r2),
	}
	for name, g := range groups {
		t.Run(name, func(t *testing.T) {
			hits.Store(0)
			q := testResponseQuery()
			a, err := g.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			requireBlocked(t, " ", a)
			require.EqualValues(t, 1, hits.Load())
			require.Nil(t, q.IsEdns0())
		})
	}
}
