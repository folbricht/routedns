package rdns

import (
	"errors"
	"expvar"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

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

// In all groups that retry failed queries with another resolver, only actual failures of a
// resolver affect what it's used for after that.
func TestResolverFailure(t *testing.T) {
	// Each returns a function that's true as long as the first resolver isn't considered failed
	groups := map[string]func(r ...Resolver) (Resolver, func() bool){
		"fail-rotate": func(r ...Resolver) (Resolver, func() bool) {
			g := NewFailRotate("test-failure", FailRotateOptions{ServfailError: true}, r...)
			return g, func() bool { return g.current() == 0 }
		},
		"fail-back": func(r ...Resolver) (Resolver, func() bool) {
			g := NewFailBack("test-failure", FailBackOptions{ServfailError: true, ResetAfter: time.Hour}, r...)
			return g, func() bool { return g.current() == 0 }
		},
		"random": func(r ...Resolver) (Resolver, func() bool) {
			g := NewRandom("test-failure", RandomOptions{ServfailError: true, ResetAfter: time.Hour}, r...)
			g.active = g.active[:1] // Start with the first
			return g, func() bool { return len(g.active) == 1 }
		},
		"load-balance": func(r ...Resolver) (Resolver, func() bool) {
			g := NewLoadBalance("test-failure", LoadBalanceOptions{ServfailError: true}, r...)
			g.randFloat = func() float64 { return 0 }
			return g, func() bool { return g.stats[0].count == 0 }
		},
	}
	tests := map[string]struct {
		opcode int
		rcode  int
		err    error
		failed bool
	}{
		"error":           {err: errors.New("failed"), failed: true},
		"servfail":        {rcode: dns.RcodeServerFailure, failed: true},
		"refused":         {rcode: dns.RcodeRefused},
		"notimp":          {rcode: dns.RcodeNotImplemented},
		"notify error":    {opcode: dns.OpcodeNotify, err: errors.New("failed")},
		"notify servfail": {opcode: dns.OpcodeNotify, rcode: dns.RcodeServerFailure},
		"notify refused":  {opcode: dns.OpcodeNotify, rcode: dns.RcodeRefused},
	}
	for group, newGroup := range groups {
		for name, test := range tests {
			t.Run(group+" "+name, func(t *testing.T) {
				fail := func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					if test.err != nil {
						return nil, test.err
					}
					return responseWithCode(q, test.rcode), nil
				}
				r1, r2 := &TestResolver{ResolveFunc: fail}, &TestResolver{}
				g, healthy := newGroup(r1, r2)
				q := new(dns.Msg)
				q.SetQuestion("example.com.", dns.TypeA)
				q.Opcode = test.opcode

				a, err := g.Resolve(q, ClientInfo{})
				require.Equal(t, !test.failed, healthy())
				require.Equal(t, 1, r1.HitCount())
				if group == "random" && !test.failed { // There's no other active one
					require.Equal(t, test.err, err)
					return
				}
				require.NoError(t, err)
				require.Equal(t, dns.RcodeSuccess, a.Rcode)
				require.Equal(t, 1, r2.HitCount())

				// The next query only goes to the second if the first failed
				if group == "fail-rotate" || group == "fail-back" {
					hits := 2
					if test.failed {
						hits = 1
					}
					_, err := g.Resolve(q, ClientInfo{})
					require.NoError(t, err)
					require.Equal(t, hits, r1.HitCount())
				}
			})
		}
	}
}
