package rdns

import (
	"math"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Returns a resolver that responds with A records using the given TTLs, in order.
func ttlTestResolver(ttls ...uint32) *TestResolver {
	return &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			for i, ttl := range ttls {
				a.Answer = append(a.Answer, &dns.A{
					Hdr: dns.RR_Header{
						Name:   q.Question[0].Name,
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    ttl,
					},
					A: []byte{127, 0, 0, byte(i + 1)},
				})
			}
			return a, nil
		},
	}
}

func answerTTLs(a *dns.Msg) []uint32 {
	var ttls []uint32
	for _, rr := range a.Answer {
		ttls = append(ttls, rr.Header().Ttl)
	}
	return ttls
}

func TestTTLModifier(t *testing.T) {
	tests := map[string]struct {
		opt      TTLModifierOptions
		expected []uint32
	}{
		"none":         {TTLModifierOptions{}, []uint32{300, 60, 600}},
		"min":          {TTLModifierOptions{MinTTL: 100}, []uint32{300, 100, 600}},
		"max":          {TTLModifierOptions{MaxTTL: 100}, []uint32{100, 60, 100}},
		"min and max":  {TTLModifierOptions{MinTTL: 100, MaxTTL: 500}, []uint32{300, 100, 500}},
		"first":        {TTLModifierOptions{SelectFunc: TTLSelectFirst}, []uint32{300, 300, 300}},
		"last":         {TTLModifierOptions{SelectFunc: TTLSelectLast}, []uint32{600, 600, 600}},
		"lowest":       {TTLModifierOptions{SelectFunc: TTLSelectLowest}, []uint32{60, 60, 60}},
		"highest":      {TTLModifierOptions{SelectFunc: TTLSelectHighest}, []uint32{600, 600, 600}},
		"average":      {TTLModifierOptions{SelectFunc: TTLSelectAverage}, []uint32{320, 320, 320}},
		"lowest, min":  {TTLModifierOptions{SelectFunc: TTLSelectLowest, MinTTL: 100}, []uint32{100, 100, 100}},
		"highest, max": {TTLModifierOptions{SelectFunc: TTLSelectHighest, MaxTTL: 100}, []uint32{100, 100, 100}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			r := NewTTLModifier("test-ttl", ttlTestResolver(300, 60, 600), test.opt)
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			a, err := r.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, test.expected, answerTTLs(a))
		})
	}
}

// The values don't fit in an int on 32-bit platforms.
func TestTTLModifierLargeValues(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	r := NewTTLModifier("test-ttl", ttlTestResolver(math.MaxInt32, math.MaxInt32), TTLModifierOptions{SelectFunc: TTLSelectAverage})
	a, err := r.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, []uint32{math.MaxInt32, math.MaxInt32}, answerTTLs(a))

	r = NewTTLModifier("test-ttl", ttlTestResolver(300), TTLModifierOptions{SelectFunc: TTLSelectRandom})
	_, err = r.Resolve(q, ClientInfo{})
	require.NoError(t, err)
}

func TestTTLSelectRandom(t *testing.T) {
	r := NewTTLModifier("test-ttl", ttlTestResolver(300, 60, 600), TTLModifierOptions{
		SelectFunc: TTLSelectRandom,
		MinTTL:     100,
		MaxTTL:     200,
	})

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	a, err := r.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	// All records must use the same TTL within [min, max)
	ttls := answerTTLs(a)
	require.Equal(t, ttls[0], ttls[1])
	require.Equal(t, ttls[0], ttls[2])
	require.GreaterOrEqual(t, ttls[0], uint32(100))
	require.Less(t, ttls[0], uint32(200))
}

// ttl-max == ttl-min as well as ttl-max < ttl-min must not panic and
// fall back to ttl-min.
func TestTTLSelectRandomDegenerateRange(t *testing.T) {
	for _, opt := range []TTLModifierOptions{
		{SelectFunc: TTLSelectRandom, MinTTL: 100, MaxTTL: 100},
		{SelectFunc: TTLSelectRandom, MinTTL: 100, MaxTTL: 50},
	} {
		r := NewTTLModifier("test-ttl", ttlTestResolver(300, 60, 600), opt)

		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		a, err := r.Resolve(q, ClientInfo{})
		require.NoError(t, err)
		// MaxTTL caps the values after the select function ran
		expected := min(opt.MinTTL, opt.MaxTTL)
		require.Equal(t, []uint32{expected, expected, expected}, answerTTLs(a))
	}
}
