package dnssec

import (
	"encoding/base64"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// TestValidateLimitsSignatures: a zone can have many keys with the same tag, and
// RRsets many signatures that could be from any of them (CVE-2023-50387).
func TestValidateLimitsSignatures(t *testing.T) {
	env := newSignedChildEnv(t)
	dnskey := rrsetKey{"child.", dns.TypeDNSKEY}
	for range maxZoneKeys - 2 {
		env.answer[dnskey] = append(env.answer[dnskey], env.childZSK)
	}
	sig := env.signed(t, "www.child. 300 IN A 192.0.2.1")[1]
	answer := []dns.RR{unsignedRR(t, "www.child. 300 IN A 192.0.2.66")}
	for range 100 {
		answer = append(answer, sig)
	}
	require.ErrorIs(t, env.v.Validate(response("www.child.", dns.TypeA, dns.RcodeSuccess, answer, nil)), ErrLimitExceeded)
}

// TestValidateLimitsNSEC3: names with many labels need to be hashed many times,
// more so if every record has different parameters (CVE-2023-50868).
func TestValidateLimitsNSEC3(t *testing.T) {
	env := newSignedChildEnv(t)
	qname := strings.Repeat("a.", 100) + "child."
	var ns []dns.RR
	for i := range 50 {
		r := &dns.NSEC3{
			Hdr:        dns.RR_Header{Name: fmt.Sprintf("%032d.child.", i), Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
			Hash:       dns.SHA1,
			Iterations: maxNSEC3Iterations,
			Salt:       fmt.Sprintf("%02X", i),
			SaltLength: 1,
			HashLength: 20,
			NextDomain: strings.Repeat("V", 32),
		}
		ns = append(ns, r, signRRset(t, env.childZSK, env.childZSKpriv, env.now, []dns.RR{r}))
	}
	val := env.v.newValidation(ns)
	require.Error(t, val.validateDenial(qname, dns.TypeA, dns.RcodeNameError))
	require.Zero(t, val.cryptoOps)
	require.LessOrEqual(t, len(val.hashes), maxCryptoOps)

	// Nothing is proven without a hash
	last := ns[0].(*dns.NSEC3)
	last.NextDomain = strings.Repeat("0", 32)
	require.False(t, val.nsec3Covers(last, "www.child."))
	require.False(t, val.nsec3Matches(last, "www.child."))
}

func TestValidateNSEC3Parameters(t *testing.T) {
	tests := map[string]struct {
		change func(*dns.NSEC3)
		valid  bool
	}{
		"unchanged":           {func(r *dns.NSEC3) {}, true},
		"unknown hash":        {func(r *dns.NSEC3) { r.Hash = 2 }, false},
		"unknown flag":        {func(r *dns.NSEC3) { r.Flags = 2 }, false},
		"too many iterations": {func(r *dns.NSEC3) { r.Iterations = maxNSEC3Iterations + 1 }, false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			env := newSignedChildEnv(t)
			ns := signNSEC3Chain(t, env.childZSK, env.childZSKpriv, env.now, "child.", []string{"child."},
				map[string][]uint16{"child.": {dns.TypeNS, dns.TypeSOA}})
			r := ns[0].(*dns.NSEC3)
			test.change(r)
			if r.Iterations > 0 {
				r.Hdr.Name = dns.HashName("child.", r.Hash, r.Iterations, r.Salt) + ".child."
				r.NextDomain, _, _ = strings.Cut(r.Hdr.Name, ".")
			}
			ns[1] = signRRset(t, env.childZSK, env.childZSKpriv, env.now, ns[:1])
			err := env.v.Validate(response("child.", dns.TypeA, dns.RcodeSuccess, nil, ns))
			if test.valid {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrDenialOfExistence)
			}
		})
	}
}

// TestValidateLimitsLookups: one response must not cause an excessive number of
// queries upstream.
func TestValidateLimitsLookups(t *testing.T) {
	qname := strings.Repeat("a.", 110) + "child."
	count := 0
	var latency time.Duration
	setup := func(qname string) (denialEnv, *dns.Msg) {
		env := newSignedChildEnv(t)
		// Nothing between child. and qname is a zone
		for n := 2; n < dns.CountLabel(qname); n++ {
			env.authority[rrsetKey{lastNLabels(qname, n), dns.TypeDS}] = env.nsec(t, "child.", qname, dns.TypeNS, dns.TypeSOA)
		}
		now := env.now
		env.v.now = func() time.Time { return now }
		resolver := env.v.resolver
		env.v.resolver = func(q *dns.Msg) (*dns.Msg, error) {
			count++
			now = now.Add(latency)
			return resolver(q)
		}
		a := unsignedRR(t, qname+" 300 IN A 192.0.2.66")
		answer := []dns.RR{a}
		for range 20 {
			sig := signRRset(t, env.childZSK, env.childZSKpriv, env.now, []dns.RR{a})
			sig.SignerName = lastNLabels(qname, dns.CountLabel(qname)-1)
			answer = append(answer, sig)
		}
		return env, response(qname, dns.TypeA, dns.RcodeSuccess, answer, nil)
	}

	env, answer := setup(qname)
	require.ErrorIs(t, env.v.Validate(answer), ErrLimitExceeded)
	require.Equal(t, maxLookups, count)

	// Slow servers reach the time limit first
	count, latency = 0, time.Second
	env, answer = setup(qname)
	require.ErrorIs(t, env.v.Validate(answer), ErrLimitExceeded)
	require.Equal(t, 6, count)

	// The same name isn't looked up more than once
	count, latency = 0, 0
	env, answer = setup("a.b.c.child.")
	require.ErrorIs(t, env.v.Validate(answer), ErrNoKey)
	require.Equal(t, 5, count) // DNSKEY of the two zones, DS of three names
}

// TestLastNLabels: this is called for every parent of the names in a response, so
// it must not process the whole name each time.
func TestLastNLabels(t *testing.T) {
	for _, test := range []struct {
		name string
		n    int
		want string
	}{
		{"www.Example.com.", 0, "."},
		{"www.Example.com.", 2, "Example.com."},
		{"www.Example.com", 2, "Example.com."},
		{"www.Example.com.", 3, "www.example.com."},
		{"www.Example.com.", 4, "www.example.com."},
		{`a\.b.c\\.com.`, 2, `c\\.com.`},
		{`a\.b.c\\.com.`, 3, `a\.b.c\\.com.`},
		{".", 1, "."},
	} {
		require.Equal(t, test.want, lastNLabels(test.name, test.n), "%s %d", test.name, test.n)
	}
	name := strings.Repeat("a.", 120)
	require.Zero(t, testing.AllocsPerRun(10, func() { lastNLabels(name, 60) }))
}

// TestValidateLimitsAliases: a DNAME can make the name longer every time it's
// applied. That must stop once it's no longer a valid name.
func TestValidateLimitsAliases(t *testing.T) {
	env := newSignedChildEnv(t)
	answer := []dns.RR{unsignedRR(t, "a.child. 300 IN DNAME "+strings.Repeat("x.", 50)+"a.child.")}
	for i := range 1000 {
		answer = append(answer, unsignedRR(t, fmt.Sprintf("%d.child. 300 IN A 192.0.2.1", i)))
	}
	start := time.Now()
	require.Error(t, env.v.Validate(response("www.a.child.", dns.TypeA, dns.RcodeSuccess, answer, nil)))
	require.Less(t, time.Since(start), 5*time.Second)

	for _, n := range []int{maxAliases, maxAliases + 1} {
		answer := env.signed(t, fmt.Sprintf("%d.child. 300 IN A 192.0.2.1", n))
		for i := range n {
			answer = append(answer, env.signed(t, fmt.Sprintf("%d.child. 300 IN CNAME %d.child.", i, i+1))...)
		}
		err := env.v.Validate(response("0.child.", dns.TypeA, dns.RcodeSuccess, answer, nil))
		require.Equal(t, n <= maxAliases, err == nil, "%d: %v", n, err)
	}
}

// TestValidateLimitsTTL: the TTL in the header isn't signed, it must not be
// possible to keep records or keys past the signed TTL or the signature.
func TestValidateLimitsTTL(t *testing.T) {
	env := newSignedChildEnv(t)
	for _, rrs := range env.answer {
		for _, rr := range rrs {
			rr.Header().Ttl = math.MaxInt32
		}
	}
	inflated := func(record string) *dns.Msg {
		rrs := env.signed(t, record)
		for _, rr := range rrs {
			rr.Header().Ttl = math.MaxInt32
		}
		return response("www.child.", dns.TypeA, dns.RcodeSuccess, rrs, nil)
	}

	answer := inflated("www.child. 300 IN A 192.0.2.1")
	require.NoError(t, env.v.Validate(answer))
	require.EqualValues(t, 300, answer.Answer[0].Header().Ttl)
	require.EqualValues(t, 300, answer.Answer[1].Header().Ttl)

	// Signatures in the tests are valid for an hour
	answer = inflated("www.child. 86400 IN A 192.0.2.1")
	require.NoError(t, env.v.Validate(answer))
	require.EqualValues(t, 3600, answer.Answer[0].Header().Ttl)

	// A lower one is kept
	answer = inflated("www.child. 300 IN A 192.0.2.1")
	answer.Answer[0].Header().Ttl = 60
	require.NoError(t, env.v.Validate(answer))
	require.EqualValues(t, 60, answer.Answer[0].Header().Ttl)

	require.NotNil(t, env.v.ks.getDNSKEY("child."))
	env.v.ks.now = func() time.Time { return env.now.Add(time.Hour + time.Second) }
	require.Nil(t, env.v.ks.getDNSKEY("child."))
}

// TestKeysExpireWithParent: a zone's keys are not cached for longer than those of
// the zone above it.
func TestKeysExpireWithParent(t *testing.T) {
	env := newSignedChildEnv(t)
	for _, rr := range env.answer[rrsetKey{".", dns.TypeDNSKEY}] {
		rr.Header().Ttl = 60
	}
	require.NoError(t, env.v.Validate(response("child.", dns.TypeA, dns.RcodeSuccess, env.signed(t, "child. 300 IN A 192.0.2.1"), nil)))
	require.Equal(t, uint32(60), env.v.ks.ttl("."))
	require.Equal(t, uint32(60), env.v.ks.ttl("child."))
	require.Zero(t, env.v.ks.ttl("other."))
}

// TestZoneKeysLimits: a zone can't fill up the cache with more keys than it needs.
func TestZoneKeysLimits(t *testing.T) {
	tests := map[string]struct {
		keys, size int // Added to the 2 keys of the zone
		valid      bool
	}{
		"most keys": {maxZoneKeys - 2, 1, true},
		"too many":  {maxZoneKeys - 1, 1, false},
		"large":     {4, maxZoneKeysSize / 8, true},
		"too large": {4, maxZoneKeysSize / 4, false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			env := newSignedChildEnv(t)
			ksk, kskPriv := genKey(t, "child.", 257)
			ds := ksk.ToDS(dns.SHA256)
			keys := []dns.RR{env.childZSK, ksk}
			for i := range test.keys {
				key := *env.childZSK
				key.PublicKey = base64.StdEncoding.EncodeToString(append(make([]byte, test.size*3/4), byte(i)))
				keys = append(keys, &key)
			}
			env.answer[rrsetKey{"child.", dns.TypeDS}] = []dns.RR{ds, signRRset(t, env.rootZSK, env.rootZSKpriv, env.now, []dns.RR{ds})}
			env.answer[rrsetKey{"child.", dns.TypeDNSKEY}] = append(keys, signRRset(t, ksk, kskPriv, env.now, keys))

			_, err := env.v.newValidation(nil).buildChainOfTrust("child.")
			if test.valid {
				require.NoError(t, err)
				require.Len(t, env.v.ks.getDNSKEY("child."), test.keys+2)
			} else {
				require.ErrorIs(t, err, ErrLimitExceeded)
				require.Nil(t, env.v.ks.getDNSKEY("child."))
			}
		})
	}
}

// TestZoneKeysTTL: keys are only trusted because of the DS, so it's the lower TTL
// of the two.
func TestZoneKeysTTL(t *testing.T) {
	for _, rrtype := range []uint16{dns.TypeDNSKEY, dns.TypeDS} {
		env := newSignedChildEnv(t)
		env.answer[rrsetKey{"child.", rrtype}][0].Header().Ttl = 60
		_, err := env.v.newValidation(nil).buildChainOfTrust("child.")
		require.NoError(t, err)
		env.v.ks.now = func() time.Time { return env.now.Add(61 * time.Second) }
		require.Nil(t, env.v.ks.getDNSKEY("child."))
		require.NotNil(t, env.v.ks.getDNSKEY("."))
	}
}
