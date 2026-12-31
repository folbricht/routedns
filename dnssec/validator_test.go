package dnssec

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestGroupRRsByTypeAndName(t *testing.T) {
	rr1, _ := dns.NewRR("example.com. 300 IN A 1.2.3.4")
	rr2, _ := dns.NewRR("example.com. 300 IN A 5.6.7.8")
	rr3, _ := dns.NewRR("example.com. 300 IN AAAA ::1")
	sig1, _ := dns.NewRR("example.com. 300 IN RRSIG A 13 2 300 20300101000000 20200101000000 12345 example.com. AAAA==")

	rrsets, sigs := groupRRsByTypeAndName([]dns.RR{rr1, rr2, rr3, sig1})

	aKey := rrsetKey{name: "example.com.", rrtype: dns.TypeA}
	aaaaKey := rrsetKey{name: "example.com.", rrtype: dns.TypeAAAA}

	require.Len(t, rrsets[aKey], 2)
	require.Len(t, rrsets[aaaaKey], 1)
	require.Len(t, sigs[aKey], 1)
	require.Empty(t, sigs[aaaaKey])
}

func TestFilterKeysByDS(t *testing.T) {
	// Use the real IANA root KSK for this test
	rootKSKRR, err := dns.NewRR(". 172800 IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3 +/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kv ArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF 0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+e oZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfd RUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwN R1AkUTV74bU=")
	require.NoError(t, err)
	rootKSK := rootKSKRR.(*dns.DNSKEY)

	// Compute expected DS
	ds := rootKSK.ToDS(dns.SHA256)
	require.NotNil(t, ds)

	// Matching should return the key
	v := NewValidator().newValidation(nil)
	matched := v.filterKeysByDS([]*dns.DNSKEY{rootKSK}, []*dns.DS{ds})
	require.Len(t, matched, 1)
	require.Same(t, rootKSK, matched[0])

	// Wrong digest should return nothing
	badDS := *ds
	badDS.Digest = "0000000000000000000000000000000000000000000000000000000000000000"
	matched = v.filterKeysByDS([]*dns.DNSKEY{rootKSK}, []*dns.DS{&badDS})
	require.Empty(t, matched)
}

func TestKeystoreTTLExpiry(t *testing.T) {
	now := time.Now()
	currentTime := now
	ks := newKeystore(func() time.Time { return currentTime })

	zskRR, _ := dns.NewRR("example.com. 60 IN DNSKEY 256 3 13 dGVzdA==")
	ks.addDNSKEY("example.com.", []*dns.DNSKEY{zskRR.(*dns.DNSKEY)}, 60)

	// Should be in cache
	require.Len(t, ks.getDNSKEY("example.com."), 1)

	// Advance past TTL
	currentTime = now.Add(61 * time.Second)

	// Should be expired
	require.Nil(t, ks.getDNSKEY("example.com."))
}

func TestKeystoreSize(t *testing.T) {
	now := time.Now()
	ks := newKeystore(func() time.Time { return now })
	for i := range 2 * maxKeystoreZones {
		ks.addDNSKEY(fmt.Sprintf("%d.", i), []*dns.DNSKEY{{}}, 60)
	}
	require.Len(t, ks.zones, maxKeystoreZones)

	// Expired ones go first
	now = now.Add(61 * time.Second)
	ks.addDNSKEY("child.", []*dns.DNSKEY{{}}, 60)
	require.Len(t, ks.zones, 1)
}

// The keys of a zone are only looked up once.
func TestValidateCachesKeys(t *testing.T) {
	env := newSignedChildEnv(t)
	lookups := make(map[string]int)
	resolver := env.v.resolver
	env.v.resolver = func(q *dns.Msg) (*dns.Msg, error) {
		if q.Question[0].Qtype == dns.TypeDNSKEY {
			lookups[q.Question[0].Name]++
		}
		return resolver(q)
	}
	for _, name := range []string{"a.child.", "b.child."} {
		answer := env.signed(t, name+" 300 IN A 192.0.2.1")
		require.NoError(t, env.v.Validate(response(name, dns.TypeA, dns.RcodeSuccess, answer, nil)))
	}
	require.Equal(t, map[string]int{".": 1, "child.": 1}, lookups)
}

// Resolvers can have different versions of a zone, each with its own keys. Those cached
// from one of them don't affect responses from the other.
func TestValidateWithResolverKeys(t *testing.T) {
	internal, external := newSignedChildEnv(t), newSignedChildEnv(t)
	v := internal.v
	v.anchors["."] = append(v.anchors["."], external.v.anchors["."]...)
	// child. is only signed in the internal one
	unsigned := newSignedChildEnv(t)
	v.anchors["."] = append(v.anchors["."], unsigned.v.anchors["."]...)
	delete(unsigned.answer, rrsetKey{"child.", dns.TypeDS})
	delete(unsigned.answer, rrsetKey{"child.", dns.TypeDNSKEY})
	nsec, sig := signNSEC(t, unsigned.rootZSK, unsigned.rootZSKpriv, unsigned.now, "child.", "d.", []uint16{dns.TypeNS})
	unsigned.authority[rrsetKey{"child.", dns.TypeDS}] = []dns.RR{nsec, sig}

	validate := func(env denialEnv, answer, ns []dns.RR) error {
		return v.ValidateWithResolver(response("www.child.", dns.TypeA, dns.RcodeSuccess, answer, ns), env.v.resolver)
	}
	for range 2 {
		for _, env := range []denialEnv{internal, external} {
			require.NoError(t, validate(env, env.signed(t, "www.child. 300 IN A 192.0.2.1"), nil))
		}
		for _, env := range []denialEnv{internal, external} {
			require.NoError(t, validate(env, nil, env.nsec(t, "www.child.", "child.", dns.TypeTXT)))
		}
		// The keys of the external one are cached at this point
		require.ErrorIs(t, validate(unsigned, []dns.RR{unsignedRR(t, "www.child. 300 IN A 192.0.2.1")}, nil), ErrInsecureDelegation)
	}

	// A response still needs a signature from the version of the zone it's from
	require.NoError(t, validate(internal, internal.signed(t, "www.child. 300 IN A 192.0.2.1"), nil))
	require.ErrorIs(t, validate(internal, []dns.RR{unsignedRR(t, "www.child. 300 IN A 192.0.2.66")}, nil), ErrBogusDenial)
	require.Error(t, validate(internal, external.signed(t, "www.child. 300 IN A 192.0.2.66"), nil)) // Random keys can have the same tag
}

// The result for a response doesn't depend on the keys that are in the cache. Compare it
// between an empty cache and one with keys from any version of the zones, including those
// from the same one.
func TestValidateCacheDoesNotChangeResult(t *testing.T) {
	type version struct {
		name      string
		resolver  func(q *dns.Msg) (*dns.Msg, error)
		responses map[string]*dns.Msg
	}
	var versions []version
	var anchors []*dns.DS
	for i := range 2 { // Different keys
		env := newSignedChildEnv(t)
		anchors = append(anchors, env.v.anchors["."]...)
		for _, name := range []string{"signed", "child. unsigned", "sub.child. unsigned", "sub.child. not a zone"} {
			answers, authority := maps.Clone(env.answer), maps.Clone(env.authority)
			remove := func(zone string) {
				delete(answers, rrsetKey{zone, dns.TypeDS})
				delete(answers, rrsetKey{zone, dns.TypeDNSKEY})
			}
			a := env.signed(t, "www.child. 300 IN A 192.0.2.1")
			subA := []dns.RR{unsignedRR(t, "www.sub.child. 300 IN A 192.0.2.1")}
			cname := env.signed(t, "alias.child. 300 IN CNAME www.sub.child.")
			noData := env.nsec(t, "www.child.", "child.", dns.TypeTXT)
			ns := env.signed(t, "child. 300 IN NS ns.child.")
			switch name {
			case "signed":
				subA = append(subA, signRRset(t, env.subZSK, env.subZSKpriv, env.now, subA))
			case "child. unsigned":
				remove("child.")
				remove("sub.child.")
				nsec, sig := signNSEC(t, env.rootZSK, env.rootZSKpriv, env.now, "child.", "d.", []uint16{dns.TypeNS})
				authority[rrsetKey{"child.", dns.TypeDS}] = []dns.RR{nsec, sig}
				a, cname, noData, ns = a[:1], cname[:1], nil, ns[:1]
			case "sub.child. unsigned":
				remove("sub.child.")
				authority[rrsetKey{"sub.child.", dns.TypeDS}] = env.nsec(t, "sub.child.", "t.child.", dns.TypeNS)
			case "sub.child. not a zone":
				remove("sub.child.")
				authority[rrsetKey{"sub.child.", dns.TypeDS}] = env.nsec(t, "sub.child.", "www.sub.child.", dns.TypeTXT)
				authority[rrsetKey{"www.sub.child.", dns.TypeDS}] = env.nsec(t, "www.sub.child.", "t.child.", dns.TypeA)
				subA = env.signed(t, subA[0].String())
			}
			versions = append(versions, version{
				name: fmt.Sprintf("%s (%d)", name, i),
				resolver: func(q *dns.Msg) (*dns.Msg, error) {
					key := rrsetKey{q.Question[0].Name, q.Question[0].Qtype}
					a := new(dns.Msg).SetReply(q)
					a.Answer, a.Ns = answers[key], authority[key]
					return a.Copy(), nil
				},
				responses: map[string]*dns.Msg{
					"child":   response("www.child.", dns.TypeA, dns.RcodeSuccess, a, ns),
					"sub":     response("www.sub.child.", dns.TypeA, dns.RcodeSuccess, subA, ns),
					"cname":   response("alias.child.", dns.TypeA, dns.RcodeSuccess, slices.Concat(cname, subA), ns),
					"no data": response("www.child.", dns.TypeA, dns.RcodeSuccess, nil, noData),
					"forged":  response("www.child.", dns.TypeA, dns.RcodeSuccess, []dns.RR{unsignedRR(t, "www.child. 300 IN A 192.0.2.66")}, nil),
				},
			})
		}
	}
	// Servers don't have to support DS, which matters for names that aren't zones
	servers := map[string]func(q *dns.Msg) (*dns.Msg, error){
		"DS supported": nil,
		"DS refused": func(q *dns.Msg) (*dns.Msg, error) {
			return new(dns.Msg).SetRcode(q, dns.RcodeServerFailure), nil
		},
		"DS ignored": func(q *dns.Msg) (*dns.Msg, error) { return nil, errors.New("timeout") },
	}

	newValidator := func(zones map[string]keystoreEntry) *Validator {
		v := NewValidator()
		v.anchors["."] = anchors
		maps.Copy(v.ks.zones, zones)
		return v
	}
	caches := make(map[string]map[string]keystoreEntry)
	for _, cached := range versions {
		for _, name := range []string{"child", "sub"} {
			v := newValidator(nil)
			_ = v.ValidateWithResolver(cached.responses[name].Copy(), cached.resolver)
			require.NotEmpty(t, v.ks.zones)
			caches[cached.name+" "+name] = v.ks.zones
		}
	}
	seen := make(map[string]bool)
	for _, version := range versions {
		for server, noDS := range servers {
			resolver := func(q *dns.Msg) (*dns.Msg, error) {
				if noDS != nil && strings.HasPrefix(q.Question[0].Name, "www.") {
					return noDS(q)
				}
				return version.resolver(q)
			}
			for name, answer := range version.responses {
				validate := func(zones map[string]keystoreEntry) string {
					answer := answer.Copy()
					err := newValidator(zones).ValidateWithResolver(answer, resolver)
					result := "bogus"
					if err == nil {
						result = "secure"
					} else if errors.Is(err, ErrInsecureDelegation) {
						result = "insecure"
					}
					seen[result] = true
					return fmt.Sprintf("%s\n%v\n%v", result, answer.Answer, answer.Ns)
				}
				expected := validate(nil)
				for cache, zones := range caches {
					require.Equal(t, expected, validate(zones), "%s, %s, %s, cached: %s", version.name, name, server, cache)
				}
			}
		}
	}
	require.Len(t, seen, 3)
}

// Keys are only looked up again if the cached ones could be the reason for a failure.
func TestValidateLooksUpKeysAgain(t *testing.T) {
	env := newSignedChildEnv(t)
	resolver := env.v.resolver
	var lookups int
	var lookupErr error
	env.v.resolver = func(q *dns.Msg) (*dns.Msg, error) {
		lookups++
		if lookupErr != nil {
			return nil, lookupErr
		}
		return resolver(q)
	}
	validate := func(answer ...dns.RR) error {
		lookups = 0
		return env.v.Validate(response(answer[0].Header().Name, dns.TypeA, dns.RcodeSuccess, answer, nil))
	}
	forged := env.signed(t, "www.child. 300 IN A 192.0.2.1")
	forged[0] = unsignedRR(t, "www.child. 300 IN A 192.0.2.66")

	// Not if they were just looked up
	require.ErrorIs(t, validate(forged...), ErrSignatureInvalid)
	require.Equal(t, 3, lookups) // DNSKEY and DS of child., DNSKEY of the root

	require.NoError(t, validate(env.signed(t, "www.child. 300 IN A 192.0.2.1")...))
	require.Zero(t, lookups)

	// Only once for every response
	require.ErrorIs(t, validate(forged...), ErrSignatureInvalid)
	require.Equal(t, 3, lookups)

	// It stops at the first one that fails
	lookupErr = errors.New("timeout")
	require.ErrorIs(t, validate(unsignedRR(t, "www.sub.child. 300 IN A 192.0.2.1")), lookupErr)
	require.Equal(t, 2, lookups)
}

func TestFindKeysByTag(t *testing.T) {
	key1RR, _ := dns.NewRR(". 172800 IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3 +/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kv ArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF 0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+e oZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfd RUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwN R1AkUTV74bU=")
	key1 := key1RR.(*dns.DNSKEY)

	tag := key1.KeyTag()
	alg := key1.Algorithm

	// Should find the key
	found := findKeysByTag([]*dns.DNSKEY{key1}, tag, alg)
	require.Len(t, found, 1)

	// Wrong tag should find nothing
	found = findKeysByTag([]*dns.DNSKEY{key1}, tag+1, alg)
	require.Len(t, found, 0)

	// Wrong algorithm should find nothing
	found = findKeysByTag([]*dns.DNSKEY{key1}, tag, alg+1)
	require.Len(t, found, 0)
}
