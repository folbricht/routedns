package rdns

import (
	"crypto"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestDNSSECValidatorSetsDoFlag(t *testing.T) {
	var capturedQuery *dns.Msg
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			capturedQuery = q.Copy()
			a := new(dns.Msg)
			a.SetReply(q)
			return a, nil
		},
	}

	v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)

	// Query without EDNS0 set
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, err = v.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	// Verify DO bit was set on the query sent upstream
	require.NotNil(t, capturedQuery)
	edns0 := capturedQuery.IsEdns0()
	require.NotNil(t, edns0)
	require.True(t, edns0.Do())
}

func TestDNSSECValidatorSetsDoFlagExistingEDNS0(t *testing.T) {
	var capturedQuery *dns.Msg
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			capturedQuery = q.Copy()
			a := new(dns.Msg)
			a.SetReply(q)
			return a, nil
		},
	}

	v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)

	// Query with EDNS0 but DO not set
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.SetEdns0(4096, false)
	_, err = v.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	// Verify DO bit was enabled
	require.NotNil(t, capturedQuery)
	edns0 := capturedQuery.IsEdns0()
	require.NotNil(t, edns0)
	require.True(t, edns0.Do())
}

// Responses are either authenticated, or from a zone that's known not to be signed, or
// they're replaced with SERVFAIL. What upstream says about it doesn't count.
func TestDNSSECValidator(t *testing.T) {
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: ".", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags:     dns.ZONE | dns.SEP,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	priv, err := key.Generate(256)
	require.NoError(t, err)
	parse := func(record string) dns.RR {
		rr, err := dns.NewRR(record)
		require.NoError(t, err)
		return rr
	}
	signed := func(rr dns.RR) []dns.RR {
		sig := &dns.RRSIG{
			Hdr:        dns.RR_Header{Name: rr.Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
			Algorithm:  key.Algorithm,
			SignerName: ".",
			KeyTag:     key.KeyTag(),
			Inception:  uint32(time.Now().Add(-time.Hour).Unix()),
			Expiration: uint32(time.Now().Add(time.Hour).Unix()),
		}
		require.NoError(t, sig.Sign(priv.(crypto.Signer), []dns.RR{rr}))
		return []dns.RR{rr, sig}
	}
	forged := signed(parse("forged. 300 IN A 192.0.2.1"))
	forged[0].(*dns.A).A = net.IP{198, 51, 100, 1}

	answers := map[dns.Question][]dns.RR{
		{Name: ".", Qtype: dns.TypeDNSKEY, Qclass: dns.ClassINET}:    signed(key),
		{Name: "signed.", Qtype: dns.TypeA, Qclass: dns.ClassINET}:   signed(parse("signed. 300 IN A 192.0.2.1")),
		{Name: "unsigned.", Qtype: dns.TypeA, Qclass: dns.ClassINET}: {parse("unsigned. 300 IN A 192.0.2.1")},
		{Name: "forged.", Qtype: dns.TypeA, Qclass: dns.ClassINET}:   forged,
		{Name: "stripped.", Qtype: dns.TypeA, Qclass: dns.ClassINET}: {parse("stripped. 300 IN A 192.0.2.1")},
	}
	noDS := dns.Question{Name: "unsigned.", Qtype: dns.TypeDS, Qclass: dns.ClassINET}
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			a.AuthenticatedData = true
			a.Answer = answers[q.Question[0]]
			if q.Question[0] == noDS {
				a.Ns = signed(parse("unsigned. 300 IN NSEC v. NS RRSIG NSEC"))
			}
			return a.Copy(), nil
		},
	}
	anchor := key.ToDS(dns.SHA256)
	v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{
		TrustAnchors: []TrustAnchor{{
			Owner:      ".",
			KeyTag:     anchor.KeyTag,
			Algorithm:  anchor.Algorithm,
			DigestType: anchor.DigestType,
			Digest:     anchor.Digest,
		}},
	})
	require.NoError(t, err)

	tests := []struct {
		name          string
		rcode         int
		authenticated bool
	}{
		{"signed.", dns.RcodeSuccess, true},
		{"unsigned.", dns.RcodeSuccess, false},
		{"forged.", dns.RcodeServerFailure, false},
		{"stripped.", dns.RcodeServerFailure, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			q := new(dns.Msg)
			q.SetQuestion(test.name, dns.TypeA)
			a, err := v.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, test.rcode, a.Rcode)
			require.Equal(t, test.authenticated, a.AuthenticatedData)
			require.Equal(t, test.rcode == dns.RcodeSuccess, len(a.Answer) == 1)
		})
	}
}

func TestDNSSECValidatorLogOnlyMode(t *testing.T) {
	// Upstream returns unsigned data for a domain with DS records
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			if q.Question[0].Qtype == dns.TypeDS {
				ds, _ := dns.NewRR("example.com. 3600 IN DS 12345 8 2 ABCD")
				a.Answer = []dns.RR{ds}
			} else if q.Question[0].Qtype == dns.TypeA {
				rr, _ := dns.NewRR("example.com. 300 IN A 1.2.3.4")
				a.Answer = []dns.RR{rr}
			}
			return a, nil
		},
	}

	v, err := NewDNSSECValidator("test-logonly", upstream, DNSSECValidatorOptions{
		LogOnly: true,
	})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	answer, err := v.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	// In log-only mode, the original response should pass through (not SERVFAIL)
	require.Equal(t, dns.RcodeSuccess, answer.Rcode)
	require.Len(t, answer.Answer, 1)
}

func TestDNSSECValidatorPassthroughOnError(t *testing.T) {
	upstream := &TestResolver{
		shouldFail: true,
	}

	v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, err = v.Resolve(q, ClientInfo{})
	require.Error(t, err)
}

func TestDNSSECValidatorString(t *testing.T) {
	upstream := &TestResolver{}
	v, err := NewDNSSECValidator("my-validator", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)
	require.Equal(t, "my-validator", v.String())
}

// dnssecResponse returns a response with DNSSEC records (RRSIG, NSEC) mixed in.
func dnssecResponse(q *dns.Msg, rcode int) *dns.Msg {
	a := new(dns.Msg)
	a.SetReply(q)
	a.Rcode = rcode

	arec, _ := dns.NewRR("example.com. 300 IN A 1.2.3.4")
	rrsig, _ := dns.NewRR("example.com. 300 IN RRSIG A 8 2 300 20260401000000 20260301000000 12345 example.com. fakesig==")
	nsec, _ := dns.NewRR("example.com. 300 IN NSEC example.org. A AAAA RRSIG NSEC")
	a.Answer = []dns.RR{arec, rrsig}
	a.Ns = []dns.RR{nsec}

	// Add OPT with DO set (as upstream would)
	a.SetEdns0(4096, true)
	return a
}

func TestDNSSECValidatorQueryNotMutated(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			return dnssecResponse(q, dns.RcodeRefused), nil
		},
	}

	v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	// Ensure the original query is not mutated
	require.Nil(t, q.IsEdns0(), "query should not have EDNS0 before Resolve")
	_, err = v.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Nil(t, q.IsEdns0(), "original query must not be mutated")
}

func TestDNSSECValidatorStripsDNSSECWithoutDO(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			return dnssecResponse(q, dns.RcodeRefused), nil
		},
	}

	v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)

	// Client sends query without DO bit
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	answer, err := v.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	// RRSIG should be stripped from Answer
	for _, rr := range answer.Answer {
		require.NotEqual(t, dns.TypeRRSIG, rr.Header().Rrtype, "RRSIG should be stripped")
	}
	// NSEC should be stripped from Ns
	for _, rr := range answer.Ns {
		require.NotEqual(t, dns.TypeNSEC, rr.Header().Rrtype, "NSEC should be stripped")
	}
	// A record should be preserved
	require.Len(t, answer.Answer, 1)
	require.Equal(t, dns.TypeA, answer.Answer[0].Header().Rrtype)
}

func TestDNSSECValidatorPreservesDNSSECWithDO(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			return dnssecResponse(q, dns.RcodeRefused), nil
		},
	}

	v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)

	// Client sends query WITH DO bit
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.SetEdns0(4096, true)

	answer, err := v.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	// RRSIG should be preserved
	require.Len(t, answer.Answer, 2, "both A and RRSIG should be present")
	require.Len(t, answer.Ns, 1, "NSEC should be preserved")
}

func TestDNSSECValidatorPreservesQtypeRRSIG(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			a.Rcode = dns.RcodeRefused
			rrsig, _ := dns.NewRR("example.com. 300 IN RRSIG A 8 2 300 20260401000000 20260301000000 12345 example.com. fakesig==")
			a.Answer = []dns.RR{rrsig}
			return a, nil
		},
	}

	v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)

	// Client queries for RRSIG type specifically, without DO
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeRRSIG)

	answer, err := v.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	// RRSIG should NOT be stripped because it matches the query type
	require.Len(t, answer.Answer, 1)
	require.Equal(t, dns.TypeRRSIG, answer.Answer[0].Header().Rrtype)
}

func TestDNSSECValidatorRemovesOPTWithoutClientEDNS0(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			return dnssecResponse(q, dns.RcodeRefused), nil
		},
	}

	v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)

	// Client sends query without EDNS0
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	answer, err := v.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	// OPT record should be removed since client didn't send EDNS0
	require.Nil(t, answer.IsEdns0(), "OPT should be removed when client had no EDNS0")
}

func TestDNSSECValidatorClearsDOInResponseOPT(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			return dnssecResponse(q, dns.RcodeRefused), nil
		},
	}

	v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)

	// Client sends EDNS0 but without DO
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.SetEdns0(4096, false)

	answer, err := v.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	// OPT should be present but DO should be cleared
	opt := answer.IsEdns0()
	require.NotNil(t, opt, "OPT should be present when client sent EDNS0")
	require.False(t, opt.Do(), "DO bit should be cleared in response")
}

func TestFilterDNSSECRR(t *testing.T) {
	arec, _ := dns.NewRR("example.com. 300 IN A 1.2.3.4")
	rrsig, _ := dns.NewRR("example.com. 300 IN RRSIG A 8 2 300 20260401000000 20260301000000 12345 example.com. fakesig==")
	nsec, _ := dns.NewRR("example.com. 300 IN NSEC example.org. A AAAA RRSIG NSEC")
	nsec3, _ := dns.NewRR("abc123.example.com. 300 IN NSEC3 1 0 10 AABB abc124.example.com. A AAAA RRSIG")
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}

	t.Run("strips RRSIG NSEC NSEC3", func(t *testing.T) {
		rrs := []dns.RR{arec, rrsig, nsec, nsec3}
		filtered := filterDNSSECRR(rrs, dns.TypeA)
		require.Len(t, filtered, 1)
		require.Equal(t, dns.TypeA, filtered[0].Header().Rrtype)
	})

	t.Run("preserves OPT", func(t *testing.T) {
		rrs := []dns.RR{opt, rrsig}
		filtered := filterDNSSECRR(rrs, dns.TypeA)
		require.Len(t, filtered, 1)
		_, isOPT := filtered[0].(*dns.OPT)
		require.True(t, isOPT)
	})

	t.Run("preserves records matching qtype", func(t *testing.T) {
		rrs := []dns.RR{rrsig}
		filtered := filterDNSSECRR(rrs, dns.TypeRRSIG)
		require.Len(t, filtered, 1)
	})

	t.Run("empty input", func(t *testing.T) {
		filtered := filterDNSSECRR(nil, dns.TypeA)
		require.Nil(t, filtered)
	})
}

func TestDNSSECValidatorDroppedDNSKEYLookup(t *testing.T) {
	// The chain answers the client query but drops the DNSKEY/DS lookups the
	// validator makes, for example when a blocklist or rate-limiter sits below
	// the validator.
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			switch q.Question[0].Qtype {
			case dns.TypeDNSKEY, dns.TypeDS:
				return nil, nil
			}
			a := new(dns.Msg)
			a.SetReply(q)
			return a, nil
		},
	}

	v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	a, err := v.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.NotNil(t, a)
	require.Equal(t, dns.RcodeServerFailure, a.Rcode)
}

// The AD bit from upstream must not make it to the client unless the response
// was validated.
func TestDNSSECValidatorClearsUpstreamAD(t *testing.T) {
	tests := map[string]struct {
		qtype uint16
		rcode int
		opt   DNSSECValidatorOptions
	}{
		"failed response":           {dns.TypeA, dns.RcodeRefused, DNSSECValidatorOptions{}},
		"log-only":                  {dns.TypeA, dns.RcodeSuccess, DNSSECValidatorOptions{LogOnly: true}},
		"query for RRSIG":           {dns.TypeRRSIG, dns.RcodeSuccess, DNSSECValidatorOptions{}},
		"query for RRSIG, log-only": {dns.TypeRRSIG, dns.RcodeSuccess, DNSSECValidatorOptions{LogOnly: true}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			upstream := &TestResolver{
				ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					a := dnssecResponse(q, test.rcode)
					a.AuthenticatedData = true
					return a, nil
				},
			}
			v, err := NewDNSSECValidator("test", upstream, test.opt)
			require.NoError(t, err)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", test.qtype)
			a, err := v.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, test.rcode, a.Rcode)
			require.NotEmpty(t, a.Answer)
			require.False(t, a.AuthenticatedData)
		})
	}
}

// An answer with nothing but RRSIGs is turned into an empty one for clients that
// don't set DO, it must not be presented as an authenticated NODATA.
func TestDNSSECValidatorRejectsRRSIGOnlyAnswer(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			rrsig, err := dns.NewRR("example.com. 300 IN RRSIG TLSA 13 2 300 20260401000000 20260301000000 12345 example.com. ZmFrZQ==")
			require.NoError(t, err)
			a.Answer = []dns.RR{rrsig}
			return a, nil
		},
	}
	v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeTLSA)
	a, err := v.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, dns.RcodeServerFailure, a.Rcode)
	require.False(t, a.AuthenticatedData)
}

func TestDNSSECValidatorOtherClass(t *testing.T) {
	txt, _ := dns.NewRR("version.bind. 0 CH TXT \"1\"")
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			a.AuthenticatedData = true
			a.Answer = []dns.RR{txt}
			return a, nil
		},
	}
	v, err := NewDNSSECValidator("test-dnssec", upstream, DNSSECValidatorOptions{})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("version.bind.", dns.TypeTXT)
	q.Question[0].Qclass = dns.ClassCHAOS
	a, err := v.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, dns.RcodeSuccess, a.Rcode)
	require.Equal(t, []dns.RR{txt}, a.Answer)
	require.False(t, a.AuthenticatedData)
}
