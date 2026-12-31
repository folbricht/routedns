package rdns

import (
	"crypto"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Queries are sent upstream with the DO flag. If the client didn't set it, the response
// doesn't have the flag or any DNSSEC records the client didn't ask for.
func TestDNSSECValidatorDOFlag(t *testing.T) {
	tests := map[string]struct {
		qtype      uint16
		edns0, do  bool
		answer, ns []uint16 // Record types in the response
	}{
		"no edns0":             {dns.TypeA, false, false, []uint16{dns.TypeA}, nil},
		"edns0 without do":     {dns.TypeA, true, false, []uint16{dns.TypeA}, nil},
		"do":                   {dns.TypeA, true, true, []uint16{dns.TypeA, dns.TypeRRSIG}, []uint16{dns.TypeNSEC}},
		"dnssec record, no do": {dns.TypeRRSIG, false, false, []uint16{dns.TypeA, dns.TypeRRSIG}, nil},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var upstreamQuery *dns.Msg
			upstream := &TestResolver{
				ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					upstreamQuery = q
					return dnssecResponse(q, dns.RcodeRefused), nil
				},
			}
			v, err := NewDNSSECValidator("test", upstream, DNSSECValidatorOptions{})
			require.NoError(t, err)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", test.qtype)
			if test.edns0 {
				q.SetEdns0(1232, test.do)
			}
			before := q.String()
			a, err := v.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, before, q.String(), "query was modified")
			require.True(t, upstreamQuery.IsEdns0().Do())

			types := func(rrs []dns.RR) []uint16 {
				var types []uint16
				for _, rr := range rrs {
					types = append(types, rr.Header().Rrtype)
				}
				return types
			}
			require.Equal(t, test.answer, types(a.Answer))
			require.Equal(t, test.ns, types(a.Ns))
			if !test.edns0 {
				require.Nil(t, a.IsEdns0())
				return
			}
			require.Equal(t, test.do, a.IsEdns0().Do())
		})
	}
}

// Removing DNSSEC records doesn't extend the time a response can be cached for.
func TestStripDNSSECTTL(t *testing.T) {
	rr := func(s string) dns.RR {
		rr, err := dns.NewRR(s)
		require.NoError(t, err)
		return rr
	}
	denial := func() *dns.Msg {
		a := new(dns.Msg)
		a.SetRcode(new(dns.Msg).SetQuestion("a.example.com.", dns.TypeA), dns.RcodeNameError)
		a.Ns = []dns.RR{rr("example.com. 300 IN NSEC b.example.com. A NSEC"), rr("example. 3600 IN NS ns.example.")}
		a.Extra = []dns.RR{rr("other. 2147483647 IN A 192.0.2.1")}
		a.SetEdns0(1232, false)
		return a
	}
	a := denial()
	stripDNSSEC(a, false, true, dns.TypeA)
	require.Len(t, a.Ns, 1)
	require.EqualValues(t, 300, a.Ns[0].Header().Ttl)
	require.EqualValues(t, 300, a.Extra[0].Header().Ttl)
	require.Equal(t, uint16(1232), a.IsEdns0().UDPSize())
	require.Zero(t, a.IsEdns0().Hdr.Ttl)

	// Not changed if the lowest one remains
	a = denial()
	a.Answer = []dns.RR{rr("a.example.com. 60 IN A 192.0.2.1")}
	stripDNSSEC(a, false, true, dns.TypeA)
	require.EqualValues(t, 60, a.Answer[0].Header().Ttl)
	require.EqualValues(t, 3600, a.Ns[0].Header().Ttl)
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
	client := ClientInfo{SourceIP: net.IP{192, 0, 2, 100}, DoHPath: "/dns-query", TLSServerName: "dns.test", Listener: "test-listener"}
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			// Lookups for DNSKEY and DS are for the client as well
			require.Equal(t, client, ci, q.Question[0].String())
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
			a, err := v.Resolve(q, client)
			require.NoError(t, err)
			require.Equal(t, test.rcode, a.Rcode)
			require.Equal(t, test.authenticated, a.AuthenticatedData)
			require.Equal(t, test.rcode == dns.RcodeSuccess, len(a.Answer) == 1)
		})
	}
}

// Clients can be routed to resolvers that sign a zone with different keys.
func TestDNSSECValidatorRoutes(t *testing.T) {
	var anchors []TrustAnchor
	newUpstream := func() Resolver {
		key := &dns.DNSKEY{
			Hdr:       dns.RR_Header{Name: "corp.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
			Flags:     dns.ZONE | dns.SEP,
			Protocol:  3,
			Algorithm: dns.ECDSAP256SHA256,
		}
		priv, err := key.Generate(256)
		require.NoError(t, err)
		ds := key.ToDS(dns.SHA256)
		anchors = append(anchors, TrustAnchor{Owner: "corp.", KeyTag: ds.KeyTag, Algorithm: ds.Algorithm, DigestType: ds.DigestType, Digest: ds.Digest})
		return &TestResolver{
			ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
				rr := dns.Copy(key)
				if q.Question[0].Qtype == dns.TypeA {
					rr = &dns.A{Hdr: dns.RR_Header{Name: "corp.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IP{192, 0, 2, 1}}
				}
				sig := &dns.RRSIG{
					Hdr:        dns.RR_Header{Name: "corp.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
					Algorithm:  key.Algorithm,
					SignerName: "corp.",
					KeyTag:     key.KeyTag(),
					Inception:  uint32(time.Now().Add(-time.Hour).Unix()),
					Expiration: uint32(time.Now().Add(time.Hour).Unix()),
				}
				if err := sig.Sign(priv.(crypto.Signer), []dns.RR{rr}); err != nil {
					return nil, err
				}
				a := new(dns.Msg)
				a.SetReply(q)
				a.Answer = []dns.RR{rr, sig}
				return a, nil
			},
		}
	}
	internal, err := NewRoute("", "", nil, nil, "", "", "10.0.0.0/8", "", "", "", "", newUpstream())
	require.NoError(t, err)
	external, err := NewRoute("", "", nil, nil, "", "", "", "", "", "", "", newUpstream())
	require.NoError(t, err)
	router := NewRouter("test-dnssec-router")
	router.Add(internal, external)
	v, err := NewDNSSECValidator("test-dnssec-routes", router, DNSSECValidatorOptions{TrustAnchors: anchors})
	require.NoError(t, err)

	for _, client := range []net.IP{{10, 0, 0, 1}, {192, 0, 2, 100}, {10, 0, 0, 1}} {
		q := new(dns.Msg)
		q.SetQuestion("corp.", dns.TypeA)
		a, err := v.Resolve(q, ClientInfo{SourceIP: client})
		require.NoError(t, err)
		require.Equal(t, dns.RcodeSuccess, a.Rcode, client.String())
		require.True(t, a.AuthenticatedData, client.String())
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

// Responses with NOERROR or NXDOMAIN in the header must not get past the
// validator by having an extended RCODE.
func TestDNSSECValidatorExtendedRcode(t *testing.T) {
	tests := map[string]struct {
		rcode  int // Header and extended RCODE
		opt    DNSSECValidatorOptions
		expect int
	}{
		"NOERROR in header":           {dns.RcodeBadVers, DNSSECValidatorOptions{}, dns.RcodeServerFailure},
		"NXDOMAIN in header":          {dns.RcodeNameError | 1<<4, DNSSECValidatorOptions{}, dns.RcodeServerFailure},
		"NOERROR in header, log-only": {dns.RcodeBadVers, DNSSECValidatorOptions{LogOnly: true}, dns.RcodeBadVers},
		"failure in header":           {dns.RcodeBadCookie, DNSSECValidatorOptions{}, dns.RcodeBadCookie},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			upstream := &TestResolver{
				ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					a := new(dns.Msg)
					a.SetReply(q)
					if q.Question[0].Qtype == dns.TypeA {
						rr, _ := dns.NewRR("example.com. 300 IN A 192.0.2.66")
						a.Answer = []dns.RR{rr}

						// Clients don't agree on which OPT record to read
						a.SetEdns0(4096, true)
						a.SetEdns0(4096, true)
						a.Rcode = test.rcode
					}

					// Split the RCODE between header and OPT, like on the wire
					b, err := a.Pack()
					require.NoError(t, err)
					a = new(dns.Msg)
					require.NoError(t, a.Unpack(b))
					return a, nil
				},
			}
			v, err := NewDNSSECValidator("test", upstream, test.opt)
			require.NoError(t, err)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			q.SetEdns0(1232, false)
			a, err := v.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, test.expect, a.Rcode)
			require.Equal(t, test.expect == dns.RcodeServerFailure, len(a.Answer) == 0)
			require.False(t, a.AuthenticatedData)
		})
	}
}
