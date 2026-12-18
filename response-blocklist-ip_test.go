package rdns

import (
	"errors"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Records in the sections of a response, in the format of a zone file.
type testRecords struct {
	answer, ns, extra []string
}

func (r testRecords) resolver(t *testing.T, rcode int) *TestResolver {
	t.Helper()
	parse := func(records []string) []dns.RR {
		var rrs []dns.RR
		for _, s := range records {
			rr, err := dns.NewRR("example.com. 60 IN " + s)
			require.NoError(t, err)
			rrs = append(rrs, rr)
		}
		return rrs
	}
	answer, ns, extra := parse(r.answer), parse(r.ns), parse(r.extra)
	return &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a := responseWithCode(q, rcode)
		a.Answer, a.Ns, a.Extra = answer, ns, extra
		return a.Copy(), nil
	}}
}

func (r testRecords) require(t *testing.T, a *dns.Msg) {
	t.Helper()
	expected, err := r.resolver(t, a.Rcode).Resolve(a, ClientInfo{})
	require.NoError(t, err)
	a = a.Copy() // Same as in the resolver, so sections without records are equal
	require.Equal(t, expected.Answer, a.Answer)
	require.Equal(t, expected.Ns, a.Ns)
	require.Equal(t, expected.Extra, a.Extra)
}

func testResponseQuery() *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	return q
}

func blockedTemplate(t *testing.T) *EDNS0EDETemplate {
	t.Helper()
	tpl, err := NewEDNS0EDETemplate(dns.ExtendedErrorCodeBlocked, "{{ .Blocklist }} {{ .BlocklistRule }}")
	require.NoError(t, err)
	return tpl
}

// requireBlocked checks for an NXDOMAIN response with an extended error made by blockedTemplate.
func requireBlocked(t *testing.T, text string, a *dns.Msg) {
	t.Helper()
	require.Equal(t, dns.RcodeNameError, a.Rcode)
	require.Equal(t, testResponseQuery().Question, a.Question)
	require.Empty(t, a.Answer)
	require.Empty(t, a.Ns)
	require.Len(t, a.Extra, 1)
	require.Equal(t, []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeBlocked, ExtraText: text}}, a.IsEdns0().Option)
}

func TestResponseBlocklistIP(t *testing.T) {
	db, err := NewCidrDB("testlist", NewStaticLoader([]string{"192.0.2.0/24", "2001:db8::/32"}))
	require.NoError(t, err)

	tests := map[string]struct {
		records  testRecords
		rcode    int
		inverted bool
		blocked  string // Rule, not blocked if empty
	}{
		"no match":     {records: testRecords{answer: []string{"A 198.51.100.1", "AAAA 2001:db9::1"}}},
		"ip4":          {records: testRecords{answer: []string{"A 192.0.2.1"}}, blocked: "192.0.2.0/24"},
		"ip6":          {records: testRecords{answer: []string{"AAAA 2001:db8::1"}}, blocked: "2001:db8::/32"},
		"one of many":  {records: testRecords{answer: []string{"CNAME other.", "A 198.51.100.1", "A 192.0.2.1"}}, blocked: "192.0.2.0/24"},
		"authority":    {records: testRecords{ns: []string{"A 192.0.2.1"}}, blocked: "192.0.2.0/24"},
		"additional":   {records: testRecords{answer: []string{"MX 10 other."}, extra: []string{"A 192.0.2.1"}}, blocked: "192.0.2.0/24"},
		"no addresses": {records: testRecords{answer: []string{"MX 10 other."}}},
		"empty":        {},
		"nxdomain":     {records: testRecords{answer: []string{"A 192.0.2.1"}}, rcode: dns.RcodeNameError, blocked: "192.0.2.0/24"},
		"servfail":     {records: testRecords{ns: []string{"SOA ns. mbox. 1 2 3 4 5"}}, rcode: dns.RcodeServerFailure},

		"https":                     {records: testRecords{answer: []string{"HTTPS 1 . alpn=h2 ipv4hint=198.51.100.1 ipv6hint=2001:db9::1"}}},
		"https, ip4":                {records: testRecords{answer: []string{"HTTPS 1 . alpn=h2 ipv4hint=198.51.100.1,192.0.2.1"}}, blocked: "192.0.2.0/24"},
		"https, ip6":                {records: testRecords{answer: []string{"HTTPS 1 . alpn=h2 ipv4hint=198.51.100.1 ipv6hint=2001:db8::1"}}, blocked: "2001:db8::/32"},
		"svcb":                      {records: testRecords{answer: []string{"SVCB 1 . ipv4hint=192.0.2.1"}}, blocked: "192.0.2.0/24"},
		"https, inverted":           {inverted: true, records: testRecords{answer: []string{"HTTPS 1 . alpn=h2 ipv4hint=192.0.2.1"}}},
		"https, inverted, no match": {inverted: true, records: testRecords{answer: []string{"HTTPS 1 . ipv4hint=192.0.2.1,198.51.100.1"}}, blocked: "none"},
		"https, inverted, no hints": {inverted: true, records: testRecords{answer: []string{"HTTPS 1 . alpn=h2"}}},

		"inverted, match":        {inverted: true, records: testRecords{answer: []string{"A 192.0.2.1"}}},
		"inverted, no match":     {inverted: true, records: testRecords{answer: []string{"A 198.51.100.1"}}, blocked: "none"},
		"inverted, one of many":  {inverted: true, records: testRecords{answer: []string{"A 192.0.2.1", "A 198.51.100.1"}}, blocked: "none"},
		"inverted, no addresses": {inverted: true, records: testRecords{answer: []string{"MX 10 other."}}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			opt := ResponseBlocklistIPOptions{
				BlocklistDB:      db,
				Inverted:         test.inverted,
				EDNS0EDETemplate: blockedTemplate(t),
			}
			upstream := test.records.resolver(t, test.rcode)
			r, err := NewResponseBlocklistIP("test-rbi", upstream, opt)
			require.NoError(t, err)
			a, err := r.Resolve(testResponseQuery(), ClientInfo{})
			require.NoError(t, err)
			switch test.blocked {
			case "":
				require.Equal(t, test.rcode, a.Rcode)
				test.records.require(t, a)
			case "none":
				requireBlocked(t, " ", a)
			default:
				requireBlocked(t, "testlist "+test.blocked, a)
			}

			// With an alternative resolver
			alternative := testRecords{answer: []string{"A 203.0.113.1"}}
			opt.BlocklistResolver = alternative.resolver(t, dns.RcodeSuccess)
			r, err = NewResponseBlocklistIP("test-rbi", upstream, opt)
			require.NoError(t, err)
			a, err = r.Resolve(testResponseQuery(), ClientInfo{})
			require.NoError(t, err)
			if test.blocked == "" {
				test.records.require(t, a)
			} else {
				alternative.require(t, a)
			}
		})
	}
}

// Filtering keeps what does not match, in the order it arrived, and leaves
// records that carry no address alone.
func TestResponseBlocklistIPFilter(t *testing.T) {
	db, err := NewCidrDB("testlist", NewStaticLoader([]string{"192.0.2.0/24", "2001:db8::/32"}))
	require.NoError(t, err)

	const soa = "SOA ns. mbox. 1 2 3 4 5"
	tests := map[string]struct {
		inverted bool
		in, out  testRecords
		blocked  string // Text of the extended error
	}{
		"no match": {
			in:  testRecords{answer: []string{"CNAME other.", "A 198.51.100.1", "A 198.51.100.2"}},
			out: testRecords{answer: []string{"CNAME other.", "A 198.51.100.1", "A 198.51.100.2"}},
		},
		"first": {
			in:  testRecords{answer: []string{"A 192.0.2.1", "CNAME other.", "A 198.51.100.1"}},
			out: testRecords{answer: []string{"CNAME other.", "A 198.51.100.1"}},
		},
		"middle": {
			in:  testRecords{answer: []string{"A 198.51.100.1", "A 192.0.2.1", "A 198.51.100.2"}},
			out: testRecords{answer: []string{"A 198.51.100.1", "A 198.51.100.2"}},
		},
		"last": {
			in:  testRecords{answer: []string{"AAAA 2001:db9::1", "AAAA 2001:db8::1"}},
			out: testRecords{answer: []string{"AAAA 2001:db9::1"}},
		},
		"all addresses": {
			in:  testRecords{answer: []string{"CNAME other.", "A 192.0.2.1", "A 192.0.2.2"}},
			out: testRecords{answer: []string{"CNAME other."}},
		},
		"everything": {
			in:      testRecords{answer: []string{"A 192.0.2.1", "A 192.0.2.2"}},
			blocked: "testlist 192.0.2.0/24",
		},
		"other sections": {
			in:  testRecords{answer: []string{"MX 10 other."}, ns: []string{"A 192.0.2.1", soa}, extra: []string{"A 192.0.2.1", "A 198.51.100.1"}},
			out: testRecords{answer: []string{"MX 10 other."}, ns: []string{soa}, extra: []string{"A 198.51.100.1"}},
		},
		"no answer": {
			in:  testRecords{ns: []string{soa}},
			out: testRecords{ns: []string{soa}},
		},
		"https": {
			in:  testRecords{answer: []string{"HTTPS 1 . alpn=h2 ipv4hint=198.51.100.1,192.0.2.1 ipv6hint=2001:db8::1,2001:db9::1"}},
			out: testRecords{answer: []string{"HTTPS 1 . alpn=h2 ipv4hint=198.51.100.1 ipv6hint=2001:db9::1"}},
		},
		"https, all addresses": {
			in:  testRecords{answer: []string{"HTTPS 1 . alpn=h2 ipv4hint=192.0.2.1,192.0.2.2 port=1"}},
			out: testRecords{answer: []string{"HTTPS 1 . alpn=h2 port=1"}},
		},
		"https, all parameters": {
			in:  testRecords{answer: []string{"HTTPS 1 . ipv4hint=192.0.2.1 ipv6hint=2001:db8::1"}},
			out: testRecords{answer: []string{"HTTPS 1 ."}},
		},
		"https, mandatory": {
			in:  testRecords{answer: []string{"HTTPS 1 . mandatory=alpn,ipv4hint alpn=h2 ipv4hint=192.0.2.1"}},
			out: testRecords{answer: []string{"HTTPS 1 . mandatory=alpn alpn=h2"}},
		},
		"https, only mandatory": {
			in:  testRecords{answer: []string{"HTTPS 1 . mandatory=ipv4hint alpn=h2 ipv4hint=192.0.2.1"}},
			out: testRecords{answer: []string{"HTTPS 1 . alpn=h2"}},
		},
		"https, several": {
			in:  testRecords{answer: []string{"HTTPS 1 . ipv4hint=198.51.100.1", "HTTPS 2 . ipv4hint=192.0.2.1", "HTTPS 3 . ipv4hint=198.51.100.2"}},
			out: testRecords{answer: []string{"HTTPS 1 . ipv4hint=198.51.100.1", "HTTPS 2 .", "HTTPS 3 . ipv4hint=198.51.100.2"}},
		},
		"svcb": {
			in:  testRecords{answer: []string{"SVCB 1 . alpn=h2 ipv4hint=198.51.100.1,192.0.2.1"}},
			out: testRecords{answer: []string{"SVCB 1 . alpn=h2 ipv4hint=198.51.100.1"}},
		},
		"https, inverted": {
			inverted: true,
			in:       testRecords{answer: []string{"HTTPS 1 . alpn=h2 ipv4hint=198.51.100.1,192.0.2.1"}},
			out:      testRecords{answer: []string{"HTTPS 1 . alpn=h2 ipv4hint=192.0.2.1"}},
		},
		"inverted": {
			inverted: true,
			in:       testRecords{answer: []string{"CNAME other.", "A 192.0.2.1", "A 198.51.100.1"}},
			out:      testRecords{answer: []string{"CNAME other.", "A 192.0.2.1"}},
		},
		"inverted, everything": {
			inverted: true,
			in:       testRecords{answer: []string{"A 198.51.100.1"}},
			blocked:  " ",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			opt := ResponseBlocklistIPOptions{BlocklistDB: db, Filter: true, Inverted: test.inverted, EDNS0EDETemplate: blockedTemplate(t)}
			upstream := test.in.resolver(t, dns.RcodeSuccess)
			r, err := NewResponseBlocklistIP("test-rbi", upstream, opt)
			require.NoError(t, err)
			a, err := r.Resolve(testResponseQuery(), ClientInfo{})
			require.NoError(t, err)
			if test.blocked != "" {
				requireBlocked(t, test.blocked, a)
			} else {
				require.Equal(t, dns.RcodeSuccess, a.Rcode)
				test.out.require(t, a)
			}

			// With an alternative resolver
			alternative := testRecords{answer: []string{"A 203.0.113.1"}}
			opt.BlocklistResolver = alternative.resolver(t, dns.RcodeSuccess)
			r, err = NewResponseBlocklistIP("test-rbi", upstream, opt)
			require.NoError(t, err)
			a, err = r.Resolve(testResponseQuery(), ClientInfo{})
			require.NoError(t, err)
			if test.blocked != "" {
				alternative.require(t, a)
			} else {
				test.out.require(t, a)
			}
		})
	}
}

// There's nothing to check if the query failed or was dropped.
func TestResponseBlocklistNoResponse(t *testing.T) {
	for _, expected := range []error{nil, errors.New("failed")} {
		upstream := &TestResolver{ResolveFunc: func(*dns.Msg, ClientInfo) (*dns.Msg, error) { return nil, expected }}
		ip, err := NewResponseBlocklistIP("test-rbi", upstream, ResponseBlocklistIPOptions{})
		require.NoError(t, err)
		filter, err := NewResponseBlocklistIP("test-rbi", upstream, ResponseBlocklistIPOptions{Filter: true})
		require.NoError(t, err)
		name, err := NewResponseBlocklistName("test-rbn", upstream, ResponseBlocklistNameOptions{})
		require.NoError(t, err)
		for _, r := range []Resolver{ip, filter, name} {
			a, err := r.Resolve(testResponseQuery(), ClientInfo{})
			require.Nil(t, a)
			require.Equal(t, expected, err)
		}
	}
}
