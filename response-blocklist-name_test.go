package rdns

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestResponseBlocklistName(t *testing.T) {
	domains, err := NewDomainDB("testlist", NewStaticLoader([]string{".evil.test"}))
	require.NoError(t, err)
	regexps, err := NewRegexpDB("testlist", NewStaticLoader([]string{`evil`, `alpn=h3`, `^\.$`}))
	require.NoError(t, err)
	multi, err := NewMultiDB(domains, regexps)
	require.NoError(t, err)

	tests := map[string]struct {
		db       BlocklistDB // Defaults to domains
		records  testRecords
		inverted bool
		blocked  string // Rule, not blocked if empty
	}{
		"no match":   {records: testRecords{answer: []string{"CNAME good.test.", "A 192.0.2.1"}}},
		"empty":      {},
		"cname":      {records: testRecords{answer: []string{"CNAME a.evil.test."}}, blocked: ".evil.test"},
		"case":       {records: testRecords{answer: []string{"CNAME A.Evil.Test."}}, blocked: ".evil.test"},
		"mx":         {records: testRecords{answer: []string{"MX 10 a.evil.test."}}, blocked: ".evil.test"},
		"ns":         {records: testRecords{answer: []string{"NS a.evil.test."}}, blocked: ".evil.test"},
		"ptr":        {records: testRecords{answer: []string{"PTR a.evil.test."}}, blocked: ".evil.test"},
		"srv":        {records: testRecords{answer: []string{"SRV 1 2 3 a.evil.test."}}, blocked: ".evil.test"},
		"txt":        {records: testRecords{answer: []string{`TXT "a b" "evil c"`}}, db: regexps, blocked: "evil"},
		"txt, split": {records: testRecords{answer: []string{`TXT "ev" "il"`}}, db: regexps, blocked: "evil"},
		"many":       {records: testRecords{answer: []string{"CNAME good.test.", "CNAME a.evil.test.", "A 192.0.2.1"}}, blocked: ".evil.test"},
		"authority":  {records: testRecords{ns: []string{"SOA a.evil.test. mbox. 1 2 3 4 5"}}, blocked: ".evil.test"},
		"additional": {records: testRecords{extra: []string{"NS a.evil.test."}}, blocked: ".evil.test"},

		"https alias":                      {records: testRecords{answer: []string{"HTTPS 0 a.evil.test."}}, blocked: ".evil.test"},
		"https":                            {records: testRecords{answer: []string{"HTTPS 1 a.evil.test. alpn=h2"}}, blocked: ".evil.test"},
		"https, no match":                  {records: testRecords{answer: []string{"HTTPS 1 . alpn=h2"}}},
		"https, parameter":                 {records: testRecords{answer: []string{"HTTPS 1 . port=1 alpn=h3"}}, db: regexps, blocked: "alpn=h3"},
		"https, other parameter":           {records: testRecords{answer: []string{"HTTPS 1 . alpn=h2"}}, db: regexps},
		"https, name parameter":            {records: testRecords{answer: []string{"HTTPS 1 good.test. key65000=a.evil.test"}}},
		"https, multiple lists, name":      {records: testRecords{answer: []string{"HTTPS 1 a.evil.test. alpn=h2"}}, db: multi, blocked: ".evil.test"},
		"https, multiple lists, parameter": {records: testRecords{answer: []string{"HTTPS 1 . alpn=h3"}}, db: multi, blocked: "alpn=h3"},
		"https, multiple lists, no match":  {records: testRecords{answer: []string{"HTTPS 1 . alpn=h2"}}, db: multi},
		"svcb":                             {records: testRecords{answer: []string{"SVCB 1 a.evil.test. alpn=h2"}}, blocked: ".evil.test"},

		"inverted, match":           {inverted: true, records: testRecords{answer: []string{"CNAME a.evil.test.", "HTTPS 1 a.evil.test. alpn=h2"}}},
		"inverted, no match":        {inverted: true, records: testRecords{answer: []string{"CNAME a.evil.test.", "CNAME good.test."}}, blocked: "none"},
		"inverted, https":           {inverted: true, records: testRecords{answer: []string{"HTTPS 1 good.test. alpn=h2"}}, blocked: "none"},
		"inverted, https parameter": {inverted: true, records: testRecords{answer: []string{"HTTPS 1 good.test. key65000=a.evil.test"}}, blocked: "none"},
		"inverted, no names":        {inverted: true, records: testRecords{answer: []string{"A 192.0.2.1"}}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			opt := ResponseBlocklistNameOptions{
				BlocklistDB:      domains,
				Inverted:         test.inverted,
				EDNS0EDETemplate: blockedTemplate(t),
			}
			if test.db != nil {
				opt.BlocklistDB = test.db
			}
			upstream := test.records.resolver(t, dns.RcodeSuccess)
			r, err := NewResponseBlocklistName("test-rbn", upstream, opt)
			require.NoError(t, err)
			a, err := r.Resolve(testResponseQuery(), ClientInfo{})
			require.NoError(t, err)
			switch test.blocked {
			case "":
				require.Equal(t, dns.RcodeSuccess, a.Rcode)
				test.records.require(t, a)
			case "none":
				requireBlocked(t, " ", a)
			default:
				requireBlocked(t, "testlist "+test.blocked, a)
			}

			// With an alternative resolver
			alternative := testRecords{answer: []string{"A 203.0.113.1"}}
			opt.BlocklistResolver = alternative.resolver(t, dns.RcodeSuccess)
			r, err = NewResponseBlocklistName("test-rbn", upstream, opt)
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

// Regular expressions are not used on responses with a lot of text.
func TestResponseBlocklistNameTextLimit(t *testing.T) {
	regexps, err := NewRegexpDB("regexps", NewStaticLoader([]string{"evil"}))
	require.NoError(t, err)
	domains, err := NewDomainDB("domains", NewStaticLoader([]string{"evil.test"}))
	require.NoError(t, err)
	multi, err := NewMultiDB(domains, regexps)
	require.NoError(t, err)

	tests := map[string]struct {
		db      BlocklistDB
		records int
		rcode   int
	}{
		"regexp":        {regexps, 260, dns.RcodeSuccess},
		"regexp, large": {regexps, 270, dns.RcodeServerFailure},
		"multi, large":  {multi, 270, dns.RcodeServerFailure},
		"domain, large": {domains, 270, dns.RcodeSuccess},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			txt := fmt.Sprintf("TXT %q", strings.Repeat("a", 250))
			upstream := testRecords{answer: slices.Repeat([]string{txt}, test.records)}.resolver(t, dns.RcodeSuccess)
			r, err := NewResponseBlocklistName("test-rbn", upstream, ResponseBlocklistNameOptions{BlocklistDB: test.db})
			require.NoError(t, err)
			a, err := r.Resolve(testResponseQuery(), ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, test.rcode, a.Rcode)
		})
	}
}
