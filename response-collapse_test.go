package rdns

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestResponseCollapse(t *testing.T) {
	chain := []string{
		"example.com. 60 IN CNAME a.test.",
		"a.test. 60 IN CNAME b.test.",
		"b.test. 60 IN A 192.0.2.1",
		"b.test. 60 IN A 192.0.2.2",
		"b.test. 60 CH A 192.0.2.3",
	}
	tests := map[string]struct {
		qtype  uint16
		rcode  int
		answer []string
		// Expected response
		collapsedRcode int
		collapsed      []string
	}{
		"chain":    {dns.TypeA, dns.RcodeSuccess, chain, dns.RcodeSuccess, []string{"example.com. 60 IN A 192.0.2.1", "example.com. 60 IN A 192.0.2.2"}},
		"no chain": {dns.TypeA, dns.RcodeSuccess, []string{"example.com. 60 IN A 192.0.2.1"}, dns.RcodeSuccess, []string{"example.com. 60 IN A 192.0.2.1"}},
		"short alias": {dns.TypeA, dns.RcodeSuccess, []string{"example.com. 60 IN CNAME a.test.", "a.test. 5 IN CNAME b.test.", "b.test. 3600 IN A 192.0.2.1", "b.test. 1 IN A 192.0.2.2"},
			dns.RcodeSuccess, []string{"example.com. 5 IN A 192.0.2.1", "example.com. 1 IN A 192.0.2.2"}},
		"nothing left": {dns.TypeAAAA, dns.RcodeSuccess, chain, dns.RcodeRefused, nil},
		"failure":      {dns.TypeA, dns.RcodeNameError, chain[:1], dns.RcodeNameError, chain[:1]},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
				a := responseWithCode(q, test.rcode)
				var err error
				a.Answer, err = parseRecords(test.answer)
				return a, err
			}}
			r := NewResponseCollapse("test-collapse", upstream, ResponseCollapseOptions{NullRCode: dns.RcodeRefused})
			q := new(dns.Msg)
			q.SetQuestion("example.com.", test.qtype)
			a, err := r.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, test.collapsedRcode, a.Rcode)
			expected, err := parseRecords(test.collapsed)
			require.NoError(t, err)
			require.Equal(t, expected, a.Answer)
		})
	}
}
