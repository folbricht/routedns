package rdns

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestStaticTemplateResolver(t *testing.T) {
	ede, err := NewEDNS0EDETemplate(dns.ExtendedErrorCodeBlocked, "{{ .Question }}")
	require.NoError(t, err)
	r, err := NewStaticTemplateResolver("test-static-template", StaticResolverOptions{
		Answer: []string{
			`{{ .Question }} 60 {{ .QuestionClass }} A {{ replaceAll (index (split .Question ".") 0) "-" "." }}`,
			`{{ if eq .QuestionType "AAAA" }}{{ .Question }} 60 IN AAAA 2001:db8::1{{ end }}`,
		},
		NS:               []string{`{{ .Question }} 60 IN NS ns.{{ .Question }}`},
		Extra:            []string{`ns.{{ .Question }} 60 IN A 192.0.2.2`},
		RCode:            dns.RcodeNameError,
		Truncate:         true,
		EDNS0EDETemplate: ede,
	})
	require.NoError(t, err)

	tests := []struct {
		name   string
		qtype  uint16
		answer []string
	}{
		{"192-0-2-1.test.", dns.TypeA, []string{"192.0.2.1"}},
		{"192-0-2-1.test.", dns.TypeAAAA, []string{"192.0.2.1", "2001:db8::1"}},
		// Output of the template that isn't valid is left out
		{"not-an-address.test.", dns.TypeA, nil},
		{"not-an-address.test.", dns.TypeAAAA, []string{"2001:db8::1"}},
	}
	for _, test := range tests {
		q := new(dns.Msg)
		q.SetQuestion(test.name, test.qtype)
		a, err := r.Resolve(q, ClientInfo{})
		require.NoError(t, err)
		_, err = a.Pack()
		require.NoError(t, err)

		require.Equal(t, q.Id, a.Id)
		require.Equal(t, q.Question, a.Question)
		require.Equal(t, dns.RcodeNameError, a.Rcode)
		require.True(t, a.Truncated)
		var answer []string
		for _, rr := range a.Answer {
			require.Equal(t, test.name, rr.Header().Name)
			answer = append(answer, dns.Field(rr, 1))
		}
		require.Equal(t, test.answer, answer, "%+v", test)
		require.Len(t, a.Ns, 1)
		require.Equal(t, "ns."+test.name, a.Ns[0].(*dns.NS).Ns)
		require.Len(t, a.Extra, 2)
		require.Equal(t, "ns."+test.name, a.Extra[0].Header().Name)
		require.Equal(t, test.name, a.IsEdns0().Option[0].(*dns.EDNS0_EDE).ExtraText)
	}
}

func TestStaticTemplateResolverInvalidTemplate(t *testing.T) {
	for _, opt := range []StaticResolverOptions{
		{Answer: []string{"{{ .Question"}},
		{NS: []string{"{{ .Question"}},
		{Extra: []string{"{{ .Question"}},
	} {
		_, err := NewStaticTemplateResolver("test-static-template", opt)
		require.Error(t, err)
	}
}
