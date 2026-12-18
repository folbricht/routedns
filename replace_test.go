package rdns

import (
	"errors"
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestReplace(t *testing.T) {
	var ci ClientInfo
	var actualQueryName string
	r := &TestResolver{
		ResolveFunc: func(req *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			actualQueryName = req.Question[0].Name
			a := new(dns.Msg)
			a.SetReply(req)
			a.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{
						Name:   req.Question[0].Name,
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    3600,
					},
					A: net.ParseIP("127.0.0.1"),
				},
			}
			return a, nil
		},
	}

	exp := []ReplaceOperation{
		{From: `^my\.(.*)`, To: `your.${1}`},
	}

	b, err := NewReplace("test-replace", r, exp...)
	require.NoError(t, err)

	// First query without any expected modifications
	q := new(dns.Msg)
	q.SetQuestion("test.com.", dns.TypeA)
	a, err := b.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, "test.com.", a.Answer[0].Header().Name)
	require.Equal(t, "test.com.", actualQueryName)

	// Now with modifications. The resolved name should be replaced
	// while in the reponse we should see the original name again.
	q.SetQuestion("my.test.com.", dns.TypeA)
	a, err = b.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, "my.test.com.", a.Answer[0].Header().Name)
	require.Equal(t, "my.test.com.", a.Question[0].Name)
	require.Equal(t, "your.test.com.", actualQueryName)

	// The names in responses from a cache or request-dedup are in lower case
	b, err = NewReplace("test-replace", NewRequestDedup("test-dedup", r), exp...)
	require.NoError(t, err)
	q.SetQuestion("my.TEST.com.", dns.TypeA)
	a, err = b.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, "my.TEST.com.", a.Answer[0].Header().Name)
	require.Equal(t, "my.TEST.com.", a.Question[0].Name)
}

// On an upstream error, Replace must not leave the caller's query mutated
// with the rewritten (internal) name. A listener reuses that same message to
// build the SERVFAIL response, so a leaked name would be disclosed to the
// unauthenticated client.
func TestReplaceErrorDoesNotLeakName(t *testing.T) {
	var ci ClientInfo
	var actualQueryName string
	r := &TestResolver{
		ResolveFunc: func(req *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			actualQueryName = req.Question[0].Name
			return nil, errors.New("upstream failure")
		},
	}

	exp := []ReplaceOperation{
		{From: `^my\.(.*)`, To: `your.${1}`},
	}

	b, err := NewReplace("test-replace", r, exp...)
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("my.test.com.", dns.TypeA)

	a, err := b.Resolve(q, ci)
	require.Error(t, err)
	require.Nil(t, a)

	// The rewrite still happened upstream...
	require.Equal(t, "your.test.com.", actualQueryName)
	// ...but the caller's message must be untouched so the SERVFAIL built
	// from it doesn't disclose the internal name.
	require.Equal(t, "my.test.com.", q.Question[0].Name)
}

// Names in the zone of the new name are not sent to clients, but negative
// responses can still be cached.
func TestReplaceAuthority(t *testing.T) {
	upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetRcode(q, dns.RcodeNameError)
		var err error
		a.Ns, err = parseRecords([]string{
			"internal.test. 300 IN SOA ns.internal.test. admin.internal.test. 1 2 3 4 60",
			"internal.test. 300 IN NS ns.internal.test.",
		})
		require.NoError(t, err)
		a.Extra, err = parseRecords([]string{"ns.internal.test. 300 IN A 192.0.2.1"})
		require.NoError(t, err)
		a.SetEdns0(1232, false)
		return a, nil
	}}
	r, err := NewReplace("test-replace", upstream, ReplaceOperation{From: `\.example\.com\.$`, To: ".internal.test."})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("host.example.com.", dns.TypeA)
	a, err := r.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.NotContains(t, a.String(), "internal")
	require.Len(t, a.Ns, 1)
	require.Equal(t, "host.example.com.\t300\tIN\tSOA\t. . 1 2 3 4 60", a.Ns[0].String())
	require.Len(t, a.Extra, 1)
	require.NotNil(t, a.IsEdns0())

	// Responses to other queries are not changed
	q.SetQuestion("host.internal.test.", dns.TypeA)
	a, err = r.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Len(t, a.Ns, 2)
	require.Len(t, a.Extra, 2)
}
