package main

import (
	"sync/atomic"
	"testing"

	rdns "github.com/folbricht/routedns"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A resolver that answers everything and counts what it was asked.
type countingResolver struct {
	name string
	hits atomic.Int64
}

func (r *countingResolver) Resolve(q *dns.Msg, ci rdns.ClientInfo) (*dns.Msg, error) {
	r.hits.Add(1)
	a := new(dns.Msg)
	a.SetReply(q)
	return a, nil
}

func (r *countingResolver) String() string { return r.name }

// A static allowlist is compiled in allowlist-format, not in the blocklist's.
// Read as a regexp, "allowed.com" also matches names that merely contain it,
// which is what sends an unrelated name to the allowlist resolver here.
func TestBlocklistAllowlistFormat(t *testing.T) {
	upstream := &countingResolver{name: "upstream"}
	allow := &countingResolver{name: "allow"}

	resolvers := map[string]rdns.Resolver{"upstream": upstream, "allow": allow}
	err := instantiateGroup("bl", group{
		Type:              "blocklist-v2",
		Resolvers:         []string{"upstream"},
		Blocklist:         []string{"blocked.com"},
		Allowlist:         []string{"allowed.com"},
		AllowlistFormat:   "domain",
		AllowListResolver: "allow",
	}, resolvers)
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("notallowedxcom.", dns.TypeA)
	_, err = resolvers["bl"].Resolve(q, rdns.ClientInfo{})
	require.NoError(t, err)
	require.Zero(t, allow.hits.Load(), "unrelated name matched the allowlist")
	require.Equal(t, int64(1), upstream.hits.Load())

	// The allowlist still does its job for the name it names.
	q.SetQuestion("allowed.com.", dns.TypeA)
	_, err = resolvers["bl"].Resolve(q, rdns.ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, int64(1), allow.hits.Load())
}

// Without allowlist-format the list keeps being read in the blocklist's
// format, which is how such a config has always behaved.
func TestBlocklistAllowlistFormatDefaultsToBlocklist(t *testing.T) {
	upstream := &countingResolver{name: "upstream"}
	allow := &countingResolver{name: "allow"}

	resolvers := map[string]rdns.Resolver{"upstream": upstream, "allow": allow}
	err := instantiateGroup("bl", group{
		Type:              "blocklist-v2",
		Resolvers:         []string{"upstream"},
		BlocklistFormat:   "domain",
		Blocklist:         []string{"blocked.com"},
		Allowlist:         []string{"allowed.com"},
		AllowListResolver: "allow",
	}, resolvers)
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("notallowedxcom.", dns.TypeA)
	_, err = resolvers["bl"].Resolve(q, rdns.ClientInfo{})
	require.NoError(t, err)
	require.Zero(t, allow.hits.Load())
}

// The extended error in the configuration is used by all groups that support it.
func TestExtendedError(t *testing.T) {
	resolvers := make(map[string]rdns.Resolver)
	require.NoError(t, instantiateGroup("upstream", group{
		Type:   "static-responder",
		Answer: []string{"example.com. 60 IN CNAME blocked.com.", "blocked.com. 60 IN A 192.0.2.1"},
	}, resolvers))

	tests := map[string]struct {
		resolvers, blocklist []string
		text                 string
	}{
		"blocklist-v2":            {[]string{"upstream"}, []string{"example.com"}, "example.com. example.com"},
		"response-blocklist-ip":   {[]string{"upstream"}, []string{"192.0.2.0/24"}, "example.com. 192.0.2.0/24"},
		"response-blocklist-name": {[]string{"upstream"}, []string{"blocked.com"}, "example.com. blocked.com"},
		"static-responder":        {text: "example.com. "},
		"static-template":         {text: "example.com. "},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			g := group{Type: name, Resolvers: test.resolvers, Blocklist: test.blocklist}
			g.EDNS0EDE.Code = dns.ExtendedErrorCodeBlocked
			g.EDNS0EDE.Text = "{{ .Question }} {{ .BlocklistRule }}"
			require.NoError(t, instantiateGroup(name, g, resolvers))

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			a, err := resolvers[name].Resolve(q, rdns.ClientInfo{})
			require.NoError(t, err)
			require.NotNil(t, a.IsEdns0())
			require.Equal(t, []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeBlocked, ExtraText: test.text}}, a.IsEdns0().Option)
		})
	}
}

// Names of lists can be sent to clients, they don't have credentials.
func TestListName(t *testing.T) {
	tests := []struct {
		list list
		name string
	}{
		{list{Source: "/etc/lists/a b?.txt"}, "/etc/lists/a b?.txt"},
		{list{Source: "https://example.com/list.txt"}, "https://example.com/list.txt"},
		{list{Source: "https://user:secret@example.com:8443/list.txt?token=secret#secret"}, "https://example.com:8443/list.txt"},
		{list{Name: "ads", Source: "https://example.com/list.txt"}, "ads"},
		{list{}, ""},
	}
	for _, test := range tests {
		require.Equal(t, test.name, listName(test.list))
	}
}
