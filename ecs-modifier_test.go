package rdns

import (
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func ecsOption(family uint16, ip string, mask uint8) *dns.EDNS0_SUBNET {
	return &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        family,
		SourceNetmask: mask,
		Address:       net.ParseIP(ip),
	}
}

func TestECSModifier(t *testing.T) {
	client4 := net.ParseIP("192.0.2.123")
	client6 := net.ParseIP("2001:db8:1:2:3::1")
	fixed := net.ParseIP("198.51.100.7")
	existing := ecsOption(1, "203.0.113.5", 32)

	tests := map[string]struct {
		modifier ECSModifierFunc
		clientIP net.IP
		query    *dns.EDNS0_SUBNET
		expected string // address/source-netmask/scope, empty if there should be no option
	}{
		"none":                          {nil, client4, existing, "203.0.113.5/32/0"},
		"delete":                        {ECSModifierDelete, client4, existing, ""},
		"delete, no option":             {ECSModifierDelete, client4, nil, ""},
		"add ip4":                       {ECSModifierAdd(nil, 24, 56), client4, nil, "192.0.2.0/24/0"},
		"add ip6":                       {ECSModifierAdd(nil, 24, 56), client6, nil, "[2001:db8:1::]/56/0"},
		"add fixed":                     {ECSModifierAdd(fixed, 24, 56), client6, nil, "198.51.100.0/24/0"},
		"add replaces":                  {ECSModifierAdd(nil, 24, 56), client4, existing, "192.0.2.0/24/0"},
		"add, no client":                {ECSModifierAdd(nil, 24, 56), nil, nil, ""},
		"add fixed, no client":          {ECSModifierAdd(fixed, 24, 56), nil, nil, "198.51.100.0/24/0"},
		"add-if-missing":                {ECSModifierAddIfMissing(nil, 24, 56), client4, nil, "192.0.2.0/24/0"},
		"add-if-missing, present":       {ECSModifierAddIfMissing(nil, 24, 56), client4, existing, "203.0.113.5/32/0"},
		"add-if-missing, no client":     {ECSModifierAddIfMissing(nil, 24, 56), nil, nil, ""},
		"privacy ip4":                   {ECSModifierPrivacy(24, 56), client4, existing, "203.0.113.0/24/0"},
		"privacy ip6":                   {ECSModifierPrivacy(24, 56), client4, ecsOption(2, "2001:db8:1:2:3::1", 128), "[2001:db8:1::]/56/0"},
		"privacy ip4, shorter in query": {ECSModifierPrivacy(24, 56), client4, ecsOption(1, "203.0.0.0", 16), "203.0.0.0/16/0"},
		"privacy ip6, shorter in query": {ECSModifierPrivacy(24, 56), client4, ecsOption(2, "2001:db8::", 32), "[2001:db8::]/32/0"},
		"privacy ip4, opt-out in query": {ECSModifierPrivacy(24, 56), client4, ecsOption(1, "0.0.0.0", 0), "0.0.0.0/0/0"},
		"privacy ip6, opt-out in query": {ECSModifierPrivacy(24, 56), client4, ecsOption(2, "::", 0), "[::]/0/0"},
		"privacy, no option":            {ECSModifierPrivacy(24, 56), client4, nil, ""},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			if test.query != nil {
				q.SetEdns0(1232, false)
				q.IsEdns0().Option = []dns.EDNS0{test.query}
			}
			before := q.String()

			var upstream *dns.Msg
			r := &TestResolver{
				ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					upstream = q
					return new(dns.Msg), nil
				},
			}
			m, err := NewECSModifier("test-ecs", r, test.modifier)
			require.NoError(t, err)
			_, err = m.Resolve(q, ClientInfo{SourceIP: test.clientIP})
			require.NoError(t, err)

			// The caller's query should not be changed
			require.Equal(t, before, q.String())

			// Options with an invalid address or prefix length can't be sent
			_, err = upstream.Pack()
			require.NoError(t, err)

			var options []string
			if edns0 := upstream.IsEdns0(); edns0 != nil {
				for _, opt := range edns0.Option {
					options = append(options, opt.String())
				}
			}
			if test.expected == "" {
				require.Empty(t, options)
				return
			}
			require.Equal(t, []string{test.expected}, options)
		})
	}
}
