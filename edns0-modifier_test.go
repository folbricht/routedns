package rdns

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestEDNS0Modifier(t *testing.T) {
	option := func(code uint16, data string) dns.EDNS0 {
		return &dns.EDNS0_LOCAL{Code: code, Data: []byte(data)}
	}
	add := EDNS0ModifierAdd(65001, []byte("new"))
	del := EDNS0ModifierDelete(65001)

	tests := map[string]struct {
		modifier EDNS0ModifierFunc
		before   []dns.EDNS0 // nil if the query doesn't have EDNS0
		after    []dns.EDNS0
	}{
		"none":             {nil, []dns.EDNS0{option(65001, "a")}, []dns.EDNS0{option(65001, "a")}},
		"add, no edns0":    {add, nil, []dns.EDNS0{option(65001, "new")}},
		"add, no options":  {add, []dns.EDNS0{}, []dns.EDNS0{option(65001, "new")}},
		"add":              {add, []dns.EDNS0{option(65002, "b")}, []dns.EDNS0{option(65002, "b"), option(65001, "new")}},
		"replace":          {add, []dns.EDNS0{option(65001, "a"), option(65002, "b"), option(65001, "c")}, []dns.EDNS0{option(65002, "b"), option(65001, "new")}},
		"delete, no edns0": {del, nil, nil},
		"delete, no match": {del, []dns.EDNS0{option(65002, "b")}, []dns.EDNS0{option(65002, "b")}},
		"delete":           {del, []dns.EDNS0{option(65001, "a"), option(65002, "b"), option(65001, "c")}, []dns.EDNS0{option(65002, "b")}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var received *dns.Msg
			upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
				received = q
				return q, nil
			}}
			r, err := NewEDNS0Modifier("test-edns0-modifier", upstream, test.modifier)
			require.NoError(t, err)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			if test.before != nil {
				q.SetEdns0(1232, true)
				q.IsEdns0().Option = test.before
			}
			before := q.Copy()
			_, err = r.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, before, q.Copy(), "the query was modified")

			if test.after == nil {
				require.Nil(t, received.IsEdns0())
				return
			}
			require.Equal(t, test.after, received.IsEdns0().Option)
			if test.before != nil { // The rest of it stays the same
				require.Equal(t, uint16(1232), received.IsEdns0().UDPSize())
				require.True(t, received.IsEdns0().Do())
			}
		})
	}
}
