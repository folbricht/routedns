package rdns

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestResponseMinimize(t *testing.T) {
	records := testRecords{
		answer: []string{"MX 10 mail.", "MX 20 mail2."},
		ns:     []string{"NS ns."},
		extra:  []string{"A 192.0.2.1"},
	}
	upstream := records.resolver(t, dns.RcodeSuccess)
	a, err := NewResponseMinimize("test-minimize", upstream).Resolve(testResponseQuery(), ClientInfo{})
	require.NoError(t, err)
	testRecords{answer: records.answer}.require(t, a)
}

func TestResponseMinimizeEDNS0(t *testing.T) {
	ede := &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeBlocked, ExtraText: "blocked"}
	upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a, err := testRecords{extra: []string{"A 192.0.2.1"}}.resolver(t, dns.RcodeSuccess).Resolve(q, ci)
		if err != nil {
			return nil, err
		}
		a.SetEdns0(1232, true)
		a.IsEdns0().Option = []dns.EDNS0{ede}
		return a, nil
	}}
	a, err := NewResponseMinimize("test-minimize", upstream).Resolve(testResponseQuery(), ClientInfo{})
	require.NoError(t, err)
	require.Len(t, a.Extra, 1)
	edns0 := a.IsEdns0()
	require.NotNil(t, edns0)
	require.Equal(t, uint16(1232), edns0.UDPSize())
	require.True(t, edns0.Do())
	require.Equal(t, []dns.EDNS0{ede}, edns0.Option)
}
