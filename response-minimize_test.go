package rdns

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestResponseMinimize(t *testing.T) {
	upstream := testRecords{
		answer: []string{"MX 10 mail.", "MX 20 mail2."},
		ns:     []string{"NS ns."},
		extra:  []string{"A 192.0.2.1"},
	}.resolver(t, dns.RcodeSuccess)
	a, err := NewResponseMinimize("test-minimize", upstream).Resolve(testResponseQuery(), ClientInfo{})
	require.NoError(t, err)
	testRecords{answer: []string{"MX 10 mail.", "MX 20 mail2."}}.require(t, a)
}
