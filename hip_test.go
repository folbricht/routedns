package rdns

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestHIPRecord(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeHIP)
	q.Answer = []dns.RR{&dns.RFC3597{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeHIP, Class: dns.ClassINET},
		// A list of rendezvous servers, all pointing to the name in the question.
		Rdata: "010100010101" + strings.Repeat("c00c", 30000),
	}}
	b, err := q.Pack()
	require.NoError(t, err)

	m := new(dns.Msg)
	require.NoError(t, m.Unpack(b))
	require.IsType(t, &dns.RFC3597{}, m.Answer[0])
	packed, err := m.Pack()
	require.NoError(t, err)
	require.Equal(t, b, packed)
}
