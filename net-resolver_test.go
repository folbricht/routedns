package rdns

import (
	"context"
	"net"
	"testing"
	"testing/synctest"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// The addresses for names come from the given resolver.
func TestNetResolver(t *testing.T) {
	r := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		if q.Question[0].Qtype == dns.TypeA && q.Question[0].Name == "server.example.com." {
			a.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IP{127, 0, 0, 1},
			}}
		}
		return a, nil
	}}
	addrs, err := NewNetResolver(r).LookupHost(context.Background(), "server.example.com")
	require.NoError(t, err)
	require.Equal(t, []string{"127.0.0.1"}, addrs)
	_, err = NewNetResolver(r).LookupHost(context.Background(), "other.example.com")
	require.Error(t, err)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	_, port, err := net.SplitHostPort(l.Addr().String())
	require.NoError(t, err)
	c, err := NewNetDialer(r).Dial("tcp", net.JoinHostPort("server.example.com", port))
	require.NoError(t, err)
	c.Close()
}

// net.Resolver ignores responses without the QR bit and tries to read another one
func TestNetResolverInvalidResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			return q, nil
		}}
		_, err := NewNetResolver(r).LookupHost(context.Background(), "server.example.com")
		require.Error(t, err)
	})
}
