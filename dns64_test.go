package rdns

import (
	"errors"
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestSynthesizeIPv6(t *testing.T) {
	tests := map[string]string{
		"64:ff9b::/96":          "64:ff9b::c000:221",
		"2001:db8:122:344::/64": "2001:db8:122:344:c0:2:2100:0",
		"2001:db8:122:300::/56": "2001:db8:122:3c0:0:221::",
		"2001:db8:122::/48":     "2001:db8:122:c000:2:2100::",
		"2001:db8:100::/40":     "2001:db8:1c0:2:21::",
		"2001:db8::/32":         "2001:db8:c000:221::",
	}
	for prefix, expected := range tests {
		prefixes, err := parseDNS64Prefixes([]string{prefix})
		require.NoError(t, err)
		require.Equal(t, expected, synthesizeIPv6(prefixes[0], net.IP{192, 0, 2, 33}).String())
	}
}

func TestParseDNS64Prefixes(t *testing.T) {
	// Valid prefixes
	for _, cidr := range []string{
		"64:ff9b::/96",
		"2001:db8::/32",
		"2001:db8:100::/40",
		"2001:db8:122::/48",
		"2001:db8:122:300::/56",
		"2001:db8:122:344::/64",
	} {
		_, err := parseDNS64Prefixes([]string{cidr})
		require.NoError(t, err, "should accept %s", cidr)
	}

	// Invalid: bad CIDR
	_, err := parseDNS64Prefixes([]string{"not-a-cidr"})
	require.Error(t, err)

	// Invalid: IPv4 CIDR
	_, err = parseDNS64Prefixes([]string{"192.168.0.0/24"})
	require.Error(t, err)

	// Invalid: unsupported prefix length
	_, err = parseDNS64Prefixes([]string{"2001:db8::/80"})
	require.Error(t, err)
}

func TestDNS64PassthroughNonAAAA(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			a.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.IP{1, 2, 3, 4},
				},
			}
			return a, nil
		},
	}
	d, err := NewDNS64("test", upstream, DNS64Options{})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	a, err := d.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Len(t, a.Answer, 1)
	require.Equal(t, dns.TypeA, a.Answer[0].Header().Rrtype)
}

func TestDNS64NativeAAAA(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			a.Answer = []dns.RR{
				&dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
					AAAA: net.ParseIP("2001:db8::1"),
				},
			}
			return a, nil
		},
	}
	d, err := NewDNS64("test", upstream, DNS64Options{})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeAAAA)
	a, err := d.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Len(t, a.Answer, 1)
	require.Equal(t, dns.TypeAAAA, a.Answer[0].Header().Rrtype)
	require.Equal(t, net.ParseIP("2001:db8::1").To16(), a.Answer[0].(*dns.AAAA).AAAA.To16())
}

func TestDNS64Synthesize(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			if q.Question[0].Qtype == dns.TypeAAAA {
				// No AAAA records
				return a, nil
			}
			if q.Question[0].Qtype == dns.TypeA {
				a.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   net.IP{192, 0, 2, 1},
					},
				}
			}
			return a, nil
		},
	}
	d, err := NewDNS64("test", upstream, DNS64Options{
		Prefixes: []string{"64:ff9b::/96"},
	})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeAAAA)
	a, err := d.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Len(t, a.Answer, 1)
	require.Equal(t, dns.TypeAAAA, a.Answer[0].Header().Rrtype)
	require.Equal(t, uint32(300), a.Answer[0].Header().Ttl)
	require.Equal(t, net.ParseIP("64:ff9b::c000:201").To16(), a.Answer[0].(*dns.AAAA).AAAA.To16())
}

func TestDNS64SynthesizeMultipleARecords(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			if q.Question[0].Qtype == dns.TypeA {
				a.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   net.IP{192, 0, 2, 1},
					},
					&dns.A{
						Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 600},
						A:   net.IP{192, 0, 2, 2},
					},
				}
			}
			return a, nil
		},
	}
	d, err := NewDNS64("test", upstream, DNS64Options{})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeAAAA)
	a, err := d.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Len(t, a.Answer, 2)
	require.Equal(t, net.ParseIP("64:ff9b::c000:201").To16(), a.Answer[0].(*dns.AAAA).AAAA.To16())
	require.Equal(t, net.ParseIP("64:ff9b::c000:202").To16(), a.Answer[1].(*dns.AAAA).AAAA.To16())
}

func TestDNS64SynthesizeMultiplePrefixes(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			if q.Question[0].Qtype == dns.TypeA {
				a.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   net.IP{192, 0, 2, 1},
					},
				}
			}
			return a, nil
		},
	}
	d, err := NewDNS64("test", upstream, DNS64Options{
		Prefixes: []string{"64:ff9b::/96", "2001:db8::/32"},
	})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeAAAA)
	a, err := d.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Len(t, a.Answer, 2)
	require.Equal(t, net.ParseIP("64:ff9b::c000:201").To16(), a.Answer[0].(*dns.AAAA).AAAA.To16())
	require.Equal(t, net.ParseIP("2001:db8:c000:0201::").To16(), a.Answer[1].(*dns.AAAA).AAAA.To16())
}

func TestDNS64SynthesizeWithCNAME(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			if q.Question[0].Qtype == dns.TypeAAAA {
				return a, nil
			}
			if q.Question[0].Qtype == dns.TypeA {
				a.Answer = []dns.RR{
					&dns.CNAME{
						Hdr:    dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
						Target: "cdn.example.com.",
					},
					&dns.A{
						Hdr: dns.RR_Header{Name: "cdn.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
						A:   net.IP{1, 2, 3, 4},
					},
				}
			}
			return a, nil
		},
	}
	d, err := NewDNS64("test", upstream, DNS64Options{})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeAAAA)
	a, err := d.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Len(t, a.Answer, 2)
	// First record should be the CNAME
	require.Equal(t, dns.TypeCNAME, a.Answer[0].Header().Rrtype)
	require.Equal(t, "cdn.example.com.", a.Answer[0].(*dns.CNAME).Target)
	// Second record should be the synthesized AAAA, owned by the CNAME
	// target the A record belonged to rather than the queried name, so the
	// answer does not carry a CNAME and an AAAA for the same owner.
	require.Equal(t, dns.TypeAAAA, a.Answer[1].Header().Rrtype)
	require.Equal(t, "cdn.example.com.", a.Answer[1].Header().Name)
}

// Synthesized records can't be used for longer than the response saying there are no AAAA records.
func TestDNS64SynthesizeTTL(t *testing.T) {
	tests := map[string]struct {
		soaTTL int // In the response to the AAAA query, -1 for no SOA
		aTTL   uint32
		want   uint32
	}{
		"soa lower":     {60, 3600, 60},
		"a lower":       {3600, 60, 60},
		"no soa":        {-1, 3600, 600},
		"no soa, short": {-1, 60, 60},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			upstream := &TestResolver{
				ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					a := new(dns.Msg)
					a.SetReply(q)
					if q.Question[0].Qtype == dns.TypeA {
						a.Answer = []dns.RR{
							&dns.A{
								Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: test.aTTL},
								A:   net.IP{1, 2, 3, 4},
							},
						}
					} else if test.soaTTL >= 0 {
						a.Ns = []dns.RR{
							&dns.SOA{
								Hdr:  dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: uint32(test.soaTTL)},
								Ns:   "ns.example.com.",
								Mbox: "admin.example.com.",
							},
						}
					}
					return a, nil
				},
			}
			d, err := NewDNS64("test", upstream, DNS64Options{})
			require.NoError(t, err)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeAAAA)
			a, err := d.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Len(t, a.Answer, 1)
			require.Equal(t, dns.TypeAAAA, a.Answer[0].Header().Rrtype)
			require.Equal(t, test.want, a.Answer[0].Header().Ttl)
		})
	}
}

// AAAA responses are passed through, despite there being an A record that could be used, if
// the client set the DO bit or the lookup failed.
func TestDNS64PassthroughAAAA(t *testing.T) {
	tests := map[string]struct {
		rcode int
		do    bool
	}{
		"dnssec":   {dns.RcodeSuccess, true},
		"nxdomain": {dns.RcodeNameError, false},
		"servfail": {dns.RcodeServerFailure, false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			upstream := &TestResolver{
				ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					a := new(dns.Msg)
					if q.Question[0].Qtype == dns.TypeAAAA {
						return a.SetRcode(q, test.rcode), nil
					}
					a.SetReply(q)
					a.Answer = []dns.RR{
						&dns.A{
							Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
							A:   net.IP{1, 2, 3, 4},
						},
					}
					return a, nil
				},
			}
			d, err := NewDNS64("test", upstream, DNS64Options{})
			require.NoError(t, err)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeAAAA)
			q.SetEdns0(4096, test.do)
			a, err := d.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, test.rcode, a.Rcode)
			require.Empty(t, a.Answer)
			require.Equal(t, 1, upstream.HitCount())
		})
	}
}

// If the A query fails, it's not known if the name has addresses.
func TestDNS64AFallbackError(t *testing.T) {
	failure := errors.New("upstream failure")
	tests := map[string]struct {
		rcode int // Of the response to the A query, -1 for none
		err   error
		want  int
	}{
		"error":    {-1, failure, -1},
		"dropped":  {-1, nil, -1},
		"servfail": {dns.RcodeServerFailure, nil, dns.RcodeServerFailure},
		"refused":  {dns.RcodeRefused, nil, dns.RcodeRefused},
		"nxdomain": {dns.RcodeNameError, nil, dns.RcodeSuccess},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			upstream := &TestResolver{
				ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
					if q.Question[0].Qtype == dns.TypeAAAA {
						return responseWithCode(q, dns.RcodeSuccess), nil
					}
					if test.rcode < 0 {
						return nil, test.err
					}
					return responseWithCode(q, test.rcode), nil
				},
			}
			d, err := NewDNS64("test", upstream, DNS64Options{})
			require.NoError(t, err)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeAAAA)
			a, err := d.Resolve(q, ClientInfo{})
			require.Equal(t, test.err, err)
			if test.want < 0 {
				require.Nil(t, a)
				return
			}
			require.Equal(t, test.want, a.Rcode)
			require.Equal(t, q.Question, a.Question)
		})
	}
}

func TestDNS64NoARecordsEither(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			// Empty answer for both AAAA and A
			return a, nil
		},
	}
	d, err := NewDNS64("test", upstream, DNS64Options{})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeAAAA)
	a, err := d.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Empty(t, a.Answer)
}
