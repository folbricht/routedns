package rdns

import (
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestSelectLocalAddr(t *testing.T) {
	v4 := net.ParseIP("10.0.0.1")
	v6 := net.ParseIP("fd00::1")
	generic := net.ParseIP("192.168.1.1")

	tests := []struct {
		name     string
		target   string
		local    net.IP
		localV4  net.IP
		localV6  net.IP
		expected net.IP
	}{
		{"v4 target with v4 addr", "1.2.3.4:53", generic, v4, v6, v4},
		{"v6 target with v6 addr", "[2001:db8::1]:53", generic, v4, v6, v6},
		{"v4 target, only generic", "1.2.3.4:53", generic, nil, nil, generic},
		{"v6 target, only generic", "[2001:db8::1]:53", generic, nil, nil, generic},
		{"v4 target, no v4 specific", "1.2.3.4:53", generic, nil, v6, generic},
		{"v6 target, no v6 specific", "[2001:db8::1]:53", generic, v4, nil, generic},
		{"v6 link-local with zone target with v6 addr", "[fe80::1%eth0]:53", generic, v4, v6, v6},
		{"v4-mapped v6 target with v4 addr", "[::ffff:127.0.0.1]:53", generic, v4, v6, v4},
		{"hostname target, all set", "example.com:53", generic, v4, v6, generic}, // selectLocalAddr doesn't resolve hostnames; callers must use resolveEndpointAddr first
		{"all nil", "1.2.3.4:53", nil, nil, nil, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := selectLocalAddr(tt.target, tt.local, tt.localV4, tt.localV6)
			if tt.expected == nil {
				require.Nil(t, result)
			} else {
				require.True(t, tt.expected.Equal(result), "expected %v, got %v", tt.expected, result)
			}
		})
	}
}

func TestResolveEndpointAddr(t *testing.T) {
	tests := []struct {
		name    string
		address string
		checkFn func(t *testing.T, result string)
	}{
		{
			"ip4 passthrough",
			"1.2.3.4:53",
			func(t *testing.T, result string) {
				require.Equal(t, "1.2.3.4:53", result)
			},
		},
		{
			"ip6 passthrough",
			"[2001:db8::1]:53",
			func(t *testing.T, result string) {
				require.Equal(t, "[2001:db8::1]:53", result)
			},
		},
		{
			"ip6 link-local with zone passthrough",
			"[fe80::1%eth0]:53",
			func(t *testing.T, result string) {
				require.Equal(t, "[fe80::1%eth0]:53", result)
			},
		},
		{
			"hostname resolved",
			"localhost:53",
			func(t *testing.T, result string) {
				host, port, err := net.SplitHostPort(result)
				require.NoError(t, err)
				require.Equal(t, "53", port)
				require.NotNil(t, net.ParseIP(host), "expected resolved IP, got %q", host)
			},
		},
		{
			"invalid address passthrough",
			"not-a-valid-address",
			func(t *testing.T, result string) {
				require.Equal(t, "not-a-valid-address", result)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := resolveEndpointAddr(tt.address)
			tt.checkFn(t, result)
		})
	}
}

func TestValidEndpointIPv6Zone(t *testing.T) {
	require.NoError(t, validEndpoint("[fe80::1%eth0]:53"))
	require.NoError(t, validEndpoint("[2001:db8::1]:53"))
	require.NoError(t, validEndpoint("dns.google:53"))
	require.Error(t, validEndpoint("[fe80::1%]:53"))
}

func TestNewDTLSClientIPv6Zone(t *testing.T) {
	c, err := NewDTLSClient("dtls-zone", "[fe80::1%eth0]:853", DTLSClientOptions{})
	require.NoError(t, err)
	c2, err := NewDTLSClient("dtls-zone-bootstrap", "dns.example:853", DTLSClientOptions{BootstrapAddr: "fe80::1%eth0"})
	require.NoError(t, err)
	require.Equal(t, "[fe80::1%eth0]:853", c.endpoint)
	require.Equal(t, "[fe80::1%eth0]:853", c2.endpoint)
}

// Clients can't ask for responses that are larger than what can be received from upstream.
func TestClientUDPSizeLimit(t *testing.T) {
	upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		for range 60 {
			a.Answer = append(a.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET},
				Txt: []string{strings.Repeat("a", 200)},
			})
		}
		return a, nil
	}}
	for _, protocol := range []string{"udp", "dtls"} {
		t.Run(protocol, func(t *testing.T) {
			addr := startTestListener(t, protocol, ListenOptions{}, false, upstream)
			c := newTestClient(t, protocol, addr, "testdata/ca.crt", "", "")
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeTXT)
			q.SetEdns0(dns.MaxMsgSize-1, false)
			a, err := c.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.True(t, a.Truncated)
			require.NotEmpty(t, a.Answer)
		})
	}
}

func TestLocalAddrZone(t *testing.T) {
	tests := []struct {
		local, target, zone string
	}{
		{"fe80::2", "[fe80::1%eth0]:53", "eth0"},
		{"fe80::2", "[fe80::1]:53", ""},
		{"fe80::2", "example.com:53", ""},
		{"fd00::2", "[fe80::1%eth0]:53", ""},
		{"169.254.0.2", "[fe80::1%eth0]:53", ""},
		{"", "[fe80::1%eth0]:53", ""},
	}
	for _, tt := range tests {
		require.Equal(t, tt.zone, localAddrZone(net.ParseIP(tt.local), tt.target), "%+v", tt)
	}
}
