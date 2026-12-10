package rdns

import (
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestRoute(t *testing.T) {
	newRoute := func(name, class string, types []string, source, ecsSource, dohPath, listenerID, tlsServerName string) *route {
		r, err := NewRoute(name, class, types, nil, "", "", source, ecsSource, dohPath, listenerID, tlsServerName, new(TestResolver))
		require.NoError(t, err)
		return r
	}
	routes := map[string]*route{
		"default":       newRoute("", "", nil, "", "", "", "", ""),
		"name":          newRoute(`(^|\.)example\.com\.$`, "", nil, "", "", "", "", ""),
		"class":         newRoute("", "ANY", nil, "", "", "", "", ""),
		"class in":      newRoute("", "INET", nil, "", "", "", "", ""),
		"types":         newRoute("", "", []string{"MX", "A"}, "", "", "", "", ""),
		"source":        newRoute("", "", nil, "192.0.2.0/24", "", "", "", ""),
		"ecs-source":    newRoute("", "", nil, "", "192.0.2.0/24", "", "", ""),
		"doh-path":      newRoute("", "", nil, "", "", "^/a", "", ""),
		"listener":      newRoute("", "", nil, "", "", "", "^listener-a$", ""),
		"servername":    newRoute("", "", nil, "", "", "", "", `\.example\.com$`),
		"name and type": newRoute(`(^|\.)example\.com\.$`, "", []string{"MX"}, "", "", "", "", ""),
	}

	tests := []struct {
		route    string
		question dns.Question // Defaults to "example.com. IN A"
		ecs      []string
		ci       ClientInfo
		match    bool
	}{
		{route: "default", match: true},
		{route: "name", match: true},
		{route: "name", question: dns.Question{Name: "www.example.com."}, match: true},
		{route: "name", question: dns.Question{Name: "www-example.com."}, match: false},
		{route: "class", question: dns.Question{Qclass: dns.ClassANY}, match: true},
		{route: "class", match: false},
		{route: "class in", match: true},
		{route: "class in", question: dns.Question{Qclass: dns.ClassANY}, match: false},
		{route: "types", question: dns.Question{Qtype: dns.TypeA}, match: true},
		{route: "types", question: dns.Question{Qtype: dns.TypeMX}, match: true},
		{route: "types", question: dns.Question{Qtype: dns.TypeAAAA}, match: false},
		{route: "source", ci: ClientInfo{SourceIP: net.IP{192, 0, 2, 1}}, match: true},
		{route: "source", ci: ClientInfo{SourceIP: net.IP{198, 51, 100, 1}}, match: false},
		{route: "source", ecs: []string{"192.0.2.1"}, match: false},
		{route: "ecs-source", ecs: []string{"192.0.2.1"}, match: true},
		{route: "ecs-source", ecs: []string{"198.51.100.1"}, match: false},
		{route: "ecs-source", ci: ClientInfo{SourceIP: net.IP{192, 0, 2, 1}}, match: false},
		// A forwarder could have added its own option after one sent by the client, the last one counts
		{route: "ecs-source", ecs: []string{"198.51.100.1", "192.0.2.1"}, match: true},
		{route: "ecs-source", ecs: []string{"192.0.2.1", "198.51.100.1"}, match: false},
		{route: "doh-path", ci: ClientInfo{DoHPath: "/a"}, match: true},
		{route: "doh-path", ci: ClientInfo{DoHPath: "/b/a"}, match: false},
		{route: "doh-path", match: false},
		{route: "listener", ci: ClientInfo{Listener: "listener-a"}, match: true},
		{route: "listener", ci: ClientInfo{Listener: "listener-b"}, match: false},
		{route: "servername", ci: ClientInfo{TLSServerName: "dns.example.com"}, match: true},
		{route: "servername", ci: ClientInfo{TLSServerName: "dns.example.org"}, match: false},
		{route: "name and type", question: dns.Question{Qtype: dns.TypeMX}, match: true},
		{route: "name and type", match: false},
		{route: "name and type", question: dns.Question{Name: "example.org.", Qtype: dns.TypeMX}, match: false},
	}
	for _, test := range tests {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		if test.question.Name != "" {
			q.Question[0].Name = test.question.Name
		}
		if test.question.Qtype != 0 {
			q.Question[0].Qtype = test.question.Qtype
		}
		if test.question.Qclass != 0 {
			q.Question[0].Qclass = test.question.Qclass
		}
		if len(test.ecs) > 0 {
			q.SetEdns0(4096, false)
			for _, ip := range test.ecs {
				q.IsEdns0().Option = append(q.IsEdns0().Option, ecsOption(1, ip, 32))
			}
		}

		r := routes[test.route]
		r.Invert(false)
		require.Equal(t, test.match, r.match(q, test.ci), "%+v", test)
		r.Invert(true)
		require.Equal(t, !test.match, r.match(q, test.ci), "inverted %+v", test)
	}
}
