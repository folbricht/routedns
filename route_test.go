package rdns

import (
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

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
		{route: "servername", ci: ClientInfo{TLSServerName: strings.Repeat("a", 255) + ".example.com"}, match: false},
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

func TestRouteTime(t *testing.T) {
	weekend := []string{"sat", "sun"}
	tests := []struct {
		weekdays      []string
		after, before string
		time          string
		match         bool
	}{
		{weekdays: weekend, time: "Fri 23:59", match: false},
		{weekdays: weekend, time: "Sat 00:00", match: true},
		{weekdays: weekend, time: "Sun 23:59", match: true},
		{weekdays: weekend, time: "Mon 00:00", match: false},
		{weekdays: []string{"mon", "tue", "wed", "thu", "fri"}, time: "Mon 12:00", match: true},
		{weekdays: []string{"mon", "tue", "wed", "thu", "fri"}, time: "Tue 12:00", match: true},
		{weekdays: []string{"mon", "tue", "wed", "thu", "fri"}, time: "Wed 12:00", match: true},
		{weekdays: []string{"mon", "tue", "wed", "thu", "fri"}, time: "Thu 12:00", match: true},
		{weekdays: []string{"mon", "tue", "wed", "thu", "fri"}, time: "Fri 12:00", match: true},
		{weekdays: []string{"mon", "tue", "wed", "thu", "fri"}, time: "Sat 12:00", match: false},
		{after: "09:30", time: "Mon 09:29", match: false},
		{after: "09:30", time: "Mon 09:30", match: true},
		{after: "09:30", time: "Mon 10:00", match: true},
		{after: "09:30", time: "Mon 08:45", match: false},
		{before: "17:30", time: "Mon 17:29", match: true},
		{before: "17:30", time: "Mon 17:30", match: false},
		{before: "17:30", time: "Mon 18:00", match: false},
		{before: "17:30", time: "Mon 16:45", match: true},
		{after: "9", time: "Mon 09:00", match: true}, // Minutes are optional
		{after: "9", time: "Mon 08:59", match: false},
		{after: "09:00", before: "17:00", time: "Mon 08:59", match: false},
		{after: "09:00", before: "17:00", time: "Mon 12:00", match: true},
		{after: "09:00", before: "17:00", time: "Mon 17:00", match: false},
		{weekdays: weekend, after: "09:00", before: "17:00", time: "Sat 12:00", match: true},
		{weekdays: weekend, after: "09:00", before: "17:00", time: "Sat 18:00", match: false},
		{weekdays: weekend, after: "09:00", before: "17:00", time: "Mon 12:00", match: false},
	}
	// The first full week after the time synctest starts at
	days := map[string]int{"Mon": 3, "Tue": 4, "Wed": 5, "Thu": 6, "Fri": 7, "Sat": 8, "Sun": 9}
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	for _, test := range tests {
		synctest.Test(t, func(t *testing.T) {
			r, err := NewRoute("", "", nil, test.weekdays, test.before, test.after, "", "", "", "", "", new(TestResolver))
			require.NoError(t, err)
			tod, err := parseTimeOfDay(test.time[4:])
			require.NoError(t, err)
			time.Sleep(time.Until(time.Date(2000, time.January, days[test.time[:3]], tod.hour, tod.minute, 0, 0, time.Local)))

			require.Equal(t, test.match, r.match(q, ClientInfo{}), "%+v", test)
			r.Invert(true)
			require.Equal(t, !test.match, r.match(q, ClientInfo{}), "inverted %+v", test)
		})
	}
}

func TestRouteInvalid(t *testing.T) {
	type params struct {
		name, class            string
		types, weekdays        []string
		before, after          string
		source, ecsSource      string
		dohPath, listener, sni string
	}
	for _, p := range []params{
		{name: "("},
		{class: "X"},
		{types: []string{"A", "X"}},
		{weekdays: []string{"mon", "monday"}},
		{before: "noon"},
		{before: "24:00"},
		{before: "-1:00"},
		{after: "12:60"},
		{after: "12:-1"},
		{after: "12:00:00"},
		{source: "192.0.2.1"},
		{ecsSource: "192.0.2.1"},
		{dohPath: "("},
		{listener: "("},
		{sni: "("},
	} {
		_, err := NewRoute(p.name, p.class, p.types, p.weekdays, p.before, p.after, p.source, p.ecsSource, p.dohPath, p.listener, p.sni, new(TestResolver))
		require.Error(t, err, "%+v", p)
	}
	_, err := NewRoute("", "", nil, nil, "", "", "", "", "", "", "", nil)
	require.Error(t, err)
}

func TestRouteString(t *testing.T) {
	r, err := NewRoute("", "", nil, nil, "", "", "", "", "", "", "", new(TestResolver))
	require.NoError(t, err)
	require.Equal(t, "(default)", r.String())

	r, err = NewRoute("", "", nil, []string{"sat"}, "", "9", "192.0.2.0/24", "", "", "", "", new(TestResolver))
	require.NoError(t, err)
	require.Equal(t, "(source=192.0.2.0/24,weekdays=[Saturday],after=09:00)", r.String())
}
