package rdns

import (
	"bufio"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Queries are passed through and the lines counted when the server can't be reached.
func TestSyslogUnreachableServer(t *testing.T) {
	opt := SyslogOptions{
		Network:     "tcp",
		Address:     "127.0.0.1:1", // nothing listens here, Dial fails
		LogRequest:  true,
		LogResponse: true,
	}
	r := NewSyslog("test-syslog", &TestResolver{}, opt)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	a, err := r.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.NotNil(t, a)
	require.Eventually(t, func() bool { return r.dropped.Value() > 0 }, 5*time.Second, 10*time.Millisecond)
}

// Queries don't wait for a server that stopped reading.
func TestSyslogStalledServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	r := NewSyslog("test-syslog-stalled", syslogTestResolver(1), SyslogOptions{
		Network:     "tcp",
		Address:     ln.Addr().String(),
		LogResponse: true,
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for r.dropped.Value() == 0 {
			_, _ = r.Resolve(new(dns.Msg).SetQuestion("example.com.", dns.TypeTXT), ClientInfo{})
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		require.Fail(t, "queries are waiting for the syslog server")
	}
}

// Only part of a large response is logged.
func TestSyslogLargeResponse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	r := NewSyslog("test-syslog-large", syslogTestResolver(maxSyslogRecords+1), SyslogOptions{
		Network:     "tcp",
		Address:     ln.Addr().String(),
		LogRequest:  true,
		LogResponse: true,
	})
	conn, err := ln.Accept()
	require.NoError(t, err)
	defer conn.Close()
	for range 2 {
		_, err = r.Resolve(new(dns.Msg).SetQuestion("example.com.", dns.TypeTXT), ClientInfo{})
		require.NoError(t, err)
	}

	// Everything up to the second query is from the first
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	var queries, answers int
	for lines := bufio.NewReader(conn); queries < 2; {
		line, err := lines.ReadString('\n')
		require.NoError(t, err)
		require.Less(t, len(line), maxSyslogLine+200) // with the syslog header
		if strings.Contains(line, "type=query") {
			queries++
		} else {
			answers++
		}
	}
	require.Equal(t, maxSyslogRecords, answers)
}

// syslogTestResolver responds with TXT records that are longer than a line.
func syslogTestResolver(records int) Resolver {
	txt := slices.Repeat([]string{strings.Repeat("a", 255)}, 40)
	return &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a := new(dns.Msg).SetReply(q)
		for range records {
			a.Answer = append(a.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: txt})
		}
		return a, nil
	}}
}
