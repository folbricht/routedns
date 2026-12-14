package rdns

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// startUDPUpstream runs a UDP server that passes every query it receives to the handler.
func startUDPUpstream(t *testing.T, handler func(q *dns.Msg, from net.Addr, send func(*dns.Msg))) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	go func() {
		b := make([]byte, dns.MaxMsgSize)
		for {
			n, from, err := conn.ReadFrom(b)
			if err != nil {
				return
			}
			q := new(dns.Msg)
			if err := q.Unpack(b[:n]); err != nil {
				continue
			}
			handler(q, from, func(a *dns.Msg) {
				if p, err := a.Pack(); err == nil {
					_, _ = conn.WriteTo(p, from)
				}
			})
		}
	}()
	return conn.LocalAddr().String()
}

// Every query is sent from a different port, also if there's no other one in flight.
func TestUDPClientSourcePort(t *testing.T) {
	const queries = 20
	sources := make(chan string, queries)
	addr := startUDPUpstream(t, func(q *dns.Msg, from net.Addr, send func(*dns.Msg)) {
		sources <- from.String()
		send(nxdomain(q))
	})
	c, err := NewDNSClient("test-udp-port", addr, "udp", DNSClientOptions{})
	require.NoError(t, err)

	ports := make(map[string]struct{})
	for range queries {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		id := q.Id
		a, err := c.Resolve(q, ClientInfo{})
		require.NoError(t, err)
		require.Equal(t, id, a.Id)
		ports[<-sources] = struct{}{}
	}
	// The system can pick the same port again
	require.Greater(t, len(ports), queries/2)
}

// Responses with the wrong ID or question are ignored.
func TestUDPClientUnexpectedResponse(t *testing.T) {
	tests := map[string]struct {
		unexpected func(a *dns.Msg)
		err        bool
	}{
		"wrong ID":    {unexpected: func(a *dns.Msg) { a.Id++ }},
		"wrong name":  {unexpected: func(a *dns.Msg) { a.Question[0].Name = "example.net." }},
		"wrong type":  {unexpected: func(a *dns.Msg) { a.Question[0].Qtype = dns.TypeAAAA }},
		"no question": {unexpected: func(a *dns.Msg) { a.Question = nil }, err: true},
		"wrong ID without question": {unexpected: func(a *dns.Msg) {
			a.Id++
			a.Question = nil
		}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			addr := startUDPUpstream(t, func(q *dns.Msg, _ net.Addr, send func(*dns.Msg)) {
				a := servfail(q)
				test.unexpected(a)
				send(a)
				send(nxdomain(q))
			})
			c, err := NewDNSClient("test-udp-unexpected", addr, "udp", DNSClientOptions{})
			require.NoError(t, err)
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			a, err := c.Resolve(q, ClientInfo{})
			if test.err {
				require.Error(t, err)
				require.NotErrorAs(t, err, &QueryTimeoutError{})
				return
			}
			require.NoError(t, err)
			require.Equal(t, dns.RcodeNameError, a.Rcode)
		})
	}
}

// Queries over the limit wait for a socket, and time out if there's none.
func TestUDPClientSocketLimit(t *testing.T) {
	var queries atomic.Int32
	addr := startUDPUpstream(t, func(q *dns.Msg, _ net.Addr, send func(*dns.Msg)) {
		if queries.Add(1) == 1 { // Don't respond to the first one
			return
		}
		send(nxdomain(q))
	})
	client := GenericDNSClient{Net: "udp"}
	c := newUDPClient("test-udp-limit", &udpEndpoint{address: addr}, client, 500*time.Millisecond)
	c.sockets = make(chan struct{}, 1)
	resolve := func() error {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		_, err := c.Resolve(q)
		return err
	}

	first := make(chan error, 1)
	go func() { first <- resolve() }()
	require.Eventually(t, func() bool { return queries.Load() == 1 }, time.Second, time.Millisecond)
	time.Sleep(100 * time.Millisecond)

	// Gets the socket once the first query timed out
	require.NoError(t, resolve())
	require.ErrorAs(t, <-first, &QueryTimeoutError{})

	c.sockets <- struct{}{}
	require.ErrorAs(t, resolve(), &QueryTimeoutError{})
	require.EqualValues(t, 2, queries.Load())
}

// The last known IP of an upstream is used if its name can't be looked up anymore.
func TestUDPEndpoint(t *testing.T) {
	e := &udpEndpoint{address: "localhost:53"}
	host, port, err := net.SplitHostPort(e.resolve(context.Background()))
	require.NoError(t, err)
	require.Equal(t, "53", port)
	require.True(t, net.ParseIP(host).IsLoopback())

	e = &udpEndpoint{address: "name.invalid:53", resolved: "192.0.2.1:53"}
	require.Equal(t, "192.0.2.1:53", e.resolve(context.Background()))
	require.True(t, e.refresh.After(time.Now()))

	e = &udpEndpoint{address: "localhost:53", noLookup: true}
	require.Equal(t, "localhost:53", e.resolve(context.Background()))
}
