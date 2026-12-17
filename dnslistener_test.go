package rdns

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A CNAME to a CDN name with 8 AAAA records repeats the target name 8 times. Uncompressed
// it is over 512 bytes, compressed it is about half that.
func compressibleAnswer(q *dns.Msg) (*dns.Msg, error) {
	a := new(dns.Msg)
	a.SetReply(q)
	target := "d111111abcdef8.cloudfront.net."
	cname, err := dns.NewRR(q.Question[0].Name + " 60 IN CNAME " + target)
	if err != nil {
		return nil, err
	}
	a.Answer = append(a.Answer, cname)
	for i := 1; i <= 8; i++ {
		rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN AAAA 2001:db8::%x", target, i))
		if err != nil {
			return nil, err
		}
		a.Answer = append(a.Answer, rr)
	}
	return a, nil
}

func TestDNSListenerCompressesResponses(t *testing.T) {
	upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		return compressibleAnswer(q)
	}}

	for _, tc := range []struct {
		name    string
		network string
		edns    uint16 // 0 = no EDNS0
	}{
		// A forwarder such as dnsmasq asks with a large EDNS0 size and may relay the
		// answer to a client that only accepts 512 bytes.
		{"udp-edns-1232", "udp", 1232},
		{"tcp-no-edns", "tcp", 0},
		{"tcp-edns-1232", "tcp", 1232},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := startTestListener(t, tc.network, ListenOptions{}, false, upstream)

			q := new(dns.Msg)
			q.SetQuestion("video.example.com.", dns.TypeAAAA)
			if tc.edns > 0 {
				q.SetEdns0(tc.edns, false)
			}

			conn, err := net.DialTimeout(tc.network, addr, time.Second)
			require.NoError(t, err)
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			co := &dns.Conn{Conn: conn, UDPSize: 4096}
			require.NoError(t, co.WriteMsg(q))
			raw, err := co.ReadMsgHeader(nil)
			require.NoError(t, err)

			a := new(dns.Msg)
			require.NoError(t, a.Unpack(raw))
			require.False(t, a.Truncated)
			require.Len(t, a.Answer, 9)

			uncompressed := a.Copy()
			uncompressed.Compress = false
			require.Less(t, len(raw), uncompressed.Len(), "response was sent without name compression")
		})
	}
}

// Responses are limited to the size the client allows, also if the listener is limited to
// one version of IP.
func TestDNSListenerTruncate(t *testing.T) {
	for _, network := range []string{"udp", "udp4"} {
		t.Run(network, func(t *testing.T) {
			addr, err := getUDPLnAddress()
			require.NoError(t, err)
			protocol := make(chan string, 1)
			upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
				protocol <- ci.Protocol
				a := new(dns.Msg)
				a.SetReply(q)
				for i := range 100 {
					a.Answer = append(a.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
						A:   net.IPv4(192, 0, 2, byte(i)),
					})
				}
				return a, nil
			}}
			s := NewDNSListener("test-truncate", addr, network, ListenOptions{}, upstream)
			go s.Start()
			defer s.Stop()
			waitForListener(t, network, addr)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			a, _, err := (&dns.Client{UDPSize: dns.MaxMsgSize - 1}).Exchange(q, addr)
			require.NoError(t, err)
			require.True(t, a.Truncated)
			require.Equal(t, "udp", <-protocol)
		})
	}
}

// Queries must not be cut off, or they could lose records at the end
func TestDNSListenerUDPQuerySize(t *testing.T) {
	received := make(chan *dns.Msg, 1)
	upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		received <- q
		return new(dns.Msg).SetReply(q), nil
	}}
	addr := startTestListener(t, "udp", ListenOptions{}, false, upstream)

	query := func(size int) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		txt := &dns.TXT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeTXT, Class: dns.ClassINET}}
		q.Extra = []dns.RR{txt}
		q.SetEdns0(1232, false)
		for q.Len() < size {
			txt.Txt = append(txt.Txt, strings.Repeat("a", min(size-q.Len()-1, 255)))
		}
		return q
	}
	q := query(maxUDPQuerySize)
	require.Equal(t, maxUDPQuerySize, q.Len())
	a, err := dns.Exchange(q, addr)
	require.NoError(t, err)
	require.Equal(t, dns.RcodeSuccess, a.Rcode)
	require.Equal(t, q.String(), (<-received).String())

	for _, size := range []int{maxUDPQuerySize + 1, 4096} {
		a, _ = dns.Exchange(query(size), addr)
		require.NotNil(t, a)
		require.Equal(t, dns.RcodeFormatError, a.Rcode)
	}
	require.Equal(t, 1, upstream.HitCount())
}

// The UDP size in a query limits the padding over DTLS, but not over DoT.
func TestDNSListenerPaddingSize(t *testing.T) {
	const udpSize = 1232
	upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		for range 4 {
			a.Answer = append(a.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{strings.Repeat("a", 250)},
			})
		}
		return a, nil
	}}

	for protocol, size := range map[string]int{
		"dot":  3 * ResponsePaddingBlockSize,
		"dtls": udpSize,
	} {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeTXT)
		q.SetEdns0(udpSize, false)
		w := new(testResponseWriter)
		listenHandler("test-ln", protocol, "", upstream, nil)(w, q)
		a := new(dns.Msg)
		require.NoError(t, a.Unpack(w.packed))
		require.Len(t, a.Answer, 4)
		require.Len(t, w.packed, size, protocol)
	}
}

// testResponseWriter keeps the response a handler writes.
type testResponseWriter struct {
	dns.ResponseWriter
	packed []byte
}

func (w *testResponseWriter) RemoteAddr() net.Addr { return new(net.UDPAddr) }

func (w *testResponseWriter) Write(b []byte) (int, error) {
	w.packed = bytes.Clone(b)
	return len(b), nil
}

// A dropped query gets no response, others on the same connection do.
func TestDNSListenerDrop(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			if q.Question[0].Name == "drop.test." {
				return nil, nil
			}
			return new(dns.Msg).SetReply(q), nil
		},
	}
	addr := startTestListener(t, "tcp", ListenOptions{}, false, upstream)
	conn, err := dns.DialTimeout("tcp", addr, time.Second)
	require.NoError(t, err)
	defer conn.Close()

	require.NoError(t, conn.WriteMsg(new(dns.Msg).SetQuestion("drop.test.", dns.TypeA)))
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	require.NoError(t, conn.WriteMsg(q))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	a, err := conn.ReadMsg()
	require.NoError(t, err)
	require.Equal(t, q.Id, a.Id)
}
