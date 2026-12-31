package rdns

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startMinimalSocks5Proxy starts a no-auth SOCKS5 CONNECT proxy that relays to
// the requested target. It supports IPv4 and domain destination address types,
// which is all the socks5 client emits here.
func startMinimalSocks5Proxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSocks5Connect(c)
		}
	}()
	return ln.Addr().String()
}

func serveSocks5Connect(c net.Conn) {
	defer c.Close()

	// Negotiation: VER, NMETHODS, METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	if _, err := io.ReadFull(c, make([]byte, int(hdr[1]))); err != nil {
		return
	}
	// Reply: no authentication required.
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[1] != 0x01 { // CONNECT only
		return
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03: // domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	default:
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return
	}
	target := net.JoinHostPort(host, fmt.Sprintf("%d", binary.BigEndian.Uint16(pb)))

	upstream, err := net.Dial("tcp", target)
	if err != nil {
		c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) // general failure
		return
	}
	defer upstream.Close()

	// Reply: success, bound address 0.0.0.0:0.
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	go io.Copy(upstream, c)
	io.Copy(c, upstream)
}

// startEchoTCPServer starts a TCP server that echoes back whatever it reads.
func startEchoTCPServer(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()
	return ln
}

// TestSocks5DialerLocalAddr verifies that a Socks5Dialer configured with a local
// address dials successfully and binds the connection to the proxy to that
// source IP. Without binding a port to the local IP, the underlying socks5
// library rejects the bare IP with "missing port in address".
func TestSocks5DialerLocalAddr(t *testing.T) {
	echo := startEchoTCPServer(t)
	proxyAddr := startMinimalSocks5Proxy(t)

	d := NewSocks5Dialer(proxyAddr, Socks5DialerOptions{
		TCPTimeout: 2 * time.Second,
		UDPTimeout: 2 * time.Second,
		LocalAddr:  net.ParseIP("127.0.0.1"),
	})

	conn, err := d.Dial("tcp", echo.Addr().String())
	require.NoError(t, err)
	defer conn.Close()

	// The connection to the proxy should be bound to the configured local IP.
	host, _, err := net.SplitHostPort(conn.LocalAddr().String())
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1", host, "connection should be bound to the configured source IP")

	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(buf))
}

// TestSocks5SockOptsDialer exercises the dial hook itself, including local
// address binding. Socket options requiring privileges (fwmark, bind-if) can't
// be set in an unprivileged test, so this covers the dial/bind mechanics.
func TestSocks5SockOptsDialer(t *testing.T) {
	echo := startEchoTCPServer(t)
	dial := socks5SockOptsDialer(nil, SocketOptions{}, 2*time.Second)

	local, err := getLnAddress()
	require.NoError(t, err)
	for _, laddr := range []string{"", local} {
		conn, err := dial("tcp", laddr, echo.Addr().String())
		require.NoError(t, err, "laddr %q", laddr)
		if laddr != "" {
			assert.Equal(t, laddr, conn.LocalAddr().String())
		}
		_, err = conn.Write([]byte("ping"))
		require.NoError(t, err)
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
		buf := make([]byte, 4)
		_, err = io.ReadFull(conn, buf)
		require.NoError(t, err)
		assert.Equal(t, "ping", string(buf))
		conn.Close()
	}
}

func TestSocks5LocalIP(t *testing.T) {
	tests := []struct {
		in   string
		want string // "" means nil
	}{
		{"", ""},
		{"1.2.3.4", "1.2.3.4"},
		{"1.2.3.4:0", "1.2.3.4"},
		{"1.2.3.4:5353", "1.2.3.4"},
		{"[::1]:53", "::1"},
		{"::1", "::1"},
		{"bogus", ""},
	}
	for _, tc := range tests {
		got := socks5LocalIP(tc.in)
		if tc.want == "" {
			assert.Nil(t, got, "socks5LocalIP(%q)", tc.in)
			continue
		}
		require.NotNil(t, got, "socks5LocalIP(%q)", tc.in)
		assert.True(t, got.Equal(net.ParseIP(tc.want)), "socks5LocalIP(%q) = %v, want %s", tc.in, got, tc.want)
	}
}

// Attempts to connect through a proxy that doesn't respond end, and don't leave the
// connection to the proxy open.
func TestSocks5DialerTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	closed := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			defer conn.Close()
			_, err = io.Copy(io.Discard, conn)
		}
		closed <- err
	}()

	d := NewSocks5Dialer(ln.Addr().String(), Socks5DialerOptions{TCPTimeout: time.Second})
	_, err = d.Dial("tcp", "192.0.2.1:53")
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		require.Fail(t, "connection to the proxy is still open")
	}

	// The timeout is not for the time after connecting
	d = NewSocks5Dialer(startMinimalSocks5Proxy(t), Socks5DialerOptions{TCPTimeout: time.Second})
	conn, err := d.Dial("tcp", startEchoTCPServer(t).Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	time.Sleep(1100 * time.Millisecond)
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	_, err = io.ReadFull(conn, make([]byte, 4))
	require.NoError(t, err)
}

// The name of the upstream is looked up for each connection, and the proxy never
// gets it.
func TestSocks5DialerResolveLocal(t *testing.T) {
	var lookups atomic.Int32
	defaultResolver := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = defaultResolver })
	net.DefaultResolver = NewNetResolver(&TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		if lookups.Add(1) == 1 {
			return nxdomain(q), nil
		}
		a := responseWithCode(q, dns.RcodeSuccess)
		var err error
		a.Answer, err = parseRecords([]string{"dns.test. 60 IN A 127.0.0.1"})
		return a, err
	}})
	_, port, err := net.SplitHostPort(startEchoTCPServer(t).Addr().String())
	require.NoError(t, err)

	d := NewSocks5Dialer(startMinimalSocks5Proxy(t), Socks5DialerOptions{ResolveLocal: true})
	_, err = d.Dial("tcp", "dns.test.:"+port)
	var dnsErr *net.DNSError
	require.ErrorAs(t, err, &dnsErr)
	for range 2 {
		conn, err := d.Dial("tcp", "dns.test.:"+port)
		require.NoError(t, err)
		conn.Close()
	}
	require.Equal(t, int32(3), lookups.Load())
}

// The proxy never gets an address with a zone, which it would take for a name.
func TestSocks5DialerZone(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	var connections atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			conn.Close()
		}
	}()

	for _, resolveLocal := range []bool{false, true} {
		d := NewSocks5Dialer(ln.Addr().String(), Socks5DialerOptions{TCPTimeout: time.Second, UDPTimeout: time.Second, ResolveLocal: resolveLocal})
		for _, network := range []string{"tcp", "udp"} {
			_, err := d.Dial(network, "[fe80::1%eth0]:53")
			require.ErrorContains(t, err, "zoned IPv6 address")
		}
	}
	require.Zero(t, connections.Load())
}

// Datagrams the proxy received from others than the upstream are ignored.
func TestSocks5DialerUDPSender(t *testing.T) {
	relay, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer relay.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = io.ReadFull(conn, make([]byte, 3)) // Methods
			_, _ = conn.Write([]byte{5, 0})
			_, _ = io.ReadFull(conn, make([]byte, 10)) // UDP request
			port := relay.LocalAddr().(*net.UDPAddr).Port
			_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
		}
	}()

	header := func(ip net.IP, port byte) []byte {
		return append(append([]byte{0, 0, 0, 1}, ip.To4()...), 0, port)
	}
	upstream, other := net.IP{192, 0, 2, 1}, net.IP{198, 51, 100, 1}
	datagrams := [][]byte{
		append(header(upstream, 54), "other port"...),
		append(header(other, 53), "other address"...),
		{0, 0, 0},
		append(header(upstream, 53), "upstream"...),
	}
	for address, expected := range map[string]string{
		"192.0.2.1:53": "upstream",
		"dns.test:53":  "other address", // Not known here
	} {
		d := NewSocks5Dialer(ln.Addr().String(), Socks5DialerOptions{UDPTimeout: 5 * time.Second})
		conn, err := d.Dial("udp", address)
		require.NoError(t, err)
		defer conn.Close()
		_, err = conn.Write([]byte("query"))
		require.NoError(t, err)
		_, client, err := relay.ReadFrom(make([]byte, 100))
		require.NoError(t, err)
		for _, b := range datagrams {
			_, err = relay.WriteTo(b, client)
			require.NoError(t, err)
		}
		b := make([]byte, 100)
		n, err := conn.Read(b)
		require.NoError(t, err)
		require.Equal(t, expected, string(b[:n]))
	}
}
