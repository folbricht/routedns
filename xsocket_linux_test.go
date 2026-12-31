//go:build linux

package rdns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

var xsocketTestSeq uint64

// startFakeXSocketServer starts an in-process stand-in for xsocket-server on an
// abstract Unix socket and returns its path. It speaks the xsocket protocol: it
// reads the 16-byte request, creates the requested socket (in this process's own
// namespace, which is sufficient to exercise the fd-passing/bind/connect logic)
// and returns it via SCM_RIGHTS. If forceErr is non-zero it instead replies with
// that errno and no descriptor.
func startFakeXSocketServer(t *testing.T, forceErr unix.Errno) string {
	t.Helper()
	name := fmt.Sprintf("@rdns-xsocket-test-%d-%d", os.Getpid(), atomic.AddUint64(&xsocketTestSeq, 1))

	lfd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("server socket: %v", err)
	}
	if err := unix.Bind(lfd, &unix.SockaddrUnix{Name: name}); err != nil {
		unix.Close(lfd)
		t.Fatalf("server bind: %v", err)
	}
	if err := unix.Listen(lfd, 16); err != nil {
		unix.Close(lfd)
		t.Fatalf("server listen: %v", err)
	}
	t.Cleanup(func() { unix.Close(lfd) })

	go func() {
		for {
			cfd, _, err := unix.Accept(lfd)
			if err != nil {
				return // listener closed
			}
			go serveFakeXSocket(cfd, forceErr)
		}
	}()
	return name
}

func serveFakeXSocket(cfd int, forceErr unix.Errno) {
	defer unix.Close(cfd)

	req := make([]byte, 16)
	n, _, _, _, err := unix.Recvmsg(cfd, req, nil, 0)
	if err != nil || n < len(req) {
		return
	}
	if binary.BigEndian.Uint32(req[0:]) != xsProtocolRequest {
		return
	}
	domain := int(int32(binary.BigEndian.Uint32(req[4:])))
	typ := int(int32(binary.BigEndian.Uint32(req[8:])))
	proto := int(int32(binary.BigEndian.Uint32(req[12:])))

	resp := make([]byte, 8)
	binary.BigEndian.PutUint32(resp[0:], xsProtocolResponse)

	if forceErr != 0 {
		binary.BigEndian.PutUint32(resp[4:], uint32(forceErr))
		_ = unix.Sendmsg(cfd, resp, nil, nil, 0)
		return
	}

	nfd, serr := unix.Socket(domain, typ, proto)
	if serr != nil {
		if e, ok := serr.(unix.Errno); ok {
			binary.BigEndian.PutUint32(resp[4:], uint32(e))
		}
		_ = unix.Sendmsg(cfd, resp, nil, nil, 0)
		return
	}
	defer unix.Close(nfd)
	_ = unix.Sendmsg(cfd, resp, unix.UnixRights(nfd), nil, 0)
}

func TestXSocketGetFd(t *testing.T) {
	path := startFakeXSocketServer(t, 0)
	fd, err := xsocketGetFd(path, unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("xsocketGetFd: %v", err)
	}
	// The returned fd should be a usable socket.
	if _, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE); err != nil {
		t.Errorf("returned fd is not a socket: %v", err)
	}
	unix.Close(fd)
}

func TestXSocketGetFdError(t *testing.T) {
	path := startFakeXSocketServer(t, unix.EACCES)
	_, err := xsocketGetFd(path, unix.AF_INET, unix.SOCK_STREAM, 0)
	if err == nil {
		t.Fatal("expected an error from the server")
	}
	if !errors.Is(err, unix.EACCES) {
		t.Errorf("expected EACCES, got %v", err)
	}
}

func TestListenXSocketTCP(t *testing.T) {
	path := startFakeXSocketServer(t, 0)
	ln, err := listenXSocket(path, "tcp", "127.0.0.1:0", SocketOptions{})
	if err != nil {
		t.Fatalf("listenXSocket: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err == nil {
			c.Write(buf)
		}
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "ping" {
		t.Errorf("got %q, want \"ping\"", buf)
	}
}

func TestListenUDPXSocket(t *testing.T) {
	path := startFakeXSocketServer(t, 0)
	conn, err := listenUDPXSocket(path, "udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, SocketOptions{})
	if err != nil {
		t.Fatalf("listenUDPXSocket: %v", err)
	}
	defer conn.Close()

	// No other socket can take over the address
	reuse := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) })
	}}
	if other, err := reuse.ListenPacket(t.Context(), "udp", conn.LocalAddr().String()); err == nil {
		other.Close()
		t.Fatal("address can be bound by another socket")
	}

	client, err := net.DialUDP("udp", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "ping" {
		t.Errorf("got %q, want \"ping\"", buf[:n])
	}
}

func TestDialXSocket(t *testing.T) {
	// Local echo server to connect to.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err == nil {
			c.Write(buf)
		}
	}()

	path := startFakeXSocketServer(t, 0)
	conn, err := dialXSocket(path, "tcp", ln.Addr().String(), SocketOptions{}, nil, 2*time.Second)
	if err != nil {
		t.Fatalf("dialXSocket: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("pong")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "pong" {
		t.Errorf("got %q, want \"pong\"", buf)
	}
}

func TestSockaddrFor(t *testing.T) {
	tests := []struct {
		network, address string
		wantDomain       int
		wantErr          bool
	}{
		{"tcp", "127.0.0.1:53", unix.AF_INET, false},
		{"tcp", "[::1]:53", unix.AF_INET6, false},
		{"udp", ":53", unix.AF_INET6, false}, // wildcard defaults to IPv6 (dual-stack)
		{"udp4", ":53", unix.AF_INET, false}, // explicit v4 wildcard
		{"tcp4", "[::1]:53", 0, true},        // v4 network with v6 address
		{"tcp", "127.0.0.1:bogus", 0, true},  // bad port
	}
	for _, tc := range tests {
		domain, _, err := sockaddrFor(tc.network, tc.address)
		if tc.wantErr {
			if err == nil {
				t.Errorf("sockaddrFor(%q, %q): expected error", tc.network, tc.address)
			}
			continue
		}
		if err != nil {
			t.Errorf("sockaddrFor(%q, %q): %v", tc.network, tc.address, err)
			continue
		}
		if domain != tc.wantDomain {
			t.Errorf("sockaddrFor(%q, %q): domain = %d, want %d", tc.network, tc.address, domain, tc.wantDomain)
		}
	}
}

func TestSockaddrForIPv6Zone(t *testing.T) {
	domain, sa, err := sockaddrFor("udp6", "[fe80::1%5]:53")
	if err != nil {
		t.Fatalf("sockaddrFor IPv6 numeric zone: %v", err)
	}
	if domain != unix.AF_INET6 {
		t.Fatalf("domain = %d, want %d", domain, unix.AF_INET6)
	}
	sa6, ok := sa.(*unix.SockaddrInet6)
	if !ok {
		t.Fatalf("expected *unix.SockaddrInet6, got %T", sa)
	}
	if sa6.ZoneId != 5 {
		t.Fatalf("ZoneId = %d, want 5", sa6.ZoneId)
	}
	if _, _, err := sockaddrFor("udp6", "[fe80::1%lo]:53"); err == nil {
		t.Fatal("expected error for named zone in xsocket sockaddrFor")
	}
}

// QUIC clients send to an address instead of connecting the socket, so they have to
// reject named zones themselves.
func TestQUICXSocketNamedZone(t *testing.T) {
	netns := &NetNS{XSocket: startFakeXSocketServer(t, 0)}
	doq, err := NewDoQClient("test-doq", "[fe80::1%eth0]:853", DoQClientOptions{NetNS: netns})
	if err != nil {
		t.Fatal(err)
	}
	doh, err := NewDoHClient("test-doh", "https://[fe80::1%25eth0]/dns-query", DoHClientOptions{Transport: "quic", NetNS: netns})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []Resolver{doq, doh} {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		_, err := r.Resolve(q, ClientInfo{})
		if err == nil || !strings.Contains(err.Error(), "numeric zone ID required") {
			t.Fatalf("%s: expected an error for the named zone, got %v", r, err)
		}
	}
}

// Clients can be bound to a link-local address, using the zone of the upstream.
func TestLinkLocalLocalAddr(t *testing.T) {
	ip, ifi := linkLocalAddr(t)
	pc, err := net.ListenUDP("udp6", &net.UDPAddr{IP: ip, Zone: ifi.Name})
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		_ = w.WriteMsg(new(dns.Msg).SetReply(q))
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { pc.Close() })
	port := strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port)
	named := net.JoinHostPort(ip.String()+"%"+ifi.Name, port)
	numeric := net.JoinHostPort(ip.String()+"%"+strconv.Itoa(ifi.Index), port)
	netns := &NetNS{XSocket: startFakeXSocketServer(t, 0)}

	for _, opt := range []struct {
		endpoint string
		netns    *NetNS
	}{{named, nil}, {numeric, nil}, {numeric, netns}} {
		c, err := NewDNSClient("test-dns", opt.endpoint, "udp", DNSClientOptions{LocalAddrV6: ip, NetNS: opt.netns})
		if err != nil {
			t.Fatal(err)
		}
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		if _, err := c.Resolve(q, ClientInfo{}); err != nil {
			t.Fatalf("%+v: %v", opt, err)
		}

		// QUIC clients bind the socket when they're created
		u := "https://" + strings.Replace(opt.endpoint, "%", "%25", 1) + "/dns-query"
		for _, v4 := range []net.IP{nil, net.IPv4(127, 0, 0, 1)} {
			if _, err := NewDoQClient("test-doq", opt.endpoint, DoQClientOptions{LocalAddrV4: v4, LocalAddrV6: ip, NetNS: opt.netns}); err != nil {
				t.Fatalf("doq %+v: %v", opt, err)
			}
			if _, err := NewDoHClient("test-doh", u, DoHClientOptions{Transport: "quic", LocalAddrV4: v4, LocalAddrV6: ip, NetNS: opt.netns}); err != nil {
				t.Fatalf("doh %+v: %v", opt, err)
			}
		}

		// With TCP, there's no server, but binding the socket has to work
		doh, err := NewDoHClient("test-doh", u, DoHClientOptions{LocalAddrV6: ip, NetNS: opt.netns})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := doh.Resolve(q, ClientInfo{}); !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("doh %+v: expected connection refused, got %v", opt, err)
		}
	}
}

// linkLocalAddr returns a link-local IPv6 address of this host, and its interface.
func linkLocalAddr(t *testing.T) (net.IP, net.Interface) {
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifi := range ifs {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if ok && n.IP.To4() == nil && n.IP.IsLinkLocalUnicast() && ifi.Flags&net.FlagUp != 0 {
				return n.IP, ifi
			}
		}
	}
	t.Skip("no link-local IPv6 address")
	return nil, net.Interface{}
}
