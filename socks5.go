package rdns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/txthinking/socks5"
)

type Socks5Dialer struct {
	*socks5.Client
	opt Socks5DialerOptions
}

type Socks5DialerOptions struct {
	Username   string
	Password   string
	UDPTimeout time.Duration
	// Limit for connecting to the proxy, and for the negotiation with it which
	// includes the connection from the proxy to the upstream. In full seconds, no
	// limit if 0.
	TCPTimeout  time.Duration
	LocalAddr   net.IP
	LocalAddrV4 net.IP
	LocalAddrV6 net.IP

	// When the resolver is configured with a name, not an IP, e.g. one.one.one.one:53
	// this setting will resolve that name locally rather than on the SOCKS proxy. The
	// name will be resolved either on the local system, or via the bootstrap-resolver
	// if one is setup.
	ResolveLocal bool

	// Linux network namespace for the connection to the SOCKS5 proxy. Only the
	// xsocket mechanism is handled here; setns-based namespaces are entered by
	// the caller (which wraps Dial in RunInNetNS). A nil or empty value reaches
	// the proxy from the current namespace.
	NetNS *NetNS

	// Linux socket options (fwmark, interface binding) applied to the socket
	// used to reach the proxy. Only honoured when dialing the proxy via xsocket;
	// other paths apply them around Dial.
	SocketOptions SocketOptions
}

var _ Dialer = (*Socks5Dialer)(nil)

func NewSocks5Dialer(addr string, opt Socks5DialerOptions) *Socks5Dialer {
	client, _ := socks5.NewClient(
		addr,
		opt.Username,
		opt.Password,
		int(opt.TCPTimeout.Seconds()),
		int(opt.UDPTimeout.Seconds()),
	)
	if opt.NetNS.usesXSocket() {
		// Reach the proxy through an xsocket-server (a network namespace we
		// can't enter with setns) by overriding the client's socket creation.
		// These per-client hooks avoid the process-wide effect of the
		// package-level socks5.DialTCP/DialUDP variables. Socket options are
		// applied to the proxy socket inside dialXSocket.
		path := opt.NetNS.XSocket
		sockOpts := opt.SocketOptions
		client.DialTCP = func(network, laddr, raddr string) (net.Conn, error) {
			return dialXSocket(path, network, raddr, sockOpts, socks5LocalIP(laddr), opt.TCPTimeout)
		}
		client.DialUDP = func(network, laddr, raddr string) (net.Conn, error) {
			return dialXSocket(path, network, raddr, sockOpts, socks5LocalIP(laddr), opt.UDPTimeout)
		}
	} else {
		// Socket options (fwmark, bind-if) must be set before connect for
		// SO_BINDTODEVICE to affect routing, and the socks5 client conn doesn't
		// expose the underlying descriptor.
		client.DialTCP = socks5SockOptsDialer(opt.NetNS, opt.SocketOptions, opt.TCPTimeout)
		client.DialUDP = socks5SockOptsDialer(opt.NetNS, opt.SocketOptions, opt.UDPTimeout)
	}
	return &Socks5Dialer{Client: client, opt: opt}
}

// socks5SockOptsDialer returns a dial hook mirroring the socks5 package's
// default dialers, but applying the socket options at socket creation.
func socks5SockOptsDialer(ns *NetNS, sockOpts SocketOptions, timeout time.Duration) func(network, laddr, raddr string) (net.Conn, error) {
	return func(network, laddr, raddr string) (net.Conn, error) {
		nd := net.Dialer{Timeout: timeout, Control: sockOpts.dialerControl()}
		if ns.isSet() {
			nd.FallbackDelay = noFallbackDelay
			if nd.Timeout == 0 { // Don't get stuck on the first of several addresses
				nd.Timeout = connectTimeout
			}
		}
		if laddr != "" {
			var err error
			if strings.HasPrefix(network, "udp") {
				nd.LocalAddr, err = net.ResolveUDPAddr(network, laddr)
			} else {
				nd.LocalAddr, err = net.ResolveTCPAddr(network, laddr)
			}
			if err != nil {
				return nil, err
			}
		}
		return nd.Dial(network, raddr)
	}
}

func (d *Socks5Dialer) Dial(network string, address string) (net.Conn, error) {
	if host, _, err := net.SplitHostPort(address); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() != "" {
			return nil, fmt.Errorf("zoned IPv6 address %q is not supported over SOCKS5", address)
		}
	}
	if d.opt.ResolveLocal {
		var err error
		if address, err = d.resolveLocal(address); err != nil {
			return nil, err
		}
	}

	var src string
	if localAddr := selectLocalAddr(address, d.opt.LocalAddr, d.opt.LocalAddrV4, d.opt.LocalAddrV6); localAddr != nil {
		// The socks5 library resolves the source address with
		// net.ResolveTCPAddr, which requires a host:port. Bind the configured
		// local IP with port 0 so the OS picks the source port; a bare IP would
		// fail with "missing port in address".
		src = net.JoinHostPort(localAddr.String(), "0")
	}

	// The socks5 library doesn't close the connection to the proxy if the
	// negotiation fails, and leaves the deadline on it if it succeeds
	var proxy net.Conn
	client := *d.Client
	client.DialTCP = func(network, laddr, raddr string) (net.Conn, error) {
		var err error
		proxy, err = d.Client.DialTCP(network, laddr, raddr)
		return proxy, err
	}
	conn, err := client.DialWithLocalAddr(network, src, address, nil)
	if err != nil {
		if proxy != nil {
			proxy.Close()
		}
		return nil, err
	}
	_ = proxy.SetDeadline(time.Time{})

	if network == "udp" {
		return newSocks5UDPConn(conn.(*socks5.Client))
	}
	return conn, nil
}

// resolveLocal looks up the name in an address, so that the proxy only gets the IP.
func (d *Socks5Dialer) resolveLocal(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return address, nil
	}
	timeout := d.opt.UDPTimeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return "", fmt.Errorf("failed to look up address for socks5 proxy: %w", err)
	}
	return net.JoinHostPort(ips[0].String(), port), nil
}

// socks5UDPConn only returns datagrams from the upstream, like a connected UDP
// socket. The proxy can receive them from anyone, and has the sender in a header.
type socks5UDPConn struct {
	*socks5.Client
	ip   net.IP // nil if the proxy looks up the name, only the port is known then
	port string
}

func newSocks5UDPConn(client *socks5.Client) (*socks5UDPConn, error) {
	host, port, err := net.SplitHostPort(client.Dst)
	if err != nil {
		client.Close()
		return nil, err
	}
	return &socks5UDPConn{Client: client, ip: net.ParseIP(host), port: port}, nil
}

func (c *socks5UDPConn) Read(b []byte) (int, error) {
	for {
		n, err := c.UDPConn.Read(b)
		if err != nil {
			return 0, err
		}
		d, err := socks5.NewDatagramFromBytes(b[:n])
		if err != nil {
			continue
		}
		host, port, err := net.SplitHostPort(d.Address())
		if err != nil || port != c.port || c.ip != nil && !c.ip.Equal(net.ParseIP(host)) {
			Log.Debug("dropping datagram from socks5 proxy with unexpected sender", "addr", c.Dst, "sender", d.Address())
			continue
		}
		return copy(b, d.Data), nil
	}
}

// socks5LocalIP extracts a local bind IP from the address string the socks5
// package passes to its dial hooks. It accepts "ip:port", a bare "ip", or an
// empty string (no binding).
func socks5LocalIP(laddr string) net.IP {
	if laddr == "" {
		return nil
	}
	if host, _, err := net.SplitHostPort(laddr); err == nil {
		laddr = host
	}
	return net.ParseIP(laddr)
}
