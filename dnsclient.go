package rdns

import (
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"time"

	"log/slog"

	"github.com/miekg/dns"
)

// DNSClient represents a simple DNS resolver for UDP or TCP.
type DNSClient struct {
	id       string
	endpoint string
	net      string
	pipeline *Pipeline // Pipeline also provides operation metrics.
	opt      DNSClientOptions
}

type Dialer interface {
	Dial(net string, address string) (net.Conn, error)
}

type DNSClientOptions struct {
	// Local IP to use for outbound connections. If nil, a local address is chosen.
	LocalAddr   net.IP
	LocalAddrV4 net.IP
	LocalAddrV6 net.IP

	// Sets the EDNS0 UDP size for all queries sent upstream. If set to 0, queries
	// are not changed.
	UDPSize uint16

	QueryTimeout time.Duration

	// IdleTimeout is how long an upstream connection is kept without any
	// traffic before it is torn down. Zero applies the default.
	IdleTimeout time.Duration

	// Optional dialer, e.g. proxy
	Dialer Dialer

	// Linux network namespace for outbound connections.
	NetNS *NetNS

	// Linux socket options for fwmark and interface binding.
	SocketOptions SocketOptions
}

var _ Resolver = &DNSClient{}

// NewDNSClient returns a new instance of DNSClient which is a plain DNS resolver
// that supports pipelining over a single connection.
func NewDNSClient(id, endpoint, network string, opt DNSClientOptions) (*DNSClient, error) {
	if err := validEndpoint(endpoint); err != nil {
		return nil, err
	}
	client := GenericDNSClient{
		Net:           network,
		Dialer:        opt.Dialer,
		TLSConfig:     &tls.Config{},
		LocalAddr:     opt.LocalAddr,
		LocalAddrV4:   opt.LocalAddrV4,
		LocalAddrV6:   opt.LocalAddrV6,
		Timeout:       connectTimeout,
		NetNS:         opt.NetNS,
		SocketOptions: opt.SocketOptions,
	}
	return &DNSClient{
		id:       id,
		net:      network,
		endpoint: endpoint,
		pipeline: NewPipeline(id, endpoint, client, opt.QueryTimeout, opt.IdleTimeout),
		opt:      opt,
	}, nil
}

// Resolve a DNS query.
func (d *DNSClient) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	// Packing a message is not always a read-only operation, make a copy
	q = q.Copy()
	log := logger(d.id, q, ci)
	log.Debug("querying upstream resolver",
		slog.String("resolver", d.endpoint),
		slog.String("upstream-protocol", d.net),
	)

	setUDPSize(q, d.opt.UDPSize, udpReadBufferSize)

	// Remove padding before sending over the wire in plain
	stripPadding(q)
	return d.pipeline.Resolve(q)
}

func (d *DNSClient) String() string {
	return d.id
}

// The rest of a response that doesn't fit is lost.
const udpReadBufferSize = 4096

// GenericDNSClient is a workaround for dns.Client not supporting custom dialers
// (only *net.Dialer) which prevents the use of proxies. It implements the same
// Dial functionality, while supporting custom dialers.
type GenericDNSClient struct {
	Dialer        Dialer
	Net           string
	TLSConfig     *tls.Config
	LocalAddr     net.IP
	LocalAddrV4   net.IP
	LocalAddrV6   net.IP
	Timeout       time.Duration
	NetNS         *NetNS
	SocketOptions SocketOptions
}

func (d GenericDNSClient) Dial(address string) (*dns.Conn, error) {
	network := d.Net

	// If we want TLS on it, perform the handshake
	useTLS := strings.HasPrefix(network, "tcp") && strings.HasSuffix(network, "-tls")
	network = strings.TrimSuffix(network, "-tls")
	endpoint := address

	dialer := d.Dialer
	var localAddr net.IP
	if dialer == nil {
		// Resolve hostname to IP so selectLocalAddr can determine the address
		// family. Use the resolved address for the dial to avoid double resolution.
		address = resolveEndpointAddr(address)
		nd := &net.Dialer{Timeout: d.Timeout, Control: d.SocketOptions.dialerControl()}
		localAddr = selectLocalAddr(address, d.LocalAddr, d.LocalAddrV4, d.LocalAddrV6)
		if localAddr != nil {
			switch network {
			case "tcp":
				nd.LocalAddr = &net.TCPAddr{IP: localAddr, Zone: localAddrZone(localAddr, address)}
			case "udp":
				nd.LocalAddr = &net.UDPAddr{IP: localAddr, Zone: localAddrZone(localAddr, address)}
			}
		}
		dialer = nd
	}

	var (
		conn = &dns.Conn{
			UDPSize: udpReadBufferSize,
		}
		err error
	)
	// Open a raw connection, optionally in a network namespace
	if d.NetNS.isSet() {
		switch {
		case d.NetNS.usesXSocket():
			if d.Dialer != nil {
				// A custom dialer (e.g. SOCKS5) reaches the proxy through the
				// xsocket-server itself, applying socket options to that
				// socket, so just use it directly.
				conn.Conn, err = d.Dialer.Dial(network, address)
			} else {
				conn.Conn, err = dialXSocket(d.NetNS.XSocket, network, address, d.SocketOptions, localAddr, d.Timeout)
			}
		default:
			if netDialer, ok := dialer.(*net.Dialer); ok {
				conn.Conn, err = DialInNetNS(d.NetNS, network, address, netDialer)
			} else {
				err = RunInNetNS(d.NetNS, func() error {
					var e error
					conn.Conn, e = dialer.Dial(network, address)
					return e
				})
			}
		}
	} else {
		conn.Conn, err = dialer.Dial(network, address)
	}
	if err != nil {
		return nil, err
	}

	// For net.Dialer, socket options were applied via Control. Custom dialers
	// (e.g. SOCKS5) apply them when creating their own sockets; the returned
	// conn doesn't expose the underlying descriptor, so they can't be applied
	// here post-connect (nor would SO_BINDTODEVICE affect routing by then).

	// Trick dns.Conn.ReadMsgHeader() into thinking this is a packet connection (udp) so it
	// correctly handles any length-prefixes
	if network == "udp" {
		conn.Conn = packetConnWrapper{conn.Conn}
	}

	if useTLS {
		// The name in the certificate has to match what was configured, not what it resolved to
		hostname, _, err := net.SplitHostPort(endpoint)
		if err != nil {
			return nil, err
		}
		tlsConfig := d.TLSConfig
		if tlsConfig == nil {
			tlsConfig = &tls.Config{}
		}
		// Make sure a servername is set
		if tlsConfig.ServerName == "" {
			c := tlsConfig.Clone()
			c.ServerName = hostname
			tlsConfig = c
		}
		conn.Conn = tls.Client(conn.Conn, tlsConfig)
	}

	return conn, nil
}

// packetConnWrapper is another workaround for dns.Conn which checks if the Conn
// it has implements net.PacketConn and based on that distinguishes between a UDP
// connection (don't need length prefix) and TCP (need length prefix). This doesn't
// actually implement these, but dns.Conn.ReadMsgHeader() doesn't use them either.
type packetConnWrapper struct {
	net.Conn
}

var _ net.PacketConn = packetConnWrapper{}

func (c packetConnWrapper) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	panic("not implemented")
}

func (c packetConnWrapper) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	panic("not implemented")
}

// resolveEndpointAddr resolves a hostname in a host:port address to an IP.
// If the host is already an IP or resolution fails, the address is returned as-is.
func resolveEndpointAddr(address string) string {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return address
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return address
	}
	return net.JoinHostPort(ips[0].String(), port)
}

// selectLocalAddr picks the local address to use based on the target's address family.
// Priority: family-specific (V4/V6) > generic (LocalAddr) > nil.
func selectLocalAddr(target string, localAddr, localAddrV4, localAddrV6 net.IP) net.IP {
	host, _, _ := net.SplitHostPort(target)
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.Is4() && localAddrV4 != nil {
			return localAddrV4
		}
		if addr.Is6() && localAddrV6 != nil {
			return localAddrV6
		}
	}
	return localAddr
}

// localAddrZone returns the zone needed to bind to a link-local IPv6 address. Local
// addresses don't have one, so it's the zone of the target.
func localAddrZone(localAddr net.IP, target string) string {
	if localAddr.To4() != nil || !localAddr.IsLinkLocalUnicast() {
		return ""
	}
	host, _, _ := net.SplitHostPort(target)
	addr, _ := netip.ParseAddr(host)
	return addr.Zone()
}
