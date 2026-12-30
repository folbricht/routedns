package rdns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/pion/dtls/v4"
)

// DTLSClient is a DNS-over-DTLS resolver.
type DTLSClient struct {
	id       string
	endpoint string
	pipeline *Pipeline // Pipeline also provides operation metrics.
	opt      DTLSClientOptions
}

// DTLSClientOptions contains options used by the DNS-over-DTLS resolver.
type DTLSClientOptions struct {
	// Bootstrap address - IP to use for the service instead of looking up
	// the service's hostname with potentially plain DNS.
	BootstrapAddr string

	// Local IP to use for outbound connections. If nil, a local address is chosen.
	LocalAddr   net.IP
	LocalAddrV4 net.IP
	LocalAddrV6 net.IP

	// Sets the EDNS0 UDP size for all queries sent upstream. If set to 0, queries
	// are not changed.
	UDPSize uint16

	// Name in the server certificate. The host in the endpoint if empty.
	ServerName string

	// Options for the DTLS connection. ServerName replaces a name set in here.
	DTLSOptions []dtls.ClientOption

	QueryTimeout time.Duration

	// IdleTimeout is how long an upstream connection is kept without any
	// traffic before it is torn down. Zero applies the default.
	IdleTimeout time.Duration

	// Linux network namespace for outbound connections.
	NetNS *NetNS

	// Linux socket options for fwmark and interface binding.
	SocketOptions SocketOptions
}

var _ Resolver = &DTLSClient{}

// NewDTLSClient instantiates a new DNS-over-DTLS resolver.
func NewDTLSClient(id, endpoint string, opt DTLSClientOptions) (*DTLSClient, error) {
	if err := validEndpoint(endpoint); err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, err
	}
	// Any name is accepted in the server certificate if there's no server name. Set it
	// last, an empty one in the options would turn off the check. The name in the
	// handshake can't have a trailing dot (RFC 6066 3).
	serverName := strings.TrimSuffix(opt.ServerName, ".")
	if serverName == "" {
		serverName = strings.TrimSuffix(host, ".")
		if addr, err := netip.ParseAddr(serverName); err == nil {
			serverName = addr.WithZone("").String()
		}
	}
	dtlsOptions := append(slices.Clone(opt.DTLSOptions), dtls.WithServerName(serverName))

	// If a bootstrap address was provided, use the IP for the connection.
	if opt.BootstrapAddr != "" {
		if _, err := netip.ParseAddr(opt.BootstrapAddr); err != nil {
			return nil, fmt.Errorf("failed to parse bootstrap address '%s'", opt.BootstrapAddr)
		}
		endpoint = net.JoinHostPort(opt.BootstrapAddr, port)
	}
	client := &dtlsDialer{
		GenericDNSClient: GenericDNSClient{
			Net:           "udp",
			LocalAddr:     opt.LocalAddr,
			LocalAddrV4:   opt.LocalAddrV4,
			LocalAddrV6:   opt.LocalAddrV6,
			Timeout:       connectTimeout,
			NetNS:         opt.NetNS,
			SocketOptions: opt.SocketOptions,
		},
		dtlsOptions: dtlsOptions,
	}
	return &DTLSClient{
		id:       id,
		endpoint: endpoint,
		pipeline: NewPipeline(id, endpoint, client, opt.QueryTimeout, opt.IdleTimeout),
		opt:      opt,
	}, nil
}

// Resolve a DNS query.
func (d *DTLSClient) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	// Packing a message is not always a read-only operation, make a copy
	q = q.Copy()

	log := logger(d.id, q, ci)
	log.Debug("querying upstream resolver",
		"resolver", d.endpoint,
		"upstream-protocol", "dtls",
	)

	setUDPSize(q, d.opt.UDPSize, dtlsReadBufferSize-2) // Responses have a 2-byte prefix

	// Add padding to the query before sending over TLS
	padQuery(q)
	return d.pipeline.Resolve(q)
}

func (d *DTLSClient) String() string {
	return d.id
}

type dtlsDialer struct {
	GenericDNSClient
	dtlsOptions []dtls.ClientOption
}

func (d dtlsDialer) Dial(address string) (*dns.Conn, error) {
	conn, err := d.GenericDNSClient.Dial(address)
	if err != nil {
		return nil, err
	}
	c, err := dtls.Client(connectedPacketConn{conn.Conn}, conn.RemoteAddr(), d.dtlsOptions...)
	if err != nil {
		conn.Close()
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	if err := c.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return &dns.Conn{Conn: &dtlsConn{Conn: c}}, nil
}

// connectedPacketConn is a connected UDP socket, which only receives packets from the
// upstream.
type connectedPacketConn struct {
	net.Conn
}

func (c connectedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}

func (c connectedPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }
