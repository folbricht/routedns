package rdns

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DNSListener is a standard DNS listener for UDP or TCP.
type DNSListener struct {
	*dns.Server
	id  string
	opt ListenOptions
}

var _ Listener = &DNSListener{}

type ListenOptions struct {
	// Network allowed to query this listener.
	AllowedNet []*net.IPNet

	// Linux network namespace for the listening socket.
	NetNS *NetNS

	// Linux socket options for fwmark and interface binding.
	SocketOptions SocketOptions

	// Maximum number of open connections. Uses the default if 0. Not used by UDP
	// listeners.
	MaxConnections int
}

// NewDNSListener returns an instance of either a UDP or TCP DNS listener.
func NewDNSListener(id, addr, net string, opt ListenOptions, resolver Resolver) *DNSListener {
	handler := listenHandler(id, strings.TrimRight(net, "46"), addr, resolver, opt.AllowedNet)
	if strings.HasPrefix(net, "tcp") {
		return &DNSListener{id: id, Server: newStreamServer(addr, net, handler), opt: opt}
	}
	return &DNSListener{
		id: id,
		Server: &dns.Server{
			Addr:    addr,
			Net:     net,
			Handler: handler,

			// One more byte to be able to tell when a query is too large
			UDPSize:        maxUDPQuerySize + 1,
			DecorateReader: func(r dns.Reader) dns.Reader { return udpQueryReader{r} },
		},
		opt: opt,
	}
}

// Largest query accepted by UDP listeners.
const maxUDPQuerySize = 1232

// udpQueryReader rejects queries over UDP that are too large. They're cut off when
// reading them and could still be valid, but without some of the records.
type udpQueryReader struct {
	dns.Reader
}

func (r udpQueryReader) ReadUDP(conn *net.UDPConn, timeout time.Duration) ([]byte, *dns.SessionUDP, error) {
	b, session, err := r.Reader.ReadUDP(conn, timeout)
	if len(b) > maxUDPQuerySize {
		clear(b[4:6]) // The server responds with FORMERR if there's no question
	}
	return b, session, err
}

// Start the DNS listener.
func (s DNSListener) Start() error {
	Log.Info("starting listener", "id", s.id, "protocol", s.Net, "addr", s.Addr)
	switch {
	case strings.HasPrefix(s.Net, "tcp"):
		ln, err := listenTCP(s.id, s.Net, s.Addr, s.opt)
		if err != nil {
			return err
		}
		s.Server.Listener = ln
	case strings.HasPrefix(s.Net, "udp"):
		pc, err := ListenPacketInNetNS(context.Background(), s.opt.NetNS, s.Net, s.Addr, s.opt.SocketOptions)
		if err != nil {
			return err
		}
		s.Server.PacketConn = pc
	default:
		return fmt.Errorf("unsupported network %q", s.Net)
	}
	return s.ActivateAndServe()
}

func (s DNSListener) Stop() error {
	return s.Server.Shutdown()
}

func (s DNSListener) String() string {
	return s.id
}

// DNS handler to forward all incoming requests to a given resolver.
func listenHandler(id, protocol, addr string, r Resolver, allowedNet []*net.IPNet) dns.HandlerFunc {
	metrics := newListenerMetrics("listener", id)
	return func(w dns.ResponseWriter, req *dns.Msg) {
		var err error

		ci := ClientInfo{
			Listener:     id,
			Protocol:     protocol,
			ListenerAddr: addr,
		}

		if r, ok := w.(interface{ ConnectionState() *tls.ConnectionState }); ok {
			connState := r.ConnectionState()
			if connState != nil {
				ci.TLSServerName = connState.ServerName
			}
		}

		switch addr := w.RemoteAddr().(type) {
		case *net.TCPAddr:
			ci.SourceIP = addr.IP
		case *net.UDPAddr:
			ci.SourceIP = addr.IP
		}

		log := logger(id, req, ci)
		if len(req.Question) == 0 {
			metrics.err.Add("noquestion", 1)
			log.Warn("dropping query with no Question section")
			return
		}
		log.Debug("received query")
		metrics.query.Add(1)

		a := new(dns.Msg)
		if !isAllowed(allowedNet, ci.SourceIP) {
			metrics.err.Add("acl", 1)
			log.Debug("refusing client ip")
			a.SetRcode(req, dns.RcodeRefused)
		} else if err = validateQuery(req); err != nil {
			metrics.err.Add("invalidquery", 1)
			log.Warn("rejecting invalid query", "error", err)
			a.SetRcode(req, dns.RcodeFormatError)
		} else {
			log.Debug("forwarding query to resolver", "resolver", r.String())
			a, err = r.Resolve(req, ci)
			if err != nil {
				metrics.err.Add("resolve", 1)
				log.Warn("failed to resolve", "error", err)
				a = servfail(req)
			}
		}

		// A nil response from the resolvers means "drop". The connection stays open, it
		// can be shared by several clients of a forwarder.
		if a == nil {
			metrics.drop.Add(1)
			return
		}

		// Name servers must compress responses (RFC 1123 6.1.2.4)
		a.Compress = true
		stripEDNS0(req, a)

		// The size the client allows only applies to datagrams
		datagram := protocol == "udp" || protocol == "dtls"
		maxSize := dns.MaxMsgSize
		if datagram {
			maxSize = dns.MinMsgSize
			if edns0 := req.IsEdns0(); edns0 != nil {
				maxSize = int(edns0.UDPSize())
			}
		}

		// If the client asked via DoT and EDNS0 is enabled, the response should be padded for extra security.
		// See rfc7830 and rfc8467.
		pad := protocol == "dot" || protocol == "dtls"
		if pad {
			padAnswer(req, a, maxSize)
		} else {
			stripPadding(a)
		}

		// Check the response actually fits if the query was sent over UDP. If not, respond with TC flag.
		if datagram {
			a.Truncate(maxSize)
			// Truncate turns compression off if the message fits without it. Keep it on, a
			// forwarder may relay the answer to a client with a smaller limit.
			a.Compress = true
		}

		metrics.response.Add(rCode(a), 1)
		p, bufPtr, err := packToPool(a)
		if err != nil {
			metrics.err.Add("pack", 1)
			log.Warn("failed to encode response", "error", err)
			if p, bufPtr, err = packServfail(req, pad); err != nil {
				return
			}
		}
		_, err = w.Write(p)
		putPackBufAfterWrite(bufPtr, err)
	}
}

func isAllowed(allowedNet []*net.IPNet, ip net.IP) bool {
	if len(allowedNet) == 0 {
		return true
	}
	for _, net := range allowedNet {
		if net.Contains(ip) {
			return true
		}
	}
	return false
}

// allowedNetHandler wraps an HTTP handler and refuses requests from clients that
// are not in one of the allowed networks.
func allowedNetHandler(allowedNet []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client, _ := netip.ParseAddrPort(r.RemoteAddr)
		if !isAllowed(allowedNet, client.Addr().AsSlice()) {
			Log.Debug("refusing client ip", "client", r.RemoteAddr)
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
