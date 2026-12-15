package rdns

import (
	"crypto/tls"
	"errors"
	"strings"

	"github.com/miekg/dns"
)

// DoTListener is a DNS listener/server for DNS-over-TLS.
type DoTListener struct {
	*dns.Server
	id  string
	opt DoTListenerOptions
}

var _ Listener = &DoTListener{}

// DoTListenerOptions contains options used by the DNS-over-TLS server.
type DoTListenerOptions struct {
	ListenOptions

	TLSConfig *tls.Config
}

// NewDoTListener returns an instance of a DNS-over-TLS listener.
func NewDoTListener(id, addr, network string, opt DoTListenerOptions, resolver Resolver) *DoTListener {
	switch network {
	case "", "tcp":
		network = "tcp-tls"
	case "tcp4":
		network = "tcp4-tls"
	case "tcp6":
		network = "tcp6-tls"
	}
	return &DoTListener{
		id: id,
		Server: &dns.Server{
			Addr:      addr,
			Net:       network,
			TLSConfig: opt.TLSConfig,
			Handler:   listenHandler(id, "dot", addr, resolver, opt.AllowedNet),
		},
		opt: opt,
	}
}

// Start the Dot server.
func (s DoTListener) Start() error {
	Log.Info("starting listener",
		"id", s.id,
		"protocol", "dot",
		"addr", s.Addr)
	if s.TLSConfig == nil || len(s.TLSConfig.Certificates) == 0 && s.TLSConfig.GetCertificate == nil {
		return errors.New("no server certificate configured")
	}
	ln, err := listenTCP(s.id, strings.TrimSuffix(s.Net, "-tls"), s.Addr, s.opt.ListenOptions)
	if err != nil {
		return err
	}
	s.Server.Listener = tls.NewListener(ln, s.Server.TLSConfig)
	return s.ActivateAndServe()
}

// Stop the server.
func (s DoTListener) Stop() error {
	Log.Info("stopping listener",
		"id", s.id,
		"protocol", "dot",
		"addr", s.Addr)
	return s.Shutdown()
}

func (s DoTListener) String() string {
	return s.id
}
