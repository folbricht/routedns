package rdns

import (
	"crypto/tls"
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// The server certificate has to be for the name in the endpoint, not the IP it resolves to.
func TestDoTClientServerName(t *testing.T) {
	serverConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)
	serverNames := make(chan string, 1)
	serverConfig.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		serverNames <- hello.ServerName
		return nil, nil
	}
	ln, err := tls.Listen("tcp", ":0", serverConfig)
	require.NoError(t, err)
	server := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		_ = w.WriteMsg(nxdomain(q))
	})}
	go server.ActivateAndServe() //nolint:errcheck
	defer server.Shutdown()      //nolint:errcheck
	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)

	clientConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	c, err := NewDoTClient("test-dot", net.JoinHostPort("localhost", port), DoTClientOptions{TLSConfig: clientConfig})
	require.NoError(t, err)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, err = c.Resolve(q, ClientInfo{})
	require.Equal(t, "localhost", <-serverNames)
	require.NoError(t, err)
}

// The certificate has to be for the name in the server-name option, if there is one. The one
// used by the test listeners is for localhost.
func TestClientServerName(t *testing.T) {
	newClient := map[string]func(endpoint, bootstrap string, tlsConfig *tls.Config) (Resolver, error){
		"dot": func(endpoint, bootstrap string, tlsConfig *tls.Config) (Resolver, error) {
			return NewDoTClient("test-name", endpoint, DoTClientOptions{BootstrapAddr: bootstrap, TLSConfig: tlsConfig})
		},
		"doq": func(endpoint, bootstrap string, tlsConfig *tls.Config) (Resolver, error) {
			return NewDoQClient("test-name", endpoint, DoQClientOptions{BootstrapAddr: bootstrap, TLSConfig: tlsConfig})
		},
		"doh": func(endpoint, bootstrap string, tlsConfig *tls.Config) (Resolver, error) {
			return NewDoHClient("test-name", "https://"+endpoint+"/dns-query", DoHClientOptions{BootstrapAddr: bootstrap, TLSConfig: tlsConfig})
		},
		"doh-quic": func(endpoint, bootstrap string, tlsConfig *tls.Config) (Resolver, error) {
			return NewDoHClient("test-name", "https://"+endpoint+"/dns-query", DoHClientOptions{BootstrapAddr: bootstrap, TLSConfig: tlsConfig, Transport: "quic"})
		},
	}
	tests := []struct {
		host, serverName string
		valid            bool
	}{
		{"localhost", "", true},
		{"example.com", "", false},
		{"example.com", "localhost", true},
		{"localhost", "example.com", false},
	}
	for protocol, newClient := range newClient {
		host, port, err := net.SplitHostPort(startTestListener(t, protocol, ListenOptions{}, false, new(TestResolver)))
		require.NoError(t, err)
		for _, test := range tests {
			t.Run(protocol+"/"+test.host+"/"+test.serverName, func(t *testing.T) {
				tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", test.serverName)
				require.NoError(t, err)
				c, err := newClient(net.JoinHostPort(test.host, port), host, tlsConfig)
				require.NoError(t, err)
				q := new(dns.Msg)
				q.SetQuestion("example.com.", dns.TypeA)
				_, err = c.Resolve(q, ClientInfo{})
				require.Equal(t, test.valid, err == nil, "%v", err)
			})
		}
	}
}
