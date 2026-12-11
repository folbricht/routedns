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
