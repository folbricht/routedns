//go:build linux

package rdns

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Listeners with the socket from an xsocket-server, or bound to an interface.
func TestDTLSListenerSocket(t *testing.T) {
	serverConfig, err := DTLSServerConfig("", "testdata/server.crt", "testdata/server.key", false, nil)
	require.NoError(t, err)
	clientConfig, err := DTLSClientConfig("testdata/ca.crt", "", "", nil)
	require.NoError(t, err)

	for name, opt := range map[string]ListenOptions{
		"xsocket": {NetNS: &NetNS{XSocket: startXSocketServer(t, XSocketServerOptions{})}},
		"bind-if": {SocketOptions: SocketOptions{BindInterface: "lo"}},
	} {
		t.Run(name, func(t *testing.T) {
			addr := startTestDTLSListener(t, DTLSListenerOptions{ListenOptions: opt, DTLSOptions: serverConfig}, new(TestResolver))
			c, err := NewDTLSClient("test-dtls-client", addr, DTLSClientOptions{DTLSOptions: clientConfig, QueryTimeout: time.Second})
			require.NoError(t, err)
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			_, err = c.Resolve(q, ClientInfo{})
			require.NoError(t, err)
		})
	}

	t.Run("bind-if without the interface", func(t *testing.T) {
		opt := ListenOptions{SocketOptions: SocketOptions{BindInterface: "missing0"}}
		s := NewDTLSListener("test-dtls-server", "127.0.0.1:0", DTLSListenerOptions{ListenOptions: opt, DTLSOptions: serverConfig}, new(TestResolver))
		require.ErrorIs(t, s.Start(), unix.ENODEV)
	})
}

// A listener with a hostname only uses the address of it.
func TestDTLSListenerHostname(t *testing.T) {
	addr, err := getUDPLnAddress()
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	config, err := DTLSServerConfig("", "testdata/server.crt", "testdata/server.key", false, nil)
	require.NoError(t, err)
	s := NewDTLSListener("test-dtls-server", "localhost:"+port, DTLSListenerOptions{DTLSOptions: config}, new(TestResolver))
	go s.Start()
	t.Cleanup(func() { s.Stop() })
	waitForListener(t, "udp", addr)

	// The port would be in use if it was listening on all addresses
	conn, err := net.ListenPacket("udp", "127.0.0.2:"+port)
	require.NoError(t, err)
	conn.Close()
}
