package rdns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/pion/dtls/v3"
	"github.com/stretchr/testify/require"
)

func startTestDTLSListener(t *testing.T, opt DTLSListenerOptions, upstream Resolver) string {
	t.Helper()
	addr, err := getUDPLnAddress()
	require.NoError(t, err)
	s := NewDTLSListener("test-dtls-server", addr, opt, upstream)
	go s.Start()
	t.Cleanup(func() { s.Stop() })
	waitForListener(t, "udp", addr)
	return addr
}

// A PSK handshake end-to-end, with no certificates on either side.
func TestDTLSListenerPSK(t *testing.T) {
	key := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	upstream := new(TestResolver)

	serverConfig, err := DTLSServerConfig("", "", "", false, &PSK{Key: key, Identity: "test-server"})
	require.NoError(t, err)
	addr := startTestDTLSListener(t, DTLSListenerOptions{DTLSConfig: serverConfig}, upstream)

	clientConfig, err := DTLSClientConfig("", "", "", &PSK{Key: key, Identity: "test-client"})
	require.NoError(t, err)
	c, err := NewDTLSClient("test-dtls-psk-client", addr, DTLSClientOptions{DTLSConfig: clientConfig})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, err = c.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, 1, upstream.HitCount())
}

// The key has to be verified, not just accepted, so a client with the wrong
// one must not get an answer through.
func TestDTLSListenerPSKMismatch(t *testing.T) {
	t.Parallel() // Has to wait for timeouts
	upstream := new(TestResolver)

	serverConfig, err := DTLSServerConfig("", "", "", false, &PSK{Key: []byte{0x01, 0x02, 0x03, 0x04}, Identity: "test-server"})
	require.NoError(t, err)
	addr := startTestDTLSListener(t, DTLSListenerOptions{DTLSConfig: serverConfig}, upstream)

	clientConfig, err := DTLSClientConfig("", "", "", &PSK{Key: []byte{0xff, 0xfe, 0xfd, 0xfc}, Identity: "test-client"})
	require.NoError(t, err)
	c, err := NewDTLSClient("test-dtls-psk-mismatch-client", addr, DTLSClientOptions{DTLSConfig: clientConfig, QueryTimeout: time.Second})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, err = c.Resolve(q, ClientInfo{})
	require.Error(t, err, "a query must not succeed with the wrong key")
	require.Equal(t, 0, upstream.HitCount(), "the query must not reach the upstream")
}

// Clients that don't complete the handshake are disconnected, and don't prevent
// the listener from stopping.
func TestDTLSListenerAbandonedHandshake(t *testing.T) {
	t.Parallel() // Has to wait for timeouts
	// Record the first packet of a handshake
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer sink.Close()
	client, err := dtls.DialWithOptions("udp", sink.LocalAddr().(*net.UDPAddr), dtls.WithInsecureSkipVerify(true))
	require.NoError(t, err)
	go client.Handshake()
	hello := make([]byte, 4096)
	n, _, err := sink.ReadFrom(hello)
	require.NoError(t, err)
	client.Close()

	addr, err := getUDPLnAddress()
	require.NoError(t, err)
	config, err := DTLSServerConfig("", "testdata/server.crt", "testdata/server.key", false, nil)
	require.NoError(t, err)
	s := NewDTLSListener("test-dtls-abandoned", addr, DTLSListenerOptions{DTLSConfig: config}, new(TestResolver))
	stopped := make(chan error, 1)
	go func() { stopped <- s.Start() }()
	waitForListener(t, "udp", addr)

	// The listener responds to the packet, which shows there's a connection, but gets
	// nothing more from the client.
	conn, err := net.Dial("udp", addr)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write(hello[:n])
	require.NoError(t, err)
	_, err = conn.Read(make([]byte, 4096))
	require.NoError(t, err)

	go s.Stop()
	select {
	case err := <-stopped:
		require.NoError(t, err)
	case <-time.After(2 * dtlsHandshakeTimeout):
		require.Fail(t, "listener did not stop")
	}
}

// An answer of the size the client allows is padded up to that size, and has to fit
// into the read buffer together with its length.
func TestDTLSLargeAnswer(t *testing.T) {
	const udpSize = 4096
	upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		for range 18 {
			a.Answer = append(a.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{strings.Repeat("a", 200)},
			})
		}
		return a, nil
	}}
	serverConfig, err := DTLSServerConfig("", "testdata/server.crt", "testdata/server.key", false, nil)
	require.NoError(t, err)
	addr := startTestDTLSListener(t, DTLSListenerOptions{DTLSConfig: serverConfig}, upstream)

	clientConfig, err := DTLSClientConfig("testdata/ca.crt", "", "", nil)
	require.NoError(t, err)
	c, err := NewDTLSClient("test-dtls-large-answer", addr, DTLSClientOptions{DTLSConfig: clientConfig})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeTXT)
	q.SetEdns0(udpSize, false)
	a, err := c.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.False(t, a.Truncated)
	require.Len(t, a.Answer, 18)
	a.Compress = true
	require.Equal(t, udpSize, a.Len())
}

// A client PSK without an identity is rejected up front, since pion fails the
// dial with the same requirement.
func TestDTLSClientPSKRequiresIdentity(t *testing.T) {
	_, err := DTLSClientConfig("", "", "", &PSK{Key: []byte{0x01}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "psk-identity is required")
}

// Certificates and a PSK are alternatives, not a combination. A half-specified
// certificate counts too: checking the loaded certificates rather than the file
// names would let one through and silently drop it.
func TestDTLSPSKAndCertificateRejected(t *testing.T) {
	for _, tc := range []struct{ name, crt, key string }{
		{"both", "testdata/server.crt", "testdata/server.key"},
		{"certificate only", "testdata/server.crt", ""},
		{"key only", "", "testdata/server.key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DTLSServerConfig("", tc.crt, tc.key, false, &PSK{Key: []byte{0x01}})
			require.Error(t, err)
			require.Contains(t, err.Error(), "cannot be combined with a certificate")

			_, err = DTLSClientConfig("", tc.crt, tc.key, &PSK{Key: []byte{0x01}, Identity: "client"})
			require.Error(t, err)
			require.Contains(t, err.Error(), "cannot be combined with a certificate")
		})
	}
}

// mutual-tls asks the client for a certificate, which a PSK handshake never
// sends. Without this the listener starts and then fails every handshake.
func TestDTLSPSKAndMutualTLSRejected(t *testing.T) {
	_, err := DTLSServerConfig("testdata/ca.crt", "", "", true, &PSK{Key: []byte{0x01}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "cannot be combined with mutual-tls")
}

// Two peers both using the configs built here have to end up on the forward
// secret suite. A server selects the first entry of the client's list that it
// also supports, so this depends on the order of pskCipherSuites and would
// silently regress if the AEAD suites were moved to the front.
func TestDTLSPSKNegotiatesForwardSecrecy(t *testing.T) {
	key := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}

	serverConfig, err := DTLSServerConfig("", "", "", false, &PSK{Key: key, Identity: "server"})
	require.NoError(t, err)
	clientConfig, err := DTLSClientConfig("", "", "", &PSK{Key: key, Identity: "client"})
	require.NoError(t, err)

	// Driven through the options API rather than the deprecated dtls.Listen,
	// but from the configs built above, so the suite list under test is still
	// the one this package produces.
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	require.NoError(t, err)
	ln, err := dtls.ListenWithOptions("udp", addr,
		dtls.WithPSK(serverConfig.PSK),
		dtls.WithPSKIdentityHint(serverConfig.PSKIdentityHint),
		dtls.WithCipherSuites(serverConfig.CipherSuites...),
	)
	require.NoError(t, err)
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 16)
		_, _ = conn.Read(buf) // completes the handshake on this side
	}()

	conn, err := dtls.DialWithOptions("udp", ln.Addr().(*net.UDPAddr),
		dtls.WithPSK(clientConfig.PSK),
		dtls.WithPSKIdentityHint(clientConfig.PSKIdentityHint),
		dtls.WithCipherSuites(clientConfig.CipherSuites...),
	)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	<-done

	state, ok := conn.ConnectionState()
	require.True(t, ok)
	require.Equal(t, dtls.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256, state.CipherSuiteID,
		"a PSK connection between two RouteDNS peers should use the forward secret suite")
}

// The name in the server certificate has to match the endpoint address, or the
// server name if there is one, with and without a bootstrap address.
func TestDTLSClientServerName(t *testing.T) {
	// Listener with a certificate for a name other than its address
	ca, err := tls.LoadX509KeyPair("testdata/ca.crt", "testdata/ca.key")
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(ca.Certificate[0])
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	crt, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"server.test"},
	}, caCert, &key.PublicKey, ca.PrivateKey)
	require.NoError(t, err)

	serverConfig, err := DTLSServerConfig("", "testdata/server.crt", "testdata/server.key", false, nil)
	require.NoError(t, err)
	serverConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{crt}, PrivateKey: key}}
	_, port, err := net.SplitHostPort(startTestDTLSListener(t, DTLSListenerOptions{DTLSConfig: serverConfig}, new(TestResolver)))
	require.NoError(t, err)

	tests := map[string]struct {
		host, bootstrap, serverName string
		valid                       bool
	}{
		"bootstrap, matching address":     {"server.test", "127.0.0.1", "", true},
		"bootstrap, other address":        {"other.test", "127.0.0.1", "", false},
		"bootstrap, matching server name": {"other.test", "127.0.0.1", "server.test", true},
		"bootstrap, other server name":    {"server.test", "127.0.0.1", "other.test", false},
		"other address":                   {"127.0.0.1", "", "", false},
		"matching server name":            {"127.0.0.1", "", "server.test", true},
		"other server name":               {"127.0.0.1", "", "other.test", false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			config, err := DTLSClientConfig("testdata/ca.crt", "", "", nil)
			require.NoError(t, err)
			config.ServerName = test.serverName
			c, err := NewDTLSClient("test-dtls-client", net.JoinHostPort(test.host, port), DTLSClientOptions{
				BootstrapAddr: test.bootstrap,
				DTLSConfig:    config,
				QueryTimeout:  time.Second,
			})
			require.NoError(t, err)

			// Could be shared, the name must not end up in other clients
			require.Equal(t, test.serverName, config.ServerName)

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			_, err = c.Resolve(q, ClientInfo{})
			if test.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
