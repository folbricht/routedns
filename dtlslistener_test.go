package rdns

import (
	"context"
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
	"github.com/pion/dtls/v4"
	"github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v4/pkg/protocol"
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
	addr := startTestDTLSListener(t, DTLSListenerOptions{DTLSOptions: serverConfig}, upstream)

	clientConfig, err := DTLSClientConfig("", "", "", &PSK{Key: key, Identity: "test-client"})
	require.NoError(t, err)
	c, err := NewDTLSClient("test-dtls-psk-client", addr, DTLSClientOptions{DTLSOptions: clientConfig})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, err = c.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, 1, upstream.HitCount())
}

// Clients can offer several identities. The listener uses the one it has the key for,
// or the first if none has the name.
func TestDTLSListenerPSKIdentity(t *testing.T) {
	key, other := []byte("0123456789abcdef"), []byte("fedcba9876543210")
	serverConfig, err := DTLSServerConfig("", "", "", false, &PSK{Key: key, Identity: "server"})
	require.NoError(t, err)
	addr := startTestDTLSListener(t, DTLSListenerOptions{DTLSOptions: serverConfig}, new(TestResolver))
	raddr, err := net.ResolveUDPAddr("udp", addr)
	require.NoError(t, err)

	for name, psks := range map[string][]dtls.PSK{
		"matching identity": {{Identity: []byte("other"), Key: other}, {Identity: []byte("server"), Key: key}},
		"first identity":    {{Identity: []byte("client"), Key: key}, {Identity: []byte("other"), Key: other}},
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := dtls.Dial("udp", raddr,
				dtls.WithPSK(func() ([]dtls.PSK, error) { return psks, nil }, nil),
				dtls.WithCipherSuites(pskCipherSuites...),
			)
			require.NoError(t, err)
			defer conn.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			require.NoError(t, conn.HandshakeContext(ctx))
		})
	}
}

// The key has to be verified, not just accepted, so a client with the wrong
// one must not get an answer through.
func TestDTLSListenerPSKMismatch(t *testing.T) {
	t.Parallel() // Has to wait for timeouts
	upstream := new(TestResolver)

	serverConfig, err := DTLSServerConfig("", "", "", false, &PSK{Key: []byte{0x01, 0x02, 0x03, 0x04}, Identity: "test-server"})
	require.NoError(t, err)
	addr := startTestDTLSListener(t, DTLSListenerOptions{DTLSOptions: serverConfig}, upstream)

	clientConfig, err := DTLSClientConfig("", "", "", &PSK{Key: []byte{0xff, 0xfe, 0xfd, 0xfc}, Identity: "test-client"})
	require.NoError(t, err)
	c, err := NewDTLSClient("test-dtls-psk-mismatch-client", addr, DTLSClientOptions{DTLSOptions: clientConfig, QueryTimeout: time.Second})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, err = c.Resolve(q, ClientInfo{})
	require.Error(t, err, "a query must not succeed with the wrong key")
	require.Equal(t, 0, upstream.HitCount(), "the query must not reach the upstream")
}

// clientHello returns the first packet of a handshake.
func clientHello(t *testing.T) []byte {
	t.Helper()
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer sink.Close()
	client, err := dtls.Dial("udp", sink.LocalAddr().(*net.UDPAddr), dtls.WithInsecureSkipVerify(true))
	require.NoError(t, err)
	go client.Handshake()
	hello := make([]byte, 4096)
	n, _, err := sink.ReadFrom(hello)
	require.NoError(t, err)
	client.Close()
	return hello[:n]
}

// Clients that don't complete the handshake are disconnected. The read deadline that
// dns.Server sets on new connections has to apply to the handshake for that.
func TestDTLSListenerHandshakeDeadline(t *testing.T) {
	config, err := DTLSServerConfig("", "testdata/server.crt", "testdata/server.key", false, nil)
	require.NoError(t, err)
	l, err := dtls.ListenAddr("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, config...)
	require.NoError(t, err)
	defer l.Close()

	client, err := net.Dial("udp", l.Addr().String())
	require.NoError(t, err)
	defer client.Close()
	_, err = client.Write(clientHello(t))
	require.NoError(t, err)

	conn, err := dtlsListener{Listener: l, limiter: newConnLimiter("test-dtls-deadline", ListenOptions{})}.Accept()
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
	result := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 2))
		result <- err
	}()
	select {
	case err := <-result:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		require.Fail(t, "read did not time out")
	}
}

// Clients that don't complete the handshake don't prevent the listener from stopping.
func TestDTLSListenerAbandonedHandshake(t *testing.T) {
	addr, err := getUDPLnAddress()
	require.NoError(t, err)
	config, err := DTLSServerConfig("", "testdata/server.crt", "testdata/server.key", false, nil)
	require.NoError(t, err)
	s := NewDTLSListener("test-dtls-abandoned", addr, DTLSListenerOptions{DTLSOptions: config}, new(TestResolver))
	stopped := make(chan error, 1)
	go func() { stopped <- s.Start() }()
	waitForListener(t, "udp", addr)

	// The listener responds to the packet, which shows there's a connection, but gets
	// nothing more from the client.
	conn, err := net.Dial("udp", addr)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write(clientHello(t))
	require.NoError(t, err)
	_, err = conn.Read(make([]byte, 4096))
	require.NoError(t, err)

	go s.Stop()
	select {
	case err := <-stopped:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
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
	addr := startTestDTLSListener(t, DTLSListenerOptions{DTLSOptions: serverConfig}, upstream)

	clientConfig, err := DTLSClientConfig("testdata/ca.crt", "", "", nil)
	require.NoError(t, err)
	c, err := NewDTLSClient("test-dtls-large-answer", addr, DTLSClientOptions{DTLSOptions: clientConfig})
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

// Two peers both using the configs built here have to end up with forward secrecy.
// DTLS 1.3 has that whichever suite is used, since both support ECDHE. In DTLS 1.2 a
// server selects the first entry of the client's list that it also supports, so it
// depends on the order of pskCipherSuites and would silently regress if the other
// suites were moved to the front.
func TestDTLSPSKNegotiatesForwardSecrecy(t *testing.T) {
	psk := &PSK{Key: []byte("0123456789abcdef"), Identity: "client"}
	serverConfig, err := DTLSServerConfig("", "", "", false, psk)
	require.NoError(t, err)
	addr := startTestDTLSListener(t, DTLSListenerOptions{DTLSOptions: serverConfig}, new(TestResolver))
	raddr, err := net.ResolveUDPAddr("udp", addr)
	require.NoError(t, err)
	clientConfig, err := DTLSClientConfig("", "", "", psk)
	require.NoError(t, err)

	for name, test := range map[string]struct {
		max, version protocol.Version
		suite        ciphersuite.ID
	}{
		"default":  {protocol.Version1_3, protocol.Version1_3, ciphersuite.TLS_AES_128_GCM_SHA256},
		"DTLS 1.2": {protocol.Version1_2, protocol.Version1_2, ciphersuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256},
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := dtls.Dial("udp", raddr, append(clientConfig, dtls.WithMaxVersion(test.max))...)
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, conn.Handshake())
			state, ok := conn.ConnectionState()
			require.True(t, ok)
			require.Equal(t, test.version, state.NegotiatedVersion())
			require.Equal(t, test.suite, state.CipherSuiteID)
		})
	}
}

// Only packets from the upstream can end a handshake.
func TestDTLSClientForeignPackets(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer upstream.Close()
	stranger, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer stranger.Close()
	c, err := NewDTLSClient("test-dtls-foreign", upstream.LocalAddr().String(), DTLSClientOptions{})
	require.NoError(t, err)

	result := make(chan error, 1)
	go func() {
		_, err := c.pipeline.client.Dial(c.endpoint)
		result <- err
	}()
	_, client, err := upstream.ReadFrom(make([]byte, 4096))
	require.NoError(t, err)

	alert := []byte{21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 2, 40} // fatal, handshake failure
	_, err = stranger.WriteTo(alert, client)
	require.NoError(t, err)
	select {
	case err := <-result:
		require.Fail(t, "handshake ended by a packet from another address", err)
	case <-time.After(200 * time.Millisecond):
	}
	_, err = upstream.WriteTo(alert, client)
	require.NoError(t, err)
	select {
	case err := <-result:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		require.Fail(t, "handshake not ended by the upstream")
	}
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
	serverConfig = append(serverConfig, dtls.WithCertificates(tls.Certificate{Certificate: [][]byte{crt}, PrivateKey: key}))
	_, port, err := net.SplitHostPort(startTestDTLSListener(t, DTLSListenerOptions{DTLSOptions: serverConfig}, new(TestResolver)))
	require.NoError(t, err)

	tests := map[string]struct {
		host, bootstrap, serverName string
		valid                       bool
	}{
		"bootstrap, matching address":     {"server.test", "127.0.0.1", "", true},
		"bootstrap, other address":        {"other.test", "127.0.0.1", "", false},
		"bootstrap, matching server name": {"other.test", "127.0.0.1", "server.test", true},
		"bootstrap, other server name":    {"server.test", "127.0.0.1", "other.test", false},
		"bootstrap, trailing dot":         {"server.test.", "127.0.0.1", "", true},
		"server name with trailing dot":   {"127.0.0.1", "", "server.test.", true},
		"server name is just a dot":       {"127.0.0.1", "", ".", false},
		"other address":                   {"127.0.0.1", "", "", false},
		"matching server name":            {"127.0.0.1", "", "server.test", true},
		"other server name":               {"127.0.0.1", "", "other.test", false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			config, err := DTLSClientConfig("testdata/ca.crt", "", "", nil)
			require.NoError(t, err)
			c, err := NewDTLSClient("test-dtls-client", net.JoinHostPort(test.host, port), DTLSClientOptions{
				BootstrapAddr: test.bootstrap,
				ServerName:    test.serverName,
				// An empty name must not turn off the check
				DTLSOptions:  append(config, dtls.WithServerName("")),
				QueryTimeout: time.Second,
			})
			require.NoError(t, err)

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

// The zone of an address is only meant for this host. It's not sent to the server and
// not part of the name in its certificate.
func TestDTLSClientServerNameZone(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("fe80::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)

	serverNames := make(chan string, 1)
	addr := startTestDTLSListener(t, DTLSListenerOptions{DTLSOptions: []dtls.ServerOption{
		dtls.WithGetCertificate(func(info *dtls.ClientHelloInfo) (*tls.Certificate, error) {
			select {
			case serverNames <- info.ServerName:
			default:
			}
			return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
		}),
	}}, new(TestResolver))
	host, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)

	// Connects to the bootstrap address, but expects the one in the endpoint
	c, err := NewDTLSClient("test-dtls-zone", net.JoinHostPort("fe80::1%eth0", port), DTLSClientOptions{
		BootstrapAddr: host,
		DTLSOptions:   []dtls.ClientOption{dtls.WithRootCAs(roots)},
		QueryTimeout:  time.Second,
	})
	require.NoError(t, err)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, err = c.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Empty(t, <-serverNames)
}
