package rdns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Protocols that don't use TLS, the rest supports mutual TLS.
var plainProtocols = []string{"udp", "tcp"}
var tlsProtocols = []string{"dot", "doh", "doh-quic", "doq", "dtls"}

// startTestListener starts a listener and returns it with its address.
func startTestListener(t *testing.T, protocol string, opt ListenOptions, mutualTLS bool, upstream Resolver) (Listener, string) {
	t.Helper()
	const ca, crt, key = "testdata/ca.crt", "testdata/server.crt", "testdata/server.key"
	tlsConfig, err := TLSServerConfig(ca, crt, key, mutualTLS)
	require.NoError(t, err)
	dtlsConfig, err := DTLSServerConfig(ca, crt, key, mutualTLS, nil)
	require.NoError(t, err)

	getAddress := getUDPLnAddress
	switch protocol {
	case "tcp", "dot", "doh":
		getAddress = getLnAddress
	}
	addr, err := getAddress()
	require.NoError(t, err)

	var s Listener
	id := "test-listener-" + protocol
	switch protocol {
	case "udp", "tcp":
		s = NewDNSListener(id, addr, protocol, opt, upstream)
	case "dot":
		s = NewDoTListener(id, addr, "", DoTListenerOptions{ListenOptions: opt, TLSConfig: tlsConfig}, upstream)
	case "doh":
		s, err = NewDoHListener(id, addr, DoHListenerOptions{ListenOptions: opt, TLSConfig: tlsConfig}, upstream)
	case "doh-quic":
		s, err = NewDoHListener(id, addr, DoHListenerOptions{ListenOptions: opt, TLSConfig: tlsConfig, Transport: "quic"}, upstream)
	case "doq":
		s = NewQUICListener(id, addr, DoQListenerOptions{ListenOptions: opt, TLSConfig: tlsConfig}, upstream)
	case "dtls":
		s = NewDTLSListener(id, addr, DTLSListenerOptions{ListenOptions: opt, DTLSConfig: dtlsConfig}, upstream)
	default:
		require.Fail(t, "unknown protocol")
	}
	require.NoError(t, err)
	go s.Start()
	t.Cleanup(func() { s.Stop() })
	return s, addr
}

// newTestClient returns a client for a listener, with an optional client certificate.
func newTestClient(t *testing.T, protocol, addr, crt, key string) Resolver {
	t.Helper()
	tlsConfig, err := TLSClientConfig("testdata/ca.crt", crt, key, "")
	require.NoError(t, err)
	dtlsConfig, err := DTLSClientConfig("testdata/ca.crt", crt, key, nil)
	require.NoError(t, err)

	var c Resolver
	id := "test-client-" + protocol
	const timeout = 500 * time.Millisecond
	switch protocol {
	case "udp", "tcp":
		c, err = NewDNSClient(id, addr, protocol, DNSClientOptions{QueryTimeout: timeout})
	case "dot":
		c, err = NewDoTClient(id, addr, DoTClientOptions{TLSConfig: tlsConfig, QueryTimeout: timeout})
	case "doh":
		c, err = NewDoHClient(id, "https://"+addr+"/dns-query", DoHClientOptions{TLSConfig: tlsConfig, QueryTimeout: timeout})
	case "doh-quic":
		c, err = NewDoHClient(id, "https://"+addr+"/dns-query", DoHClientOptions{TLSConfig: tlsConfig, QueryTimeout: timeout, Transport: "quic"})
	case "doq":
		c, err = NewDoQClient(id, addr, DoQClientOptions{TLSConfig: tlsConfig, QueryTimeout: timeout})
	case "dtls":
		c, err = NewDTLSClient(id, addr, DTLSClientOptions{DTLSConfig: dtlsConfig, QueryTimeout: timeout})
	default:
		require.Fail(t, "unknown protocol")
	}
	require.NoError(t, err)
	return c
}

// requireRcode waits for a response, since the listener may not be ready yet.
func requireRcode(t *testing.T, rcode int, c Resolver) {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	require.EventuallyWithT(t, func(t *assert.CollectT) {
		a, err := c.Resolve(q, ClientInfo{})
		require.NoError(t, err)
		require.Equal(t, rcode, a.Rcode)
	}, 10*time.Second, 50*time.Millisecond)
}

// Clients need a certificate issued by the CA if mutual TLS is enabled.
func TestListenerMutualTLS(t *testing.T) {
	forgedCrt, forgedKey := forgedClientCert(t)
	for _, protocol := range tlsProtocols {
		t.Run(protocol, func(t *testing.T) {
			upstream := new(TestResolver)
			_, addr := startTestListener(t, protocol, ListenOptions{}, true, upstream)
			requireRcode(t, dns.RcodeSuccess, newTestClient(t, protocol, addr, "testdata/client.crt", "testdata/client.key"))
			hits := upstream.HitCount()

			rejected := map[string]Resolver{
				"no certificate":     newTestClient(t, protocol, addr, "", ""),
				"forged certificate": newTestClient(t, protocol, addr, forgedCrt, forgedKey),
			}
			for name, c := range rejected {
				q := new(dns.Msg)
				q.SetQuestion("example.com.", dns.TypeA)
				_, err := c.Resolve(q, ClientInfo{})
				require.Error(t, err, name)
			}
			require.Equal(t, hits, upstream.HitCount())
		})
	}
}

// Only clients in the allowed networks get answers.
func TestListenerAllowedNet(t *testing.T) {
	_, local, err := net.ParseCIDR("127.0.0.0/8")
	require.NoError(t, err)
	_, other, err := net.ParseCIDR("192.0.2.0/24")
	require.NoError(t, err)

	for _, protocol := range append(plainProtocols, tlsProtocols...) {
		t.Run(protocol+" allowed", func(t *testing.T) {
			opt := ListenOptions{AllowedNet: []*net.IPNet{other, local}}
			_, addr := startTestListener(t, protocol, opt, false, new(TestResolver))
			requireRcode(t, dns.RcodeSuccess, newTestClient(t, protocol, addr, "", ""))
		})
		t.Run(protocol+" refused", func(t *testing.T) {
			upstream := new(TestResolver)
			opt := ListenOptions{AllowedNet: []*net.IPNet{other}}
			s, addr := startTestListener(t, protocol, opt, false, upstream)
			c := newTestClient(t, protocol, addr, "", "")

			// DoQ drops the connection rather than respond to queries
			if doq, ok := s.(*DoQListener); ok {
				drops := doq.metrics.drop.Value()
				require.EventuallyWithT(t, func(t *assert.CollectT) {
					q := new(dns.Msg)
					q.SetQuestion("example.com.", dns.TypeA)
					_, err := c.Resolve(q, ClientInfo{})
					require.Error(t, err)
					require.Greater(t, doq.metrics.drop.Value(), drops)
				}, 10*time.Second, 50*time.Millisecond)
			} else {
				requireRcode(t, dns.RcodeRefused, c)
			}
			require.Equal(t, 0, upstream.HitCount())
		})
	}
}

// forgedClientCert returns the files of a client certificate that names the CA as issuer but
// isn't signed by it. Clients don't send certificates with an issuer unknown to the server.
func forgedClientCert(t *testing.T) (string, string) {
	t.Helper()
	b, err := os.ReadFile("testdata/ca.crt")
	require.NoError(t, err)
	block, _ := pem.Decode(b)
	ca, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	crt, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &x509.Certificate{RawSubject: ca.RawSubject}, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	crtFile, keyFile := filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
	require.NoError(t, os.WriteFile(crtFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return crtFile, keyFile
}
