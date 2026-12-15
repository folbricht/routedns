package rdns

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
	quic "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

// Protocols that don't use TLS, the rest supports mutual TLS.
var plainProtocols = []string{"udp", "tcp"}
var tlsProtocols = []string{"dot", "doh", "doh-quic", "doq", "dtls"}

// startTestListener starts a listener and returns its address.
func startTestListener(t *testing.T, protocol string, opt ListenOptions, mutualTLS bool, upstream Resolver) string {
	t.Helper()
	const ca, crt, key = "testdata/ca.crt", "testdata/server.crt", "testdata/server.key"
	tlsConfig, err := TLSServerConfig(ca, crt, key, mutualTLS)
	require.NoError(t, err)
	dtlsConfig, err := DTLSServerConfig(ca, crt, key, mutualTLS, nil)
	require.NoError(t, err)

	network, getAddress := "udp", getUDPLnAddress
	switch protocol {
	case "tcp", "dot", "doh":
		network, getAddress = "tcp", getLnAddress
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
		s = NewDTLSListener(id, addr, DTLSListenerOptions{ListenOptions: opt, DTLSOptions: dtlsConfig}, upstream)
	default:
		require.Fail(t, "unknown protocol")
	}
	require.NoError(t, err)
	go s.Start()
	t.Cleanup(func() { s.Stop() })
	waitForListener(t, network, addr)
	return addr
}

// waitForListener waits until something is listening on the address.
func waitForListener(t *testing.T, network, addr string) {
	t.Helper()
	probe := func() error {
		conn, err := net.Dial(network, addr)
		if err != nil {
			return err
		}
		defer conn.Close()
		if network == "tcp" {
			return nil
		}

		// There's no connection, but packets to a closed port are refused
		if _, err := conn.Write([]byte{0}); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			return err
		}
		return nil
	}
	var err error
	for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(5 * time.Millisecond) {
		if err = probe(); err == nil {
			return
		}
	}
	require.NoError(t, err, "listener not ready")
}

// newTestClient returns a client for a listener, with an optional client certificate.
func newTestClient(t *testing.T, protocol, addr, ca, crt, key string) Resolver {
	t.Helper()
	tlsConfig, err := TLSClientConfig(ca, crt, key, "")
	require.NoError(t, err)
	dtlsConfig, err := DTLSClientConfig(ca, crt, key, nil)
	require.NoError(t, err)

	var c Resolver
	id := "test-client-" + protocol
	const timeout = 2 * time.Second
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
		c, err = NewDTLSClient(id, addr, DTLSClientOptions{DTLSOptions: dtlsConfig, QueryTimeout: timeout})
	default:
		require.Fail(t, "unknown protocol")
	}
	require.NoError(t, err)
	return c
}

func requireRcode(t *testing.T, rcode int, c Resolver) {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	a, err := c.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, rcode, a.Rcode)
}

// Queries are passed to the resolver of the listener, and its response to the client.
func TestListener(t *testing.T) {
	for _, protocol := range append(plainProtocols, tlsProtocols...) {
		t.Run(protocol, func(t *testing.T) {
			upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
				a := new(dns.Msg)
				a.SetReply(q)
				rr, err := dns.NewRR(q.Question[0].Name + " 60 IN A 192.0.2.1")
				a.Answer = []dns.RR{rr}
				return a, err
			}}
			addr := startTestListener(t, protocol, ListenOptions{}, false, upstream)
			c := newTestClient(t, protocol, addr, "testdata/ca.crt", "", "")

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			a, err := c.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, q.Id, a.Id)
			require.Equal(t, q.Question, a.Question)
			require.Len(t, a.Answer, 1)
			require.Equal(t, "192.0.2.1", a.Answer[0].(*dns.A).A.String())
			require.Equal(t, 1, upstream.HitCount())
		})
	}
}

// Clients get a response even if the one from the resolver can't be encoded.
func TestListenerInvalidResponse(t *testing.T) {
	upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		a.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
			Hdr:    dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
			Target: ".",
			Value:  []dns.SVCBKeyValue{&dns.SVCBAlpn{Alpn: []string{""}}},
		}}}
		return a, nil
	}}
	for _, protocol := range append(plainProtocols, tlsProtocols...) {
		t.Run(protocol, func(t *testing.T) {
			errorCount := newListenerMetrics("listener", "test-listener-"+protocol).err
			key := "pack"
			if protocol == "doq" {
				key = "encode"
			}
			before := metricValue(errorCount, key)
			addr := startTestListener(t, protocol, ListenOptions{}, false, upstream)
			c := newTestClient(t, protocol, addr, "testdata/ca.crt", "", "")

			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeHTTPS)
			q.SetEdns0(4096, false)
			a, err := c.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, dns.RcodeServerFailure, a.Rcode)
			require.Equal(t, before+1, metricValue(errorCount, key))
			if slices.Contains(tlsProtocols, protocol) {
				require.Equal(t, ResponsePaddingBlockSize, a.Len())
			}
		})
	}
}

// Clients don't send queries to a listener with a certificate that isn't issued by their CA.
func TestListenerUnknownCA(t *testing.T) {
	for _, protocol := range tlsProtocols {
		t.Run(protocol, func(t *testing.T) {
			upstream := new(TestResolver)
			addr := startTestListener(t, protocol, ListenOptions{}, false, upstream)
			c := newTestClient(t, protocol, addr, "testdata/client.crt", "", "")
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			_, err := c.Resolve(q, ClientInfo{})
			require.ErrorContains(t, err, "certificate")
			require.Equal(t, 0, upstream.HitCount())
		})
	}
}

// Clients only receive EDNS0 if they use it.
func TestListenerEDNS0(t *testing.T) {
	ede := []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeBlocked, ExtraText: "blocked"}}
	upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a := nxdomain(q)
		a.SetEdns0(4096, false)
		a.IsEdns0().Option = slices.Clone(ede)
		a.Extra = append(a.Extra, &dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IP{192, 0, 2, 1}})
		return a, nil
	}}
	for _, protocol := range append(plainProtocols, tlsProtocols...) {
		t.Run(protocol, func(t *testing.T) {
			addr := startTestListener(t, protocol, ListenOptions{}, false, upstream)
			c := newTestClient(t, protocol, addr, "testdata/ca.crt", "", "")
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			a, err := c.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, dns.RcodeNameError, a.Rcode)
			require.Nil(t, a.IsEdns0())
			require.Len(t, a.Extra, 1)

			q.SetEdns0(4096, false)
			a, err = c.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Subset(t, a.IsEdns0().Option, ede)
			require.Len(t, a.Extra, 2)
		})
	}
}

// Encrypted responses are padded if the client supports EDNS0.
func TestListenerPadding(t *testing.T) {
	upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		return a, nil
	}}
	for _, protocol := range append(plainProtocols, tlsProtocols...) {
		t.Run(protocol, func(t *testing.T) {
			addr := startTestListener(t, protocol, ListenOptions{}, false, upstream)
			c := newTestClient(t, protocol, addr, "testdata/ca.crt", "", "")
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			a, err := c.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Nil(t, a.IsEdns0())

			q.SetEdns0(4096, false)
			a, err = c.Resolve(q, ClientInfo{})
			require.NoError(t, err)
			if slices.Contains(tlsProtocols, protocol) {
				require.Equal(t, ResponsePaddingBlockSize, a.Len())
			} else {
				require.Less(t, a.Len(), 100)
			}
		})
	}
}

// Clients need a certificate issued by the CA if mutual TLS is enabled.
func TestListenerMutualTLS(t *testing.T) {
	forgedCrt, forgedKey := forgedClientCert(t)
	for _, protocol := range tlsProtocols {
		t.Run(protocol, func(t *testing.T) {
			upstream := new(TestResolver)
			addr := startTestListener(t, protocol, ListenOptions{}, true, upstream)
			requireRcode(t, dns.RcodeSuccess, newTestClient(t, protocol, addr, "testdata/ca.crt", "testdata/client.crt", "testdata/client.key"))
			hits := upstream.HitCount()

			rejected := map[string]Resolver{
				"no certificate":     newTestClient(t, protocol, addr, "testdata/ca.crt", "", ""),
				"forged certificate": newTestClient(t, protocol, addr, "testdata/ca.crt", forgedCrt, forgedKey),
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
			addr := startTestListener(t, protocol, opt, false, new(TestResolver))
			requireRcode(t, dns.RcodeSuccess, newTestClient(t, protocol, addr, "testdata/ca.crt", "", ""))
		})
		t.Run(protocol+" refused", func(t *testing.T) {
			upstream := new(TestResolver)
			opt := ListenOptions{AllowedNet: []*net.IPNet{other}}
			addr := startTestListener(t, protocol, opt, false, upstream)
			c := newTestClient(t, protocol, addr, "testdata/ca.crt", "", "")

			// Only UDP has no connection that can be closed
			if protocol == "udp" {
				requireRcode(t, dns.RcodeRefused, c)
			} else {
				q := new(dns.Msg)
				q.SetQuestion("example.com.", dns.TypeA)
				_, err := c.Resolve(q, ClientInfo{})
				require.Error(t, err)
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

func getLnAddress() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	return l.Addr().String(), nil
}

func getUDPLnAddress() (string, error) {
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	return l.LocalAddr().String(), nil
}

// Responses and messages with more than one question or OPT record aren't passed on by any
// listener. They could affect other clients or get around blocklists and modifiers, as the
// message is forwarded as it is.
func TestListenerInvalidQuery(t *testing.T) {
	valid := new(dns.Msg)
	valid.SetQuestion("example.com.", dns.TypeA)
	response := valid.Copy()
	response.Response = true
	questions := valid.Copy()
	questions.Question = append(questions.Question, dns.Question{Name: "blocked.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})

	opts := valid.Copy()
	opts.SetEdns0(1232, false)
	opts.SetEdns0(1232, false)
	answerOpt := valid.Copy()
	answerOpt.Answer = opts.Extra[:1]

	upstream := new(TestResolver)
	doh, err := NewDoHListener("test-doh-invalid", "", DoHListenerOptions{NoTLS: true}, upstream)
	require.NoError(t, err)
	odoh, err := NewODoHListener("test-odoh-invalid-query", "", ODoHListenerOptions{TLSConfig: new(tls.Config)}, upstream)
	require.NoError(t, err)
	addr := startTestListener(t, "doq", ListenOptions{}, false, upstream)
	doq, err := quic.DialAddr(t.Context(), addr, doqTestClientConfig(t), nil)
	require.NoError(t, err)
	defer doq.CloseWithError(0, "")

	listeners := map[string]func(q *dns.Msg) bool{ // Returns true if there is a response
		"doh": func(q *dns.Msg) bool {
			p, err := q.Pack()
			require.NoError(t, err)
			w := httptest.NewRecorder()
			doh.postHandler(w, httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(p)))
			return w.Code == http.StatusOK
		},
		"odoh": func(q *dns.Msg) bool {
			return postObliviousQuery(t, odoh, q).Code == http.StatusOK
		},
		"doq": func(q *dns.Msg) bool {
			stream := writeDoQQuery(t, doq, q)
			require.NoError(t, stream.SetReadDeadline(time.Now().Add(5*time.Second)))
			b, err := io.ReadAll(stream)
			require.NoError(t, err)
			return len(b) > 0
		},
	}
	for name, send := range listeners {
		t.Run(name, func(t *testing.T) {
			hits := upstream.HitCount()
			require.False(t, send(response))
			require.False(t, send(questions))
			require.False(t, send(opts))
			require.False(t, send(answerOpt))
			require.Equal(t, hits, upstream.HitCount())
			require.True(t, send(valid))
			require.Equal(t, hits+1, upstream.HitCount())
		})
	}
}

// The DNS server of these listeners rejects other invalid messages.
func TestListenerInvalidOPT(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.SetEdns0(1232, false)
	q.SetEdns0(1232, false)
	for _, protocol := range []string{"udp", "tcp", "dot", "dtls"} {
		t.Run(protocol, func(t *testing.T) {
			upstream := new(TestResolver)
			addr := startTestListener(t, protocol, ListenOptions{}, false, upstream)
			a, err := newTestClient(t, protocol, addr, "testdata/ca.crt", "", "").Resolve(q, ClientInfo{})
			require.NoError(t, err)
			require.Equal(t, dns.RcodeFormatError, a.Rcode)
			require.Equal(t, 0, upstream.HitCount())
		})
	}
}
