package rdns

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/odoh-go"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The client gets the key to encrypt queries with from the target.
func TestODoHClient(t *testing.T) {
	addr, err := getLnAddress()
	require.NoError(t, err)
	serverConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)
	upstream := new(TestResolver)
	l, err := NewODoHListener("test-odoh", addr, ODoHListenerOptions{TLSConfig: serverConfig}, upstream)
	require.NoError(t, err)
	go l.Start()
	defer l.Stop()
	waitForListener(t, "tcp", addr)

	clientConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	d, err := NewODoHClient("test-odoh", "", "https://"+addr+ODOH_QUERY_PATH, "", DoHClientOptions{TLSConfig: clientConfig})
	require.NoError(t, err)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	a, err := d.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, q.Question, a.Question)
	require.Equal(t, 1, upstream.HitCount())
}

// A client packs a copy and leaves the caller's message alone, because packing
// writes the extended rcode into the query's OPT record. The rcode below is
// what makes that write visible: it only changes the record for a value above
// 15, so an ordinary query is written back as it was and the modification goes
// unnoticed until something carries one.
func TestODoHClientLeavesQueryAlone(t *testing.T) {
	kp, err := odoh.CreateDefaultKeyPair()
	require.NoError(t, err)
	configs := odoh.CreateObliviousDoHConfigs([]odoh.ObliviousDoHConfig{kp.Config})

	// A proxy nothing listens on: the query is packed and encrypted before
	// anything goes out, which is where a message would be modified.
	d, err := NewODoHClient("test-odoh", "https://127.0.0.1:1/dns-query",
		"https://target.example.com/dns-query", hex.EncodeToString(configs.Marshal()),
		DoHClientOptions{QueryTimeout: time.Second})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.SetEdns0(4096, true)
	q.Rcode = dns.RcodeBadVers
	opt := q.Extra[0].(*dns.OPT)
	ttl := opt.Hdr.Ttl

	_, err = d.Resolve(q, ClientInfo{})
	require.Error(t, err, "the proxy is not listening, so the call has to fail")
	require.Equal(t, ttl, opt.Hdr.Ttl, "packing wrote into the caller's OPT record")
}

// Queries are padded, and the target gets them back without the padding.
func TestODoHClientPadding(t *testing.T) {
	kp, err := odoh.CreateDefaultKeyPair()
	require.NoError(t, err)
	configs := odoh.CreateObliviousDoHConfigs([]odoh.ObliviousDoHConfig{kp.Config})
	d, err := NewODoHClient("test-odoh", "", "https://target.example.com/dns-query", hex.EncodeToString(configs.Marshal()), DoHClientOptions{})
	require.NoError(t, err)

	var sizes []int
	for _, name := range []string{"a.", "a.much.longer.name.example.com."} {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		msg, _, err := d.buildTargetQuery(context.Background(), q)
		require.NoError(t, err)
		sizes = append(sizes, len(msg.Marshal()))

		decrypted, _, err := kp.DecryptQuery(msg)
		require.NoError(t, err)
		received := new(dns.Msg)
		require.NoError(t, received.Unpack(decrypted.Message()))
		require.Equal(t, q.Question, received.Question)
	}
	require.Equal(t, sizes[0], sizes[1])
}

// Responses have to be for the question that was asked.
func TestODoHClientResponseQuestion(t *testing.T) {
	kp, err := odoh.CreateDefaultKeyPair()
	require.NoError(t, err)
	configs := odoh.CreateObliviousDoHConfigs([]odoh.ObliviousDoHConfig{kp.Config})

	for name, test := range responseQuestionTests {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				msg, err := odoh.UnmarshalDNSMessage(b)
				assert.NoError(t, err)
				_, responseContext, err := kp.DecryptQuery(msg)
				assert.NoError(t, err)

				a := new(dns.Msg)
				a.Response = true
				a.Question = test.question
				packed, err := a.Pack()
				assert.NoError(t, err)
				encrypted, err := responseContext.EncryptResponse(odoh.CreateObliviousDNSResponse(packed, 0))
				assert.NoError(t, err)
				w.Header().Set("Content-Type", ODOH_CONTENT_TYPE)
				_, _ = w.Write(encrypted.Marshal())
			}))
			defer srv.Close()

			d, err := NewODoHClient("test-odoh", srv.URL+"/proxy", "https://target.example.com/dns-query",
				hex.EncodeToString(configs.Marshal()), DoHClientOptions{})
			require.NoError(t, err)
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			_, err = d.Resolve(q, ClientInfo{})
			require.Equal(t, test.valid, err == nil)
		})
	}
}

// The target is slow to respond to the request for its key. Queries time out, but not the
// request so later ones have the key.
func TestODoHClientTargetTimeout(t *testing.T) {
	kp, err := odoh.CreateDefaultKeyPair()
	require.NoError(t, err)
	configs := odoh.CreateObliviousDoHConfigs([]odoh.ObliviousDoHConfig{kp.Config})

	var requests atomic.Int32
	respond := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		select {
		case <-respond:
			_, _ = w.Write(configs.Marshal())
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	const timeout = 200 * time.Millisecond
	d, err := NewODoHClient("test-odoh", "", srv.URL+ODOH_QUERY_PATH, "", DoHClientOptions{
		TLSConfig:    &tls.Config{InsecureSkipVerify: true},
		QueryTimeout: timeout,
	})
	require.NoError(t, err)

	start := time.Now()
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			_, err := d.Resolve(q, ClientInfo{})
			assert.ErrorIs(t, err, context.DeadlineExceeded)
		})
	}
	wg.Wait()
	require.Less(t, time.Since(start), 5*timeout) // one at a time takes 10x

	close(respond)
	config, err := d.getTargetConfig(context.Background())
	require.NoError(t, err)
	require.Equal(t, kp.Config, *config)
	require.Equal(t, int32(1), requests.Load())
}

// The options for the connection to the proxy are not used to get the key from the
// target, unless it's the same server.
func TestODoHClientTargetConnection(t *testing.T) {
	kp, err := odoh.CreateDefaultKeyPair()
	require.NoError(t, err)
	configs := odoh.CreateObliviousDoHConfigs([]odoh.ObliviousDoHConfig{kp.Config})
	var state *tls.ConnectionState
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state = r.TLS
		_, _ = w.Write(configs.Marshal())
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	defer srv.Close()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)

	clientConfig, err := TLSClientConfig("", "testdata/client.crt", "testdata/client.key", "proxy.test")
	require.NoError(t, err)
	clientConfig.InsecureSkipVerify = true
	target := "https://localhost:" + port + ODOH_QUERY_PATH

	d, err := NewODoHClient("test-odoh", "https://proxy.test/proxy", target, "", DoHClientOptions{TLSConfig: clientConfig, BootstrapAddr: "192.0.2.1", Transport: "quic"})
	require.NoError(t, err)
	_, err = d.getTargetConfig(t.Context())
	require.NoError(t, err)
	require.Equal(t, "localhost", state.ServerName)
	require.Empty(t, state.PeerCertificates)

	d, err = NewODoHClient("test-odoh", "", target, "", DoHClientOptions{TLSConfig: clientConfig, BootstrapAddr: "127.0.0.1"})
	require.NoError(t, err)
	_, err = d.getTargetConfig(t.Context())
	require.NoError(t, err)
	require.Equal(t, "proxy.test", state.ServerName)
	require.Len(t, state.PeerCertificates, 1)
}

// The target fails to provide its key.
func TestODoHClientTargetError(t *testing.T) {
	kp, err := odoh.CreateDefaultKeyPair()
	require.NoError(t, err)
	configs := odoh.CreateObliviousDoHConfigs([]odoh.ObliviousDoHConfig{kp.Config})

	for status, body := range map[int][]byte{
		http.StatusNotFound: configs.Marshal(),
		http.StatusOK:       {0, 4, 0xff, 1, 0, 0},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write(body)
		}))
		defer srv.Close()
		d, err := NewODoHClient("test-odoh", "", srv.URL+ODOH_QUERY_PATH, "", DoHClientOptions{TLSConfig: &tls.Config{InsecureSkipVerify: true}})
		require.NoError(t, err)
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		_, err = d.Resolve(q, ClientInfo{})
		require.ErrorContains(t, err, "failed to load ODoH config")
	}
}

func TestODoHClientInvalidTargetConfig(t *testing.T) {
	for _, config := range []string{"not hex", "00", "0004ff010000"} {
		_, err := NewODoHClient("test-odoh", "", "https://target.example.com/dns-query", config, DoHClientOptions{})
		require.ErrorContains(t, err, "target-config")
	}
}

// Responses that can't be decrypted.
func TestODoHClientInvalidResponse(t *testing.T) {
	kp, err := odoh.CreateDefaultKeyPair()
	require.NoError(t, err)
	configs := odoh.CreateObliviousDoHConfigs([]odoh.ObliviousDoHConfig{kp.Config})

	for _, body := range invalidODoHMessages {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ODOH_CONTENT_TYPE)
			_, _ = w.Write(body)
		}))
		defer srv.Close()
		d, err := NewODoHClient("test-odoh", srv.URL+"/proxy", "https://target.example.com/dns-query",
			hex.EncodeToString(configs.Marshal()), DoHClientOptions{})
		require.NoError(t, err)
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		_, err = d.Resolve(q, ClientInfo{})
		require.Error(t, err, "%x", body)
	}
}
