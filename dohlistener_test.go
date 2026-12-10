package rdns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

func TestDoHListenerSimple(t *testing.T) {
	upstream := new(TestResolver)

	// Find a free port for the listener
	addr, err := getLnAddress()
	require.NoError(t, err)

	// Create the listener
	tlsServerConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)

	s, err := NewDoHListener("test-doh", addr, DoHListenerOptions{TLSConfig: tlsServerConfig}, upstream)
	require.NoError(t, err)
	go s.Start()
	defer s.Stop()
	time.Sleep(time.Second)

	// Make a client talking to the listener using POST
	tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	u := "https://" + addr + "/dns-query"
	cPost, err := NewDoHClient("test-doh", u, DoHClientOptions{TLSConfig: tlsConfig, Method: "POST"})
	require.NoError(t, err)

	// Send a query to the client. This should be proxied through the listener and hit the test resolver.
	q := new(dns.Msg)
	q.SetQuestion("cloudflare.com.", dns.TypeA)
	_, err = cPost.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	// The upstream resolver should have seen the query
	require.Equal(t, 1, upstream.HitCount())

	// Make a client that uses GET
	u = "https://" + addr + "/dns-query{?dns}"
	cGet, err := NewDoHClient("test-doh", u, DoHClientOptions{TLSConfig: tlsConfig, Method: "GET"})
	require.NoError(t, err)

	// Send a query to the client. This should be proxied through the listener and hit the test resolver.
	_, err = cGet.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	// The upstream resolver should have seen the query
	require.Equal(t, 2, upstream.HitCount())
}

// The client address is taken from X-Forwarded-For, but only if the request is from
// a trusted proxy and only what that proxy has added to it.
func TestDoHListenerClientAddress(t *testing.T) {
	const proxy4, proxy6 = "10.0.0.2", "2001:db8::2"
	tests := map[string]struct {
		proxyNet string
		remote   string
		header   []string // X-Forwarded-For lines
		expected string
	}{
		"no proxy configured":       {"", proxy4, []string{"192.0.2.1"}, proxy4},
		"not from the proxy":        {proxy4 + "/32", "192.0.2.9", nil, "192.0.2.9"},
		"not from the proxy, ip6":   {proxy6 + "/128", "2001:db8::9", nil, "2001:db8::9"},
		"header not from the proxy": {proxy4 + "/32", "192.0.2.9", []string{"192.0.2.1, " + proxy4}, "192.0.2.9"},
		"no header":                 {proxy4 + "/32", proxy4, nil, proxy4},
		"no header, ip6":            {proxy6 + "/128", proxy6, nil, proxy6},
		"header":                    {proxy4 + "/32", proxy4, []string{"192.0.2.1"}, "192.0.2.1"},
		"header, ip6 client":        {proxy4 + "/32", proxy4, []string{"2001:db8::9"}, "2001:db8::9"},
		"header, ip6 proxy":         {proxy6 + "/128", proxy6, []string{"192.0.2.1"}, "192.0.2.1"},
		"invalid header":            {proxy4 + "/32", proxy4, []string{"my-other-computer"}, proxy4},

		// The client runs on the proxy itself
		"loopback":      {proxy4 + "/32", proxy4, []string{"127.0.0.1"}, proxy4},
		"loopback, ip6": {proxy4 + "/32", proxy4, []string{"::1"}, proxy4},

		// Everything but the last entry could be spoofed
		"several entries": {proxy4 + "/32", proxy4, []string{"198.51.100.1, 192.0.2.1"}, "192.0.2.1"},
		"several lines":   {proxy4 + "/32", proxy4, []string{"198.51.100.1", "192.0.2.1"}, "192.0.2.1"},
		"long header":     {proxy4 + "/32", proxy4, []string{"198.51.100.1, " + strings.Repeat("A", 1100) + ", 192.0.2.1"}, "192.0.2.1"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var opt DoHListenerOptions
			if test.proxyNet != "" {
				_, proxyNet, err := net.ParseCIDR(test.proxyNet)
				require.NoError(t, err)
				opt.HTTPProxyNet = proxyNet
			}
			s, err := NewDoHListener("test-doh", "", opt, new(TestResolver))
			require.NoError(t, err)

			r := httptest.NewRequest("GET", "/dns-query", nil)
			r.RemoteAddr = net.JoinHostPort(test.remote, "1234")
			for _, line := range test.header {
				r.Header.Add("X-Forwarded-For", line)
			}
			require.Equal(t, test.expected, s.extractClientAddress(r).String())
		})
	}
}

// TestDoHListenerPostBodySizeLimit verifies the DoH POST handler bounds the
// request body, so a client can't drive the server into memory exhaustion with
// an oversized body. Healthy queries are still accepted. See issue #556.
func TestDoHListenerPostBodySizeLimit(t *testing.T) {
	upstream := new(TestResolver)
	s, err := NewDoHListener("test-doh-bodylimit", "127.0.0.1:0", DoHListenerOptions{NoTLS: true}, upstream)
	require.NoError(t, err)

	// A valid, small DNS query must be accepted and forwarded to the resolver.
	t.Run("healthy", func(t *testing.T) {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		packed, err := q.Pack()
		require.NoError(t, err)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/dns-query", bytes.NewReader(packed))
		req.RemoteAddr = "10.0.0.1:1234"
		s.postHandler(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, 1, upstream.HitCount())
	})

	// An oversized body must be rejected with 413 and never reach the resolver.
	t.Run("oversized", func(t *testing.T) {
		before := upstream.HitCount()
		tooLarge := metricValue(s.metrics.err, "toolarge")
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/dns-query", bytes.NewReader(make([]byte, maxDoHRequestSize+1024)))
		req.RemoteAddr = "10.0.0.1:1234"
		s.postHandler(rec, req)

		require.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
		require.Equal(t, before, upstream.HitCount()) // resolver must not be hit
		require.Equal(t, tooLarge+1, metricValue(s.metrics.err, "toolarge"))
	})
}

// TestDoHListenerStopBeforeStart verifies Stop() is a no-op rather than a
// nil-panic when called before Start() has assigned the server. The netns
// supervisor can call Stop() this early when a namespace flaps.
func TestDoHListenerStopBeforeStart(t *testing.T) {
	tlsServerConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)

	for _, transport := range []string{"tcp", "quic"} {
		t.Run(transport, func(t *testing.T) {
			s, err := NewDoHListener("test-doh", "127.0.0.1:0", DoHListenerOptions{TLSConfig: tlsServerConfig, Transport: transport}, new(TestResolver))
			require.NoError(t, err)
			require.NotPanics(t, func() {
				require.NoError(t, s.Stop())
			})
		})
	}
}

// TestDoHListener0RTTNonReplayableOpcode covers the HTTP/3 equivalent of the
// DoQ problem in #599. A request carried in QUIC 0-RTT data is replayable, so a
// state-changing opcode must not be forwarded upstream. Where DoQ holds the
// transaction, HTTP has an interoperable way to say "not yet": the request is
// refused with 425 Too Early (RFC 8470) and the client retries once the
// handshake is done.
func TestDoHListener0RTTNonReplayableOpcode(t *testing.T) {
	upstream := new(TestResolver)

	addr, err := getUDPLnAddress()
	require.NoError(t, err)

	tlsServerConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)

	s, err := NewDoHListener("test-doh", addr, DoHListenerOptions{TLSConfig: tlsServerConfig, Transport: "quic"}, upstream)
	require.NoError(t, err)
	go s.Start()
	defer s.Stop()
	time.Sleep(time.Second)

	tlsClientConfig := resumableTestTLSConfig(t)

	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)

	update := new(dns.Msg)
	update.SetUpdate("replay.lab.")

	// Warm up so the client holds a session ticket to resume with.
	require.Equal(t, http.StatusOK, dohGet(t, tlsClientConfig, addr, query, http.MethodGet))
	require.Equal(t, 1, upstream.HitCount())
	time.Sleep(500 * time.Millisecond)

	// A resumed UPDATE goes out as 0-RTT and must be refused, not forwarded.
	require.Equal(t, http.StatusTooEarly, dohGet(t, tlsClientConfig, addr, update, http3.MethodGet0RTT))
	require.Equal(t, 1, upstream.HitCount(), "UPDATE received as 0-RTT was forwarded upstream")

	// A resumed QUERY is replayable and must still be answered from early data.
	// This doubles as proof that the request above really did arrive as 0-RTT.
	require.Equal(t, http.StatusOK, dohGet(t, tlsClientConfig, addr, query, http3.MethodGet0RTT))
	require.Equal(t, 2, upstream.HitCount())
}

// dohGet sends a single DoH GET over its own HTTP/3 transport, so that a
// request using http3.MethodGet0RTT resumes rather than reusing a connection
// whose handshake has already completed. It returns the response status.
func dohGet(t *testing.T, tlsConfig *tls.Config, addr string, m *dns.Msg, method string) int {
	t.Helper()
	p, err := m.Pack()
	require.NoError(t, err)
	u := "https://" + addr + "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(p)

	tr := &http3.Transport{
		TLSClientConfig: tlsConfig,
		QUICConfig:      &quic.Config{Allow0RTT: true},
	}
	defer tr.Close()

	req, err := http.NewRequestWithContext(context.Background(), method, u, nil)
	require.NoError(t, err)
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	return resp.StatusCode
}
