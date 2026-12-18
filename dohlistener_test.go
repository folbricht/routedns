package rdns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

func TestDoHListenerGet(t *testing.T) {
	upstream := new(TestResolver)
	addr := startTestListener(t, "doh", ListenOptions{}, false, upstream)
	tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	c, err := NewDoHClient("test-doh", "https://"+addr+"/dns-query{?dns}", DoHClientOptions{TLSConfig: tlsConfig, Method: "GET"})
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	_, err = c.Resolve(q, ClientInfo{})
	require.NoError(t, err)
	require.Equal(t, 1, upstream.HitCount())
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
		"header, port":              {proxy4 + "/32", proxy4, []string{"192.0.2.1:1234"}, "192.0.2.1"},
		"header, ip6 port":          {proxy4 + "/32", proxy4, []string{"[2001:db8::9]:1234"}, "2001:db8::9"},
		"header, ip6 zone":          {proxy4 + "/32", proxy4, []string{"fe80::1%eth0"}, "fe80::1"},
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

	// A query that fits, but is much larger without compression, must be rejected as well.
	t.Run("oversized when decoded", func(t *testing.T) {
		before := upstream.HitCount()
		b := repeatRecord(t, strings.Repeat("a.", 120), dns.TypeA, "192.0.2.1", 1000)
		b[2] &^= 0x80
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/dns-query", bytes.NewReader(b))
		req.RemoteAddr = "10.0.0.1:1234"
		s.postHandler(rec, req)

		require.Equal(t, http.StatusBadRequest, rec.Code)
		require.Equal(t, before, upstream.HitCount())
	})
}

// Large headers are rejected, whether the listener uses TCP or QUIC.
func TestHTTPListenerHeaderLimit(t *testing.T) {
	serverConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)
	clientConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)

	for _, transport := range []string{"tcp", "quic"} {
		protocol, network, getAddress := "doh", "tcp", getLnAddress
		var client http.RoundTripper = &http.Transport{TLSClientConfig: clientConfig}
		if transport == "quic" {
			protocol, network, getAddress = "doh-quic", "udp", getUDPLnAddress
			client = &http3.Transport{TLSClientConfig: clientConfig}
		}
		adminAddr, err := getAddress()
		require.NoError(t, err)
		admin, err := NewAdminListener("test-admin-header", adminAddr, AdminListenerOptions{TLSConfig: serverConfig, Transport: transport})
		require.NoError(t, err)
		go admin.Start()
		t.Cleanup(func() { admin.Stop() })
		waitForListener(t, network, adminAddr)

		for name, url := range map[string]string{
			"doh":   "https://" + startTestListener(t, protocol, ListenOptions{}, false, new(TestResolver)) + "/dns-query?dns=AAABAAABAAAAAAAAAWEAAAEAAQ",
			"admin": "https://" + adminAddr + "/routedns/vars",
		} {
			t.Run(name+"-"+transport, func(t *testing.T) {
				for size, status := range map[int]int{8 << 10: http.StatusOK, 64 << 10: http.StatusRequestHeaderFieldsTooLarge} {
					r, err := http.NewRequest(http.MethodGet, url, nil)
					require.NoError(t, err)
					r.Header.Set("Cookie", strings.Repeat("a", size))
					resp, err := client.RoundTrip(r)
					require.NoError(t, err)
					resp.Body.Close()
					require.Equal(t, status, resp.StatusCode)
				}
			})
		}
	}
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
	addr := startTestListener(t, "doh-quic", ListenOptions{}, false, upstream)
	tlsClientConfig := resumableTestTLSConfig(t)

	query := new(dns.Msg)
	query.SetQuestion("example.com.", dns.TypeA)

	update := new(dns.Msg)
	update.SetUpdate("replay.lab.")

	// Warm up so the client holds a session ticket to resume with.
	require.Equal(t, http.StatusOK, dohGet(t, tlsClientConfig, addr, query, http.MethodGet))
	require.Equal(t, 1, upstream.HitCount())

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

// A request that isn't sent in full has to end, over HTTP/3 as well.
func TestDeadlineHandler(t *testing.T) {
	addr, err := getUDPLnAddress()
	require.NoError(t, err)
	tlsConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)
	readErr := make(chan error, 1)
	s := &http3.Server{
		Addr:      addr,
		TLSConfig: http3.ConfigureTLSConfig(tlsConfig),
		Handler: deadlineHandler(50*time.Millisecond, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, err := io.ReadAll(r.Body)
			readErr <- err
		})),
	}
	go s.ListenAndServe() //nolint:errcheck
	defer s.Close()
	waitForListener(t, "udp", addr)

	client := &http3.Transport{TLSClientConfig: resumableTestTLSConfig(t)}
	defer client.Close()
	body, w := io.Pipe()
	defer w.Close()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+addr, body)
	require.NoError(t, err)
	go client.RoundTrip(r) //nolint:errcheck
	select {
	case err := <-readErr:
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(5 * time.Second):
		require.Fail(t, "request is still open")
	}
}

// Proxies can connect without being in the allowed networks, queries are checked by
// the address they send.
func TestDoHListenerAllowedNetProxy(t *testing.T) {
	_, proxy, err := net.ParseCIDR("127.0.0.0/8")
	require.NoError(t, err)
	_, allowed, err := net.ParseCIDR("192.0.2.0/24")
	require.NoError(t, err)
	addr, err := getLnAddress()
	require.NoError(t, err)
	s, err := NewDoHListener("test-doh-allowed-proxy", addr, DoHListenerOptions{
		ListenOptions: ListenOptions{AllowedNet: []*net.IPNet{allowed}},
		HTTPProxyNet:  proxy,
		NoTLS:         true,
	}, new(TestResolver))
	require.NoError(t, err)
	go s.Start()
	defer s.Stop()
	waitForListener(t, "tcp", addr)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	p, err := q.Pack()
	require.NoError(t, err)
	for client, rcode := range map[string]int{
		"192.0.2.1":    dns.RcodeSuccess,
		"198.51.100.1": dns.RcodeRefused,
		"":             dns.RcodeRefused,
	} {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+addr+"/dns-query", bytes.NewReader(p))
		require.NoError(t, err)
		r.Header.Set("Content-Type", "application/dns-message")
		if client != "" {
			r.Header.Set("X-Forwarded-For", client)
		}
		resp, err := http.DefaultClient.Do(r)
		require.NoError(t, err)
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		resp.Body.Close()
		a := new(dns.Msg)
		require.NoError(t, a.Unpack(b))
		require.Equal(t, rcode, a.Rcode, client)
	}
}
