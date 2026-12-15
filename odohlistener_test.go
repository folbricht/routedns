package rdns

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	odoh "github.com/cloudflare/odoh-go"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// An oblivious query is answered by the upstream resolver and counted under the
// listener id, the same place the plain DoH path counts its queries.
func TestODoHListenerQuery(t *testing.T) {
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			require.Equal(t, "odoh", ci.Protocol)
			a := new(dns.Msg)
			a.SetReply(q)
			return a, nil
		},
	}
	l, err := NewODoHListener("test-odoh-listener", ":8443", ODoHListenerOptions{TLSConfig: new(tls.Config)}, upstream)
	require.NoError(t, err)

	metrics := l.doh.metrics
	queries := metrics.query.Value()
	responses := metricValue(metrics.response, "NOERROR")

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	w := postObliviousQuery(t, l, q)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, 1, upstream.HitCount())
	require.Equal(t, queries+1, metrics.query.Value())
	require.Equal(t, responses+1, metricValue(metrics.response, "NOERROR"))
}

// Responses are padded, so answers of different sizes can't be told apart by
// their encrypted length.
func TestODoHListenerPadding(t *testing.T) {
	l, err := NewODoHListener("test-odoh-padding", ":8443", ODoHListenerOptions{TLSConfig: new(tls.Config)}, new(TestResolver))
	require.NoError(t, err)

	short, long := new(dns.Msg), new(dns.Msg)
	short.SetQuestion("a.", dns.TypeA)
	long.SetQuestion("a.much.longer.name.example.com.", dns.TypeA)

	r, queryContext := obliviousRequest(t, l, long)
	w := httptest.NewRecorder()
	l.ODoHqueryHandler(w, r)
	require.Equal(t, w.Body.Len(), postObliviousQuery(t, l, short).Body.Len())

	// The client has to get the message back without the padding
	msg, err := odoh.UnmarshalDNSMessage(w.Body.Bytes())
	require.NoError(t, err)
	answer, err := queryContext.OpenAnswer(msg)
	require.NoError(t, err)
	a := new(dns.Msg)
	require.NoError(t, a.Unpack(answer))
	require.Equal(t, long.Question, a.Question)
}

// Clients get a response even if the one from the resolver can't be encoded.
func TestODoHListenerInvalidResponse(t *testing.T) {
	upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
		a := responseWithCode(q, dns.RcodeBadCookie)
		a.SetEdns0(4096, false) // Removed since the query doesn't have it, but needed for the code
		return a, nil
	}}
	l, err := NewODoHListener("test-odoh-response", ":8443", ODoHListenerOptions{TLSConfig: new(tls.Config)}, upstream)
	require.NoError(t, err)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	r, queryContext := obliviousRequest(t, l, q)
	w := httptest.NewRecorder()
	l.ODoHqueryHandler(w, r)

	msg, err := odoh.UnmarshalDNSMessage(w.Body.Bytes())
	require.NoError(t, err)
	answer, err := queryContext.OpenAnswer(msg)
	require.NoError(t, err)
	a := new(dns.Msg)
	require.NoError(t, a.Unpack(answer))
	require.Equal(t, dns.RcodeServerFailure, a.Rcode)
	require.Nil(t, a.IsEdns0())
}

// A dropped query (a nil response from the chain) is answered with no message
// and counted as a drop rather than as a response.
func TestODoHListenerDrop(t *testing.T) {
	l, err := NewODoHListener("test-odoh-drop", ":8443", ODoHListenerOptions{TLSConfig: new(tls.Config)}, NewDropResolver("drop"))
	require.NoError(t, err)

	metrics := l.doh.metrics
	drops := metrics.drop.Value()

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	w := postObliviousQuery(t, l, q)

	require.Equal(t, http.StatusForbidden, w.Code)
	require.Empty(t, w.Body.Bytes())
	require.Equal(t, drops+1, metrics.drop.Value())
}

// Queries that can't be decrypted.
func TestODoHListenerInvalidQuery(t *testing.T) {
	upstream := new(TestResolver)
	l, err := NewODoHListener("test-odoh-invalid", ":8443", ODoHListenerOptions{TLSConfig: new(tls.Config)}, upstream)
	require.NoError(t, err)
	for _, body := range invalidODoHMessages {
		r := httptest.NewRequest(http.MethodPost, ODOH_QUERY_PATH, bytes.NewReader(body))
		r.Header.Set("Content-Type", ODOH_CONTENT_TYPE)
		w := httptest.NewRecorder()
		l.ODoHqueryHandler(w, r)
		require.Equal(t, http.StatusBadRequest, w.Code, "%x", body)
	}
	require.Equal(t, 0, upstream.HitCount())
}

// All of the endpoints are only available to clients in the allowed networks.
func TestODoHListenerAllowedNet(t *testing.T) {
	_, allowed, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)
	upstream := new(TestResolver)
	l, err := NewODoHListener("test-odoh-allowed-net", ":8443", ODoHListenerOptions{
		TLSConfig:     new(tls.Config),
		OdohMode:      "dual",
		AllowDoH:      true,
		ListenOptions: ListenOptions{AllowedNet: []*net.IPNet{allowed}},
	}, upstream)
	require.NoError(t, err)

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	packed, err := q.Pack()
	require.NoError(t, err)
	doh := httptest.NewRequest(http.MethodPost, ODOH_QUERY_PATH, bytes.NewReader(packed))
	doh.Header.Set("Content-Type", DOH_CONTENT_TYPE)

	// Not a valid request, so it's not forwarded when it is let through
	proxy := httptest.NewRequest(http.MethodPost, ODOH_PROXY_PATH, nil)

	query, _ := obliviousRequest(t, l, q)
	requests := map[string]struct {
		r      *http.Request
		status int
	}{
		"query":  {query, http.StatusOK},
		"doh":    {doh, http.StatusOK},
		"config": {httptest.NewRequest(http.MethodGet, ODOH_CONFIG_PATH, nil), http.StatusOK},
		"proxy":  {proxy, http.StatusBadRequest},
	}
	for name, request := range requests {
		t.Run(name, func(t *testing.T) {
			hits := upstream.HitCount()
			request.r.RemoteAddr = "192.0.2.1:1234"
			w := httptest.NewRecorder()
			l.doh.opt.customMux.ServeHTTP(w, request.r)
			require.Equal(t, http.StatusForbidden, w.Code)
			require.Equal(t, hits, upstream.HitCount())

			request.r.RemoteAddr = "10.1.2.3:1234"
			w = httptest.NewRecorder()
			l.doh.opt.customMux.ServeHTTP(w, request.r)
			require.Equal(t, request.status, w.Code)
		})
	}
}

// Hands an encrypted query to the query handler, the way an ODoH proxy would.
func postObliviousQuery(t *testing.T, l *ODoHListener, q *dns.Msg) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	r, _ := obliviousRequest(t, l, q)
	l.ODoHqueryHandler(w, r)
	return w
}

// Returns a request with a query encrypted for the listener's own key pair, and
// the context to decrypt the response with.
func obliviousRequest(t *testing.T, l *ODoHListener, q *dns.Msg) (*http.Request, odoh.QueryContext) {
	t.Helper()
	packed, err := q.Pack()
	require.NoError(t, err)
	encrypted, queryContext, err := l.odohKeyPair.Config.Contents.EncryptQuery(odoh.CreateObliviousDNSQuery(packed, 0))
	require.NoError(t, err)

	r := httptest.NewRequest(http.MethodPost, ODOH_QUERY_PATH, bytes.NewReader(encrypted.Marshal()))
	r.Header.Set("Content-Type", ODOH_CONTENT_TYPE)
	return r, queryContext
}

// The proxy only forwards valid requests, and only to names. Addresses, ports and
// the like could be used to reach services that aren't ODoH targets.
func TestODoHListenerProxyRequest(t *testing.T) {
	tests := map[string]struct {
		method, contentType, host, path string
		status                          int
	}{
		"valid":                {"POST", ODOH_CONTENT_TYPE, "target.example.com", "/dns-query", http.StatusOK},
		"method":               {"GET", ODOH_CONTENT_TYPE, "target.example.com", "/dns-query", http.StatusMethodNotAllowed},
		"content type":         {"POST", DOH_CONTENT_TYPE, "target.example.com", "/dns-query", http.StatusBadRequest},
		"no content type":      {"POST", "", "target.example.com", "/dns-query", http.StatusBadRequest},
		"no host":              {"POST", ODOH_CONTENT_TYPE, "", "/dns-query", http.StatusBadRequest},
		"ip4":                  {"POST", ODOH_CONTENT_TYPE, "127.0.0.1", "/dns-query", http.StatusBadRequest},
		"ip6":                  {"POST", ODOH_CONTENT_TYPE, "[::1]", "/dns-query", http.StatusBadRequest},
		"single label":         {"POST", ODOH_CONTENT_TYPE, "localhost", "/dns-query", http.StatusBadRequest},
		"port":                 {"POST", ODOH_CONTENT_TYPE, "target.example.com:22", "/dns-query", http.StatusBadRequest},
		"user":                 {"POST", ODOH_CONTENT_TYPE, "user@target.example.com", "/dns-query", http.StatusBadRequest},
		"path in host":         {"POST", ODOH_CONTENT_TYPE, "target.example.com/a", "/dns-query", http.StatusBadRequest},
		"newline in host":      {"POST", ODOH_CONTENT_TYPE, "target.example.com\n", "/dns-query", http.StatusBadRequest},
		"long host":            {"POST", ODOH_CONTENT_TYPE, strings.Repeat("a.", 126) + "com", "/dns-query", http.StatusBadRequest},
		"no path":              {"POST", ODOH_CONTENT_TYPE, "target.example.com", "", http.StatusBadRequest},
		"relative path":        {"POST", ODOH_CONTENT_TYPE, "target.example.com", "dns-query", http.StatusBadRequest},
		"path with parent dir": {"POST", ODOH_CONTENT_TYPE, "target.example.com", "/../dns-query", http.StatusBadRequest},
		"long path":            {"POST", ODOH_CONTENT_TYPE, "target.example.com", "/" + strings.Repeat("a", 1024), http.StatusBadRequest},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var forwarded []string
			l := newTestODoHProxy(t, func(r *http.Request) (*http.Response, error) {
				b, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				require.Equal(t, "query", string(b))
				require.Equal(t, http.MethodPost, r.Method)
				require.Equal(t, ODOH_CONTENT_TYPE, r.Header.Get("Content-Type"))
				forwarded = append(forwarded, r.URL.String())
				return odohTargetResponse(http.StatusOK, ODOH_CONTENT_TYPE), nil
			})
			w := proxyObliviousQuery(l, test.method, test.contentType, test.host, test.path)
			require.Equal(t, test.status, w.Code)
			if test.status != http.StatusOK {
				require.Empty(t, forwarded)
				return
			}
			require.Equal(t, []string{"https://target.example.com/dns-query"}, forwarded)
			require.Equal(t, ODOH_CONTENT_TYPE, w.Header().Get("Content-Type"))
			require.Equal(t, "answer", w.Body.String())
		})
	}
}

// Only responses from ODoH targets make it back to the client. Redirects could lead
// anywhere, so they aren't followed.
func TestODoHListenerProxyResponse(t *testing.T) {
	tests := map[string]struct {
		contentType string
		target      int // Status of the target
		status      int // Status of the response to the client
	}{
		"content type": {"text/html", http.StatusOK, http.StatusBadGateway},
		"failure":      {ODOH_CONTENT_TYPE, http.StatusUnauthorized, http.StatusUnauthorized},
		"redirect":     {ODOH_CONTENT_TYPE, http.StatusTemporaryRedirect, http.StatusTemporaryRedirect},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var requests int
			l := newTestODoHProxy(t, func(r *http.Request) (*http.Response, error) {
				requests++
				resp := odohTargetResponse(test.target, test.contentType)
				resp.Header.Set("Location", "https://127.0.0.1/")
				return resp, nil
			})
			w := proxyObliviousQuery(l, http.MethodPost, ODOH_CONTENT_TYPE, "target.example.com", "/dns-query")
			require.Equal(t, test.status, w.Code)
			require.NotContains(t, w.Body.String(), "answer")
			require.Equal(t, 1, requests)
		})
	}
}

// Clients choose the target. It can't use up memory or keep requests open.
func TestODoHListenerProxyLimits(t *testing.T) {
	requests := map[string]struct {
		target roundTripFunc
		status int
	}{
		"large response": {func(r *http.Request) (*http.Response, error) {
			resp := odohTargetResponse(http.StatusOK, ODOH_CONTENT_TYPE)
			resp.Body = io.NopCloser(io.LimitReader(rand.Reader, 10*maxDoHResponseSize))
			return resp, nil
		}, http.StatusBadGateway},
		"no response": {func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		}, http.StatusInternalServerError},
	}
	for name, test := range requests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				l := newTestODoHProxy(t, test.target)
				w := proxyObliviousQuery(l, http.MethodPost, ODOH_CONTENT_TYPE, "target.example.com", "/dns-query")
				require.Equal(t, test.status, w.Code)
				require.LessOrEqual(t, time.Since(start), dohServerTimeout)
			})
		})
	}

	// The request ends when the client disconnects
	synctest.Test(t, func(t *testing.T) {
		l := newTestODoHProxy(t, requests["no response"].target)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, ODOH_PROXY_PATH+"?targethost=target.example.com&targetpath=/", nil)
		r.Header.Set("Content-Type", ODOH_CONTENT_TYPE)
		start := time.Now()
		l.ODoHproxyHandler(httptest.NewRecorder(), r)
		require.Equal(t, time.Second, time.Since(start))
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// newTestODoHProxy returns a listener that sends requests to the given target.
func newTestODoHProxy(t *testing.T, target roundTripFunc) *ODoHListener {
	t.Helper()
	l, err := NewODoHListener("test-odoh-proxy", ":8443", ODoHListenerOptions{
		TLSConfig: new(tls.Config),
		OdohMode:  "proxy",
	}, new(TestResolver))
	require.NoError(t, err)
	l.proxyClient.Transport = target
	return l
}

func odohTargetResponse(status int, contentType string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {contentType}},
		Body:       io.NopCloser(strings.NewReader("answer")),
	}
}

// Sends a query to the proxy handler, like a client would.
func proxyObliviousQuery(l *ODoHListener, method, contentType, host, path string) *httptest.ResponseRecorder {
	params := url.Values{"targethost": {host}, "targetpath": {path}}
	r := httptest.NewRequest(method, ODOH_PROXY_PATH+"?"+params.Encode(), strings.NewReader("query"))
	r.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	l.ODoHproxyHandler(w, r)
	return w
}
