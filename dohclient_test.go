package rdns

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDoHTransportIdleTimeout(t *testing.T) {
	tests := []struct {
		option, tcp, quic time.Duration
	}{
		{0, defaultDoHIdleTimeout, 0}, // quic-go uses its own default
		{2 * time.Minute, 2 * time.Minute, 2 * time.Minute},
	}
	for _, test := range tests {
		opt := DoHClientOptions{IdleTimeout: test.option}
		tcp, err := dohTcpTransport(opt)
		require.NoError(t, err)
		require.Equal(t, test.tcp, tcp.(*http.Transport).IdleConnTimeout)
		quic, err := dohQuicTransport("https://example.com/dns-query", opt)
		require.NoError(t, err)
		require.Equal(t, test.quic, quic.(*dohQUICPool).transports[0].QUICConfig.MaxIdleTimeout)
	}
}

// Queries that take long don't hold up others when a connection has no streams left.
func TestDoHQUICSlowQueries(t *testing.T) {
	const slow = 150 // Listeners accept 100 streams per connection
	release := make(chan struct{})
	var waiting atomic.Int32
	addr := startTestListener(t, "doh-quic", ListenOptions{}, false, &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			if q.Question[0].Name == "slow.test." {
				waiting.Add(1)
				<-release
			}
			return new(dns.Msg).SetReply(q), nil
		},
	})
	tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "localhost")
	require.NoError(t, err)
	c, err := NewDoHClient("test-doh-quic-slow", "https://"+addr+"/dns-query", DoHClientOptions{
		TLSConfig:    tlsConfig,
		Transport:    "quic",
		QueryTimeout: 5 * time.Second,
	})
	require.NoError(t, err)

	// The other connections could all resume the TLS session of the first one
	_, err = c.Resolve(testResponseQuery(), ClientInfo{})
	require.NoError(t, err)

	var wg sync.WaitGroup
	for range slow {
		wg.Go(func() {
			_, err := c.Resolve(new(dns.Msg).SetQuestion("slow.test.", dns.TypeA), ClientInfo{})
			assert.NoError(t, err)
		})
	}
	assert.Eventually(t, func() bool { return waiting.Load() == slow }, 3*time.Second, 10*time.Millisecond)
	close(release)
	wg.Wait()

	// Connections are free again once the responses were read
	require.Zero(t, c.client.Transport.(*dohQUICPool).requests)
}

// Another connection is only used if the ones before it have enough requests.
func TestDoHQUICPool(t *testing.T) {
	p := newDoHQUICPool(new(tls.Config), nil, nil)
	for i := range maxDoHQUICConnections * minDoHQUICRequests {
		require.Equal(t, i/minDoHQUICRequests, p.add())
	}
	p.remove(5)
	p.remove(3)
	require.Equal(t, 3, p.add())
	require.Equal(t, 5, p.add())

	// All have enough, use the one with the fewest
	require.Equal(t, 0, p.add())
	require.Equal(t, 1, p.add())
}

func TestDoHClientIdleTimeoutNegative(t *testing.T) {
	_, err := NewDoHClient("test-doh", "https://example.com/dns-query", DoHClientOptions{IdleTimeout: -1 * time.Second})
	require.Error(t, err)
	require.Contains(t, err.Error(), "idle-timeout must not be negative")
}

// TestDoHClient0RTTOptions covers the combinations of enable-0rtt, transport,
// method and address. Only a QUIC transport with a GET-capable URL template can
// actually use 0-RTT; everything else used to be accepted and then silently not
// use it, so those are now config errors.
func TestDoHClient0RTTOptions(t *testing.T) {
	const (
		templated = "https://example.com/dns-query{?dns}"
		plain     = "https://example.com/dns-query"
	)
	tests := []struct {
		name       string
		endpoint   string
		opt        DoHClientOptions
		wantMethod string // when set, construction must succeed with this method
		wantErr    string // when set, the error must contain this
	}{
		{
			name:       "0rtt defaults the method to GET",
			endpoint:   templated,
			opt:        DoHClientOptions{Use0RTT: true, Transport: "quic"},
			wantMethod: "GET",
		},
		{
			name:       "0rtt with an explicit GET",
			endpoint:   templated,
			opt:        DoHClientOptions{Use0RTT: true, Transport: "quic", Method: "GET"},
			wantMethod: "GET",
		},
		{
			name:     "0rtt with an explicit POST is contradictory",
			endpoint: templated,
			opt:      DoHClientOptions{Use0RTT: true, Transport: "quic", Method: "POST"},
			wantErr:  "enable-0rtt requires method 'GET'",
		},
		{
			name:     "0rtt needs a URL template to build a GET from",
			endpoint: plain,
			opt:      DoHClientOptions{Use0RTT: true, Transport: "quic"},
			wantErr:  "'{?dns}'",
		},
		{
			name:     "0rtt does not exist on the tcp transport",
			endpoint: templated,
			opt:      DoHClientOptions{Use0RTT: true, Transport: "tcp"},
			wantErr:  "enable-0rtt requires transport 'quic', have 'tcp'",
		},
		{
			name:     "0rtt does not exist on the default transport",
			endpoint: templated,
			opt:      DoHClientOptions{Use0RTT: true},
			wantErr:  "enable-0rtt requires transport 'quic', have 'tcp'",
		},
		{
			name:       "without 0rtt the method still defaults to POST",
			endpoint:   plain,
			opt:        DoHClientOptions{},
			wantMethod: "POST",
		},
		{
			name:       "without 0rtt a plain address and GET are still allowed",
			endpoint:   plain,
			opt:        DoHClientOptions{Method: "GET"},
			wantMethod: "GET",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d, err := NewDoHClient("test-doh", tc.endpoint, tc.opt)
			if tc.wantErr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantMethod, d.opt.Method)
		})
	}
}

// Redirects are errors.
func TestDoHClientRedirect(t *testing.T) {
	for _, method := range []string{"GET", "POST"} {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
		}))
		defer srv.Close()
		d, err := NewDoHClient("test-doh", srv.URL+"/dns-query{?dns}", DoHClientOptions{Method: method})
		require.NoError(t, err)
		_, err = d.Resolve(testResponseQuery(), ClientInfo{})
		require.ErrorContains(t, err, "307")
		require.Equal(t, int32(1), requests.Load())
	}
}

// TestDoHClient0RTTOpcode verifies the method selection inside buildGetRequest:
// only opcodes that are safe to replay may be sent as 0-RTT data.
func TestDoHClient0RTTOpcode(t *testing.T) {
	d, err := NewDoHClient("test-doh", "https://example.com/dns-query{?dns}", DoHClientOptions{
		Method:    "GET",
		Transport: "quic",
		Use0RTT:   true,
	})
	require.NoError(t, err)

	// Only replayable opcodes may be sent in 0-RTT data, everything else has to
	// wait for the handshake to complete.
	for _, tc := range []struct {
		opcode int
		method string
	}{
		{dns.OpcodeQuery, http3.MethodGet0RTT},
		{dns.OpcodeNotify, http3.MethodGet0RTT},
		{dns.OpcodeUpdate, http.MethodGet},
		{dns.OpcodeStatus, http.MethodGet},
	} {
		t.Run(dns.OpcodeToString[tc.opcode], func(t *testing.T) {
			req, err := d.buildRequest(context.Background(), []byte{0, 0}, tc.opcode)
			require.NoError(t, err)
			require.Equal(t, tc.method, req.Method)
		})
	}
}

func TestReadBoundedBody(t *testing.T) {
	t.Run("under limit", func(t *testing.T) {
		b, err := readBoundedBody(strings.NewReader("hello"), 10)
		require.NoError(t, err)
		require.Equal(t, []byte("hello"), b)
	})
	t.Run("at limit", func(t *testing.T) {
		b, err := readBoundedBody(strings.NewReader(strings.Repeat("x", 10)), 10)
		require.NoError(t, err)
		require.Len(t, b, 10)
	})
	t.Run("over limit", func(t *testing.T) {
		_, err := readBoundedBody(strings.NewReader(strings.Repeat("x", 11)), 10)
		require.ErrorIs(t, err, errResponseTooLarge)
	})
}

// TestDoHClientResponseSizeLimit verifies that the DoH client bounds the upstream
// response body before parsing, so a malicious upstream returning an oversized
// body is rejected cleanly rather than buffered in full. See issue #555.
func TestDoHClientResponseSizeLimit(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("healthy.test.", dns.TypeA)

	healthy := new(dns.Msg)
	healthy.SetReply(q)
	rr, err := dns.NewRR("healthy.test. 3600 IN A 6.6.6.6")
	require.NoError(t, err)
	healthy.Answer = []dns.RR{rr}
	healthyWire, err := healthy.Pack()
	require.NoError(t, err)

	tests := []struct {
		name    string
		body    []byte
		wantErr error // when set, Resolve must return an error matching it
		wantOK  bool  // when true, Resolve must succeed with an answer
	}{
		{name: "healthy", body: healthyWire, wantOK: true},
		{name: "oversized", body: make([]byte, maxDoHResponseSize+1024), wantErr: errResponseTooLarge},
		{name: "not a dns message", body: []byte("definitely not a valid DNS wire message")},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("content-type", "application/dns-message")
				_, _ = w.Write(tc.body)
			}))
			defer srv.Close()

			d, err := NewDoHClient("test-doh-limit", srv.URL+"/dns-query", DoHClientOptions{Method: "POST"})
			require.NoError(t, err)
			tooLarge := metricValue(d.metrics.err, "toolarge")

			a, err := d.Resolve(q, ClientInfo{})
			switch {
			case tc.wantOK:
				require.NoError(t, err)
				require.NotEmpty(t, a.Answer)
			case tc.wantErr != nil:
				require.ErrorIs(t, err, tc.wantErr)
				// The oversized rejection must be reflected in the metrics.
				require.Equal(t, tooLarge+1, metricValue(d.metrics.err, "toolarge"))
			default:
				require.Error(t, err)
			}
		})
	}
}

// Upstreams can't create any number of metrics.
func TestHTTPStatusMetric(t *testing.T) {
	require.Equal(t, "http404", httpStatusMetric(404))
	require.Equal(t, "http599", httpStatusMetric(599))
	for _, status := range []int{-1, 0, 99, 600, 123456} {
		require.Equal(t, "http-invalid", httpStatusMetric(status))
	}
}

// The HTTP header of a response is limited as well, with all transports and in the
// ODoH proxy.
func TestDoHResponseHeaderSizeLimit(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size, err := strconv.Atoi(r.URL.Query().Get("size"))
		require.NoError(t, err)
		for range size / 1024 {
			w.Header().Add("a", strings.Repeat("a", 1024))
		}
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	serverConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	h3 := &http3.Server{Handler: handler, TLSConfig: http3.ConfigureTLSConfig(serverConfig)}
	go h3.Serve(conn)
	defer h3.Close()
	h3URL := "https://" + conn.LocalAddr().String()

	insecure := func() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }
	transport := func(url string, opt DoHClientOptions) http.RoundTripper {
		opt.TLSConfig = insecure()
		c, err := NewDoHClient("test-doh-header", url, opt)
		require.NoError(t, err)
		return c.client.Transport
	}
	l, err := NewODoHListener("test-odoh-header", "", ODoHListenerOptions{TLSConfig: new(tls.Config), OdohMode: "proxy"}, new(TestResolver))
	require.NoError(t, err)
	proxy := l.proxyClient.Transport.(*http.Transport)
	proxy.TLSClientConfig = insecure()

	for name, test := range map[string]struct {
		url       string
		transport http.RoundTripper
	}{
		"tcp":             {srv.URL, transport(srv.URL, DoHClientOptions{})},
		"quic":            {h3URL, transport(h3URL, DoHClientOptions{Transport: "quic"})},
		"quic dual-stack": {h3URL, transport(h3URL, DoHClientOptions{Transport: "quic", LocalAddrV4: net.IPv4(127, 0, 0, 1), LocalAddrV6: net.IPv6loopback})},
		"odoh proxy":      {srv.URL, proxy},
	} {
		t.Run(name, func(t *testing.T) {
			c := &http.Client{Transport: test.transport, Timeout: 5 * time.Second}
			resp, err := c.Get(test.url + "/?size=32768")
			require.NoError(t, err)
			resp.Body.Close()
			_, err = c.Get(test.url + "/?size=131072")
			require.Error(t, err)
		})
	}
}

// Responses have to be for the question that was asked.
func TestDoHClientResponseQuestion(t *testing.T) {
	for name, test := range responseQuestionTests {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				a := new(dns.Msg)
				a.Response = true
				a.Question = test.question
				b, err := a.Pack()
				assert.NoError(t, err)
				_, _ = w.Write(b)
			}))
			defer srv.Close()

			d, err := NewDoHClient("test-doh", srv.URL+"/dns-query", DoHClientOptions{})
			require.NoError(t, err)
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			_, err = d.Resolve(q, ClientInfo{})
			require.Equal(t, test.valid, err == nil)
		})
	}
}

// Questions in responses to a query for "example.com. IN A".
var responseQuestionTests = map[string]struct {
	question []dns.Question
	valid    bool
}{
	"same":        {[]dns.Question{{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}, true},
	"other case":  {[]dns.Question{{Name: "EXAMPLE.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}, true},
	"other name":  {[]dns.Question{{Name: "example.org.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}, false},
	"other type":  {[]dns.Question{{Name: "example.com.", Qtype: dns.TypeAAAA, Qclass: dns.ClassINET}}, false},
	"other class": {[]dns.Question{{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassCHAOS}}, false},
	"none":        {nil, false},
}

// Queries that are too large for a URL are sent with POST.
func TestDoHClientGetSize(t *testing.T) {
	d, err := NewDoHClient("test-doh", "https://example.com/dns-query{?dns}", DoHClientOptions{Method: "GET"})
	require.NoError(t, err)
	for size, method := range map[int]string{1500: "GET", 1600: "POST", 65535: "POST"} {
		req, err := d.buildRequest(t.Context(), make([]byte, size), dns.OpcodeQuery)
		require.NoError(t, err)
		require.Equal(t, method, req.Method)
		require.Less(t, len(req.URL.String()), 2049)
	}
}
