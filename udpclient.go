package rdns

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Limit on the queries a UDP client has open sockets for. More have to wait.
const maxUDPSockets = 1024

// How long the IP of an upstream that's configured by name is used before it's
// looked up again.
const udpEndpointRefresh = 10 * time.Second

// udpClient sends queries over UDP, each from a socket of its own. That gives
// every query a random source port, which a forged response has to match in
// addition to the query ID (RFC 5452 section 9.2).
type udpClient struct {
	endpoint *udpEndpoint
	client   DNSDialer
	sockets  chan struct{} // holds an element for every socket in use
	metrics  *listenerMetrics
	timeout  time.Duration
}

func newUDPClient(id string, endpoint *udpEndpoint, client DNSDialer, timeout time.Duration) *udpClient {
	if timeout == 0 {
		timeout = defaultQueryTimeout
	}
	return &udpClient{
		endpoint: endpoint,
		client:   client,
		sockets:  make(chan struct{}, maxUDPSockets),
		metrics:  newListenerMetrics("client", id),
		timeout:  timeout,
	}
}

// Resolve a single query. Like with Pipeline.Resolve, the query is handed over
// and the caller must not touch it again.
func (c *udpClient) Resolve(q *dns.Msg) (*dns.Msg, error) {
	name := qName(q)
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()

	select {
	case c.sockets <- struct{}{}:
	case <-ctx.Done():
		c.metrics.err.Add("querytimeout", 1)
		return nil, QueryTimeoutError{name}
	}
	if n := int64(len(c.sockets)); n > c.metrics.maxQueueLen.Value() {
		c.metrics.maxQueueLen.Set(n)
	}

	type result struct {
		a   *dns.Msg
		err error
	}
	done := make(chan result, 1)
	// Opening the socket can take longer than the query is allowed to, when it
	// goes through a proxy for example.
	go func() {
		defer func() { <-c.sockets }()
		a, err := c.exchange(ctx, q)
		done <- result{a, err}
	}()

	select {
	case r := <-done:
		if !errors.Is(r.err, os.ErrDeadlineExceeded) {
			return r.a, r.err
		}
	case <-ctx.Done():
	}
	c.metrics.err.Add("querytimeout", 1)
	return nil, QueryTimeoutError{name}
}

func (c *udpClient) exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	conn, err := c.client.Dial(c.endpoint.resolve(ctx))
	if err != nil {
		c.metrics.err.Add("open", 1)
		Log.Warn("failed to open connection", "addr", c.endpoint.address, "error", err)
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	origID := q.Id
	q.Id = dns.Id()
	Log.Debug("sending query", "addr", c.endpoint.address, "qname", qName(q))
	c.metrics.query.Add(1)
	if _, err := writeQuery(conn, q); err != nil {
		c.metrics.err.Add("send_query", 1)
		Log.Debug("failed sending query", "addr", c.endpoint.address, "qname", qName(q), "error", err)
		return nil, err
	}

	for {
		a, err := conn.ReadMsg()
		if a == nil {
			if errors.Is(err, dns.ErrShortRead) {
				continue
			}
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				c.metrics.err.Add("read", 1)
				Log.Debug("failed reading response", "addr", c.endpoint.address, "qname", qName(q), "error", err)
			}
			return nil, err
		}

		// Anybody can send a response, keep waiting for the right one. Some
		// servers leave out the question in errors, there won't be another
		// response in that case.
		mismatch := validateResponseQuestion(q, a)
		if a.Id != q.Id || (mismatch != nil && len(a.Question) > 0) {
			c.metrics.err.Add("unexpected_a", 1)
			Log.Warn("unexpected answer received, ignoring", "addr", c.endpoint.address, "qname", qName(a))
			continue
		}
		if mismatch != nil {
			return nil, mismatch
		}
		if err != nil { // Still a response, even if not all of it can be parsed
			Log.Warn("failed to read response", "addr", c.endpoint.address, "qname", qName(a), "error", err)
		}
		c.metrics.response.Add(rCode(a), 1)
		a.Id = origID
		return a, nil
	}
}

// udpEndpoint is the address of an upstream. If it has a name rather than an IP,
// the IP is remembered since it's needed for every query.
type udpEndpoint struct {
	address string
	// Pass the name on as it is, a proxy looks it up.
	noLookup bool

	mu       sync.Mutex
	resolved string
	refresh  time.Time
}

// resolve returns the address with the name replaced by its IP. Only the first
// lookup is waited for. Later ones could depend on this upstream, so the previous
// IP is used until they're done, or if they fail.
func (e *udpEndpoint) resolve(ctx context.Context) string {
	host, port, err := net.SplitHostPort(e.address)
	if e.noLookup || err != nil || net.ParseIP(host) != nil {
		return e.address
	}
	lookup := func(ctx context.Context) string {
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return ""
		}
		return net.JoinHostPort(ips[0].String(), port)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.resolved == "" {
		if e.resolved = lookup(ctx); e.resolved == "" {
			return e.address
		}
		e.refresh = time.Now().Add(udpEndpointRefresh)
	}
	if time.Now().After(e.refresh) {
		e.refresh = time.Now().Add(udpEndpointRefresh)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), udpEndpointRefresh)
			defer cancel()
			if addr := lookup(ctx); addr != "" {
				e.mu.Lock()
				e.resolved = addr
				e.mu.Unlock()
			}
		}()
	}
	return e.resolved
}
