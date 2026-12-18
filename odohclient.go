package rdns

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	odoh "github.com/cloudflare/odoh-go"
	"github.com/miekg/dns"
)

const (
	ODOH_PROXY_PATH   = "/proxy"
	ODOH_QUERY_PATH   = "/dns-query"
	ODOH_CONFIG_PATH  = "/.well-known/odohconfigs"
	DOH_CONTENT_TYPE  = "application/dns-message"
	ODOH_CONTENT_TYPE = "application/oblivious-dns-message"
)

// Limit on a request for the config of a target. It doesn't follow the query timeout, since
// all queries wait for the same request.
const odohConfigTimeout = 5 * time.Second

// ODoHClient is a Oblivious DNS client.
type ODoHClient struct {
	id         string
	targetHost string // Including the port, if there is one
	targetName string
	targetPath string
	proxy      *DoHClient
	target     *DoHClient // To get the config

	odohConfig       *odoh.ObliviousDoHConfig
	odohConfigExpiry time.Time        // Zero if it doesn't expire
	odohConfigFetch  *odohConfigFetch // Request in progress, if any
	mu               sync.Mutex
}

var _ Resolver = &DoHClient{}

// The result is set once done is closed.
type odohConfigFetch struct {
	done   chan struct{}
	config *odoh.ObliviousDoHConfig
	err    error
}

func NewODoHClient(id, proxy, target, targetConfig string, opt DoHClientOptions) (*ODoHClient, error) {
	if proxy == "" {
		Log.Warn("Attention! no ODoH proxy defined, using the target as proxy")
		proxy = target
	}

	dohProxy, err := NewDoHClient(id, proxy, opt)
	if err != nil {
		return nil, err
	}

	u, err := url.Parse(target)
	if err != nil {
		return nil, err
	}

	// The address, server name, and client certificate are those of the proxy. If
	// they were used for the target as well, the proxy could respond with its own
	// key and read the queries.
	dohTarget := dohProxy
	if p, err := url.Parse(proxy); err != nil || p.Host != u.Host {
		opt.BootstrapAddr = ""
		opt.Transport = "tcp"
		opt.Use0RTT = false
		if opt.TLSConfig != nil {
			opt.TLSConfig = opt.TLSConfig.Clone()
			opt.TLSConfig.ServerName = ""
			opt.TLSConfig.Certificates = nil
		}
		if dohTarget, err = NewDoHClient(id, target, opt); err != nil {
			return nil, err
		}
	}

	d := &ODoHClient{
		id:         id,
		proxy:      dohProxy,
		target:     dohTarget,
		targetHost: u.Host,
		targetName: u.Hostname(),
		targetPath: u.Path,
	}
	if targetConfig != "" {
		b, err := hex.DecodeString(targetConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to decode target-config: %w", err)
		}
		if d.odohConfig, err = parseODoHConfigs(b); err != nil {
			return nil, fmt.Errorf("failed to parse target-config: %w", err)
		}
	}
	return d, nil
}

// Resolve a DNS query.
func (d *ODoHClient) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	// Packing a message is not always a read-only operation, make a copy
	q = q.Copy()

	ctx, cancel := context.WithTimeout(context.Background(), d.proxy.opt.QueryTimeout)
	defer cancel()

	// Build the encrypted query. The target key is retrieved on-demand
	msg, queryContext, err := d.buildTargetQuery(ctx, q)
	if err != nil {
		return nil, err
	}

	// Build a regular DoH request. It needs to be modified for a proxy.
	req, err := d.proxy.buildRequest(ctx, msg.Marshal(), q.Opcode)
	if err != nil {
		return nil, err
	}

	// Modify it for odoh (headers and query params)
	d.customizeRequest(req)

	// Perform the HTTP call to the proxy (which forwards to the target)
	resp, err := d.proxy.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Decode and decrypt the response
	return d.decodeProxyResponse(q, resp, queryContext)
}

func (d *ODoHClient) String() string {
	return d.id
}

// Check the HTTP response status code, parse out the response DNS message and decrypt it.
func (d *ODoHClient) decodeProxyResponse(q *dns.Msg, resp *http.Response, queryContext odoh.QueryContext) (*dns.Msg, error) {
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		d.proxy.metrics.err.Add(fmt.Sprintf("http%d", resp.StatusCode), 1)
		return nil, fmt.Errorf("unexpected status code %d", resp.StatusCode)
	}
	if resp.Header.Get("content-type") != ODOH_CONTENT_TYPE {
		return nil, errors.New("received invalid odoh header from proxy")
	}
	rb, err := readBoundedBody(resp.Body, maxDoHResponseSize)
	if err != nil {
		if errors.Is(err, errResponseTooLarge) {
			d.proxy.metrics.err.Add("toolarge", 1)
		} else {
			d.proxy.metrics.err.Add("read", 1)
		}
		return nil, err
	}
	odohQueryResponse, err := unmarshalODoHMessage(rb)
	if err != nil {
		d.proxy.metrics.err.Add("decode", 1)
		return nil, err
	}
	decryptedResponse, err := decryptODoHResponse(queryContext, odohQueryResponse)
	if err != nil {
		d.proxy.metrics.err.Add("decrypt", 1)
		return nil, err
	}
	a, err := unpackMsg(decryptedResponse, maxResponseSize)
	if err != nil {
		d.proxy.metrics.err.Add("unpack", 1)
		return nil, err
	}
	if err := validateResponseQuestion(q, a); err != nil {
		d.proxy.metrics.err.Add("question", 1)
		return nil, err
	}
	d.proxy.metrics.response.Add(rCode(a), 1)
	return a, nil
}

// Modify a DoH request for proxy-use. The URL and headers need to be updated.
func (d *ODoHClient) customizeRequest(req *http.Request) {
	req.Header.Set("content-type", ODOH_CONTENT_TYPE)
	req.Header.Add("accept", ODOH_CONTENT_TYPE)
	query := req.URL.Query()
	query.Add("targethost", d.targetName)
	query.Add("targetpath", d.targetPath)
	req.URL.RawQuery = query.Encode()
}

// Marshal and encrypt the original query with the key for the target.
func (d *ODoHClient) buildTargetQuery(ctx context.Context, q *dns.Msg) (odoh.ObliviousDNSMessage, odoh.QueryContext, error) {
	config, err := d.getTargetConfig(ctx)
	if err != nil {
		return odoh.ObliviousDNSMessage{}, odoh.QueryContext{}, err
	}
	key := config.Contents
	msg, err := q.Pack()
	if err != nil {
		return odoh.ObliviousDNSMessage{}, odoh.QueryContext{}, err
	}
	odohQ := odoh.CreateObliviousDNSQuery(msg, odohPadLen(msg, QueryPaddingBlockSize))
	return key.EncryptQuery(odohQ)
}

// Get the current (cached) target config or refresh it if expired.
func (d *ODoHClient) getTargetConfig(ctx context.Context) (*odoh.ObliviousDoHConfig, error) {
	d.mu.Lock()
	if d.odohConfig != nil && (d.odohConfigExpiry.IsZero() || time.Now().Before(d.odohConfigExpiry)) {
		defer d.mu.Unlock()
		return d.odohConfig, nil
	}
	fetch := d.odohConfigFetch
	if fetch == nil {
		fetch = &odohConfigFetch{done: make(chan struct{})}
		d.odohConfigFetch = fetch
		go d.refreshTargetConfig(fetch)
	}
	d.mu.Unlock()

	select {
	case <-fetch.done:
	case <-ctx.Done():
		return nil, fmt.Errorf("failed to load ODoH config from target: %w", ctx.Err())
	}
	if fetch.err != nil {
		return nil, fmt.Errorf("failed to load ODoH config from target: %w", fetch.err)
	}
	return fetch.config, nil
}

func (d *ODoHClient) refreshTargetConfig(fetch *odohConfigFetch) {
	ctx, cancel := context.WithTimeout(context.Background(), odohConfigTimeout)
	defer cancel()
	fetch.config, fetch.err = d.fetchTargetConfig(ctx)

	d.mu.Lock()
	if fetch.err == nil {
		d.odohConfig = fetch.config
		d.odohConfigExpiry = time.Now().Add(24 * time.Hour)
	}
	d.odohConfigFetch = nil
	d.mu.Unlock()
	close(fetch.done)
}

func (d *ODoHClient) fetchTargetConfig(ctx context.Context) (*odoh.ObliviousDoHConfig, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+d.targetHost+ODOH_CONFIG_PATH, nil)
	if err != nil {
		return nil, err
	}
	resp, err := d.target.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("unexpected status code %d", resp.StatusCode)
	}
	b, err := readBoundedBody(resp.Body, maxDoHResponseSize)
	if err != nil {
		return nil, err
	}
	config, err := parseODoHConfigs(b)
	if err != nil {
		return nil, err
	}
	configs := odoh.CreateObliviousDoHConfigs([]odoh.ObliviousDoHConfig{*config})
	Log.Info("Successfully loaded ODoH config", "config", fmt.Sprintf("%x", configs.Marshal()))
	return config, nil
}
