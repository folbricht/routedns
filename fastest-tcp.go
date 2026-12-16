package rdns

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// fastestTCPMaxProbes caps how many A/AAAA records are probed concurrently.
// This bounds the number of goroutines and sockets spawned per query so that
// responses with very large RRsets cannot exhaust file descriptors or memory.
const fastestTCPMaxProbes = 32

// fastestTCPMaxActiveProbes caps the number of probes running at the same time
// for all queries together. Probes of hosts that don't reply run until they time out.
const fastestTCPMaxActiveProbes = 1024

// FastestTCP first resolves the query with the upstream resolver, then
// performs TCP connection tests with the response IPs to determine which
// IP responds the fastest. This IP is then returned in the response as first
// A/AAAA record. This should be used in combination with a Cache to avoid
// the TCP connection overhead on every query.
type FastestTCP struct {
	id       string
	resolver Resolver
	opt      FastestTCPOptions
	port     string
	dial     func(ctx context.Context, network, address string) (net.Conn, error)
	active   atomic.Int64 // number of running probes
}

var _ Resolver = &FastestTCP{}

// FastestTCPOptions contain settings for a resolver that filters responses
// based on TCP connection probes.
type FastestTCPOptions struct {
	// Port number to use for TCP probes, default 443
	Port int

	// Wait for all connection probes and sort the responses based on time
	// (fastest first). This is generally slower than just waiting for the
	// fastest, since the response time is determined by the slowest probe.
	WaitAll bool

	// TTL set on all RRs when TCP probing was successful. Can be used to
	// ensure these are kept for longer in a cache and improve performance.
	SuccessTTLMin uint32
}

// NewFastestTCP returns a new instance of a TCP probe resolver.
func NewFastestTCP(id string, resolver Resolver, opt FastestTCPOptions) *FastestTCP {
	port := strconv.Itoa(opt.Port)
	if port == "0" {
		port = "443"
	}
	return &FastestTCP{
		id:       id,
		resolver: resolver,
		opt:      opt,
		port:     port,
		dial:     new(net.Dialer).DialContext,
	}
}

// Resolve a DNS query and order the response based on which IP was able to establish
// a TCP connection the fastest.
func (r *FastestTCP) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	a, err := r.resolver.Resolve(q, ci)
	if err != nil || a == nil { // a nil response with no error means the query was dropped
		return a, err
	}
	question := q.Question[0]

	// Don't need to do anything if the query wasn't for an IP
	if question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA {
		return a, nil
	}

	// Extract the IP responses, up to the probe cap
	var ipRRs []dns.RR
	for _, rr := range a.Answer {
		if rr.Header().Rrtype == question.Qtype {
			ipRRs = append(ipRRs, rr)
			if len(ipRRs) >= fastestTCPMaxProbes {
				break
			}
		}
	}

	// If there's only one IP in the response, nothing to probe
	if len(ipRRs) < 2 {
		return a, nil
	}

	// Send TCP probes to all, if anything returns an error, just return
	// the original response rather than trying to be clever and pick one.
	// Probes can still be logged after returning, when the caller may already be
	// modifying the query. So give the logger its own.
	log := logger(r.id, &dns.Msg{Question: []dns.Question{question}}, ci).With("port", r.port)
	var sorted []dns.RR
	if r.opt.WaitAll {
		sorted, err = r.probeAll(log, ipRRs)
	} else {
		sorted, err = r.probeFastest(log, ipRRs)
	}
	if err != nil {
		log.Debug("tcp probe failed",
			"error", err)
		return a, nil
	}
	r.setTTL(sorted...)

	// Merge the sorted list of RRs back into the original answer in the same
	// positions. The original answer could have CNAMEs and other types in it.
	// Stop once the sorted list is exhausted; any records beyond the probe cap
	// remain in their original positions.
	for i, rr := range a.Answer {
		if len(sorted) == 0 {
			break
		}
		if rr.Header().Rrtype == question.Qtype {
			a.Answer[i] = sorted[0]
			sorted = sorted[1:]
		}
	}
	return a, nil
}

// Sets the TTL of the given RRs if the option was provided
func (r *FastestTCP) setTTL(rrs ...dns.RR) {
	for _, rr := range rrs {
		h := rr.Header()
		if h.Ttl < r.opt.SuccessTTLMin {
			h.Ttl = r.opt.SuccessTTLMin
		}
	}
}

func (r *FastestTCP) String() string {
	return r.id
}

// Probes all IPs and returns the RRs with the fastest responding IP first, the rest in
// their original order. Waits for the first one that comes back. Returns an error if the
// fastest response is an error.
func (r *FastestTCP) probeFastest(log queryLogger, rrs []dns.RR) ([]dns.RR, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resultCh := r.probe(ctx, log, rrs)
	select {
	case res := <-resultCh:
		// Re-order the list in-place to put the fastest at the top
		rr := res.rr
		err := res.err
		for i := range rrs {
			if rrs[i] == rr {
				return rrs, err
			}
			rrs[i], rr = rr, rrs[i]
		}
		return rrs, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Probes all IPs and returns them in the order of response time, fastest first. Returns
// an error if any of the probes fail or if the probe times out.
func (r *FastestTCP) probeAll(log queryLogger, rrs []dns.RR) ([]dns.RR, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resultCh := r.probe(ctx, log, rrs)
	results := make([]dns.RR, 0, len(rrs))
	for range rrs {
		select {
		case res := <-resultCh:
			if res.err != nil {
				return nil, res.err
			}
			results = append(results, res.rr)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return results, nil
}

type tcpProbeResult struct {
	rr  dns.RR
	err error
}

// Probes all IPs and returns a channel with responses in the order they succeed or fail.
// The channel is buffered to len(rrs) so that probe goroutines never block on send,
// even when the caller stops reading early (e.g. probeFastest after the first result,
// or probeAll on error/timeout). This guarantees every goroutine runs to completion
// and closes its socket. If too many probes are running already, no new ones are started
// and the channel only has an error.
func (r *FastestTCP) probe(ctx context.Context, log queryLogger, rrs []dns.RR) <-chan tcpProbeResult {
	resultCh := make(chan tcpProbeResult, len(rrs))
	n := int64(len(rrs))
	if r.active.Add(n) > fastestTCPMaxActiveProbes {
		r.active.Add(-n)
		resultCh <- tcpProbeResult{err: errors.New("too many active probes")}
		return resultCh
	}
	for _, rr := range rrs {
		go func(rr dns.RR) {
			defer r.active.Add(-1)
			var network, ip string
			switch record := rr.(type) {
			case *dns.A:
				network, ip = "tcp4", record.A.String()
			case *dns.AAAA:
				network, ip = "tcp6", record.AAAA.String()
			default:
				resultCh <- tcpProbeResult{err: errors.New("unexpected resource type")}
				return
			}
			start := time.Now()
			log.Debug("sending tcp probe",
				"ip", ip)
			c, err := r.dial(ctx, network, net.JoinHostPort(ip, r.port))
			if err != nil {
				resultCh <- tcpProbeResult{err: err}
				return
			}
			log.Debug("tcp probe finished", "ip", ip, "response-time", time.Since(start))
			defer c.Close()
			resultCh <- tcpProbeResult{rr: rr}
		}(rr)
	}
	return resultCh
}
