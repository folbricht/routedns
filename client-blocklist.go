package rdns

import (
	"net"
	"sync"
	"time"

	"log/slog"

	"github.com/miekg/dns"
)

// ClientBlocklist is a resolver that matches the IPs of clients against a blocklist
type ClientBlocklist struct {
	id string
	ClientBlocklistOptions
	resolver Resolver
	mu       sync.RWMutex
	metrics  *blocklistMetrics
}

var _ Resolver = &ClientBlocklist{}

type ClientBlocklistOptions struct {
	// Optional, if the client is found to match the blocklist, send the query to this resolver.
	BlocklistResolver Resolver

	BlocklistDB IPBlocklistDB

	// Refresh period for the blocklist. Disabled if 0.
	BlocklistRefresh time.Duration

	// Inverted behavior, only allow clients that can be found on at least one list.
	Inverted bool

	// Use the provided ECS address instead of the real client IP if one was
	// provided. This can be used to "test" blocklists by simulating different
	// client IPs.
	UseECS bool
}

// NewClientBlocklist returns a new instance of a client blocklist resolver.
func NewClientBlocklist(id string, resolver Resolver, opt ClientBlocklistOptions) (*ClientBlocklist, error) {
	blocklist := &ClientBlocklist{
		id:                     id,
		resolver:               resolver,
		ClientBlocklistOptions: opt,
		metrics:                newBlocklistMetrics(id),
	}

	// Start the refresh goroutines if we have a list and a refresh period was given
	if blocklist.BlocklistDB != nil && blocklist.BlocklistRefresh > 0 {
		go refreshDatabase(id, "blocklist", blocklist.BlocklistRefresh, &blocklist.mu, &blocklist.BlocklistDB)
	}
	return blocklist, nil
}

// Resolve a DNS query after checking the client's IP against a blocklist. Responds with
// REFUSED if the client IP is on the blocklist (or not on it if inverted), or sends the
// query to an alternative resolver if one is configured.
func (r *ClientBlocklist) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	ip := ci.SourceIP

	// Use the ECS IP if one is available and useECS is set
	if r.UseECS {
		if ecsIP := ecsAddress(q); ecsIP != nil {
			ip = ecsIP
		}
	}

	// Internal or anonymous lookups (DNSSEC validation, prefetch, ODoH)
	// carry no client IP. A client blocklist can't act on a missing IP, so
	// let the query through rather than risk matching (or panicking) on nil.
	if ip == nil {
		r.metrics.allowed.Add(1)
		return r.resolver.Resolve(q, ci)
	}

	if match, ok := r.match(ip); ok != r.Inverted {
		log := Log.With(
			slog.String("id", r.id),
			slog.String("qname", qName(q)),
			slog.String("list", match.GetList()),
			slog.String("rule", match.GetRule()),
			slog.String("ip", ci.SourceIP.String()),
		)
		r.metrics.blocked.Add(1)
		if r.BlocklistResolver != nil {
			log.With(
				slog.String("resolver", r.BlocklistResolver.String()),
			).Debug("blocking client, forwarding to blocklist-resolver")
			return r.BlocklistResolver.Resolve(q, ci)
		}
		log.Debug("blocking client")
		return refused(q), nil
	}

	r.metrics.allowed.Add(1)
	return r.resolver.Resolve(q, ci)
}

func (r *ClientBlocklist) String() string {
	return r.id
}

// Match the IP against the blocklist while holding the lock. The refresh
// loop closes the old database after swapping in a new one, so the match
// must complete under the lock to never use a closed database.
func (r *ClientBlocklist) match(ip net.IP) (*BlocklistMatch, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.BlocklistDB.Match(ip)
}
