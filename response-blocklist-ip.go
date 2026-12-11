package rdns

import (
	"fmt"
	"net"
	"sync"
	"time"

	"log/slog"

	"github.com/miekg/dns"
)

// IPBlocklistDB is a database containing IPs used in blocklists.
type IPBlocklistDB interface {
	// Reload builds a new instance with a freshly loaded ruleset. A list that
	// could not be read is an error, and the database handed back with it
	// holds the rules already loaded, or is nil when it cannot hold them at
	// all. Either way it is a new instance owning what it holds, so closing
	// the one it replaces never disturbs it.
	Reload() (IPBlocklistDB, error)
	Match(ip net.IP) (*BlocklistMatch, bool)
	Close() error
	fmt.Stringer
}

// ResponseBlocklistIP is a resolver that filters by matching the IPs in the response against
// a blocklist.
type ResponseBlocklistIP struct {
	id string
	ResponseBlocklistIPOptions
	resolver Resolver
	mu       sync.RWMutex
}

var _ Resolver = &ResponseBlocklistIP{}

type ResponseBlocklistIPOptions struct {
	// Optional, if the response is found to match the blocklist, send the query to this resolver.
	BlocklistResolver Resolver

	BlocklistDB IPBlocklistDB

	// Refresh period for the blocklist. Disabled if 0.
	BlocklistRefresh time.Duration

	// If true, removes matching records from the response rather than replying with NXDOMAIN. Can
	// not be combined with alternative blocklist-resolver
	Filter bool

	// Inverted behavior, only allow responses that can be found on at least one list.
	Inverted bool

	// Optional, allows specifying extended errors to be used in the
	// response when blocking.
	EDNS0EDETemplate *EDNS0EDETemplate
}

// NewResponseBlocklistIP returns a new instance of a response blocklist resolver.
func NewResponseBlocklistIP(id string, resolver Resolver, opt ResponseBlocklistIPOptions) (*ResponseBlocklistIP, error) {
	blocklist := &ResponseBlocklistIP{id: id, resolver: resolver, ResponseBlocklistIPOptions: opt}

	// Start the refresh goroutines if we have a list and a refresh period was given
	if blocklist.BlocklistDB != nil && blocklist.BlocklistRefresh > 0 {
		go refreshDatabase(id, "blocklist", blocklist.BlocklistRefresh, &blocklist.mu, &blocklist.BlocklistDB)
	}
	return blocklist, nil
}

// Resolve a DNS query by first querying the upstream resolver, then checking any IP responses
// against a blocklist. Responds with NXDOMAIN if the response IP is in the filter-list.
func (r *ResponseBlocklistIP) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	answer, err := r.resolver.Resolve(q, ci)
	if err != nil || answer == nil {
		return answer, err
	}
	if answer.Rcode != dns.RcodeSuccess {
		return answer, err
	}
	if r.Filter {
		return r.filterMatch(q, answer, ci)
	}
	return r.blockIfMatch(q, answer, ci)
}

func (r *ResponseBlocklistIP) String() string {
	return r.id
}

// Match the IP against the blocklist while holding the lock. The refresh
// loop closes the old database after swapping in a new one, so the match
// must complete under the lock to never use a closed database.
func (r *ResponseBlocklistIP) match(ip net.IP) (*BlocklistMatch, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.BlocklistDB.Match(ip)
}

func (r *ResponseBlocklistIP) blockIfMatch(query, answer *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	for _, records := range [][]dns.RR{answer.Answer, answer.Ns, answer.Extra} {
		for _, rr := range records {
			var ip net.IP
			switch r := rr.(type) {
			case *dns.A:
				ip = r.A
			case *dns.AAAA:
				ip = r.AAAA
			default:
				continue
			}
			if match, ok := r.match(ip); ok != r.Inverted {
				log := logger(r.id, query, ci).With(
					slog.String("list", match.GetList()),
					slog.String("rule", match.GetRule()),
					slog.String("ip", ip.String()),
				)
				if r.BlocklistResolver != nil {
					log.Debug("blocklist match, forwarding to blocklist-resolver", slog.String("resolver", r.BlocklistResolver.String()))
					return r.BlocklistResolver.Resolve(query, ci)
				}
				log.Debug("blocking response")
				answer = nxdomain(query)
				if err := r.EDNS0EDETemplate.Apply(answer, EDNS0EDEInput{query, match}); err != nil {
					log.Warn("failed to apply edns0ede template", "error", err)
				}
				return answer, nil
			}
		}
	}
	return answer, nil
}

func (r *ResponseBlocklistIP) filterMatch(query, answer *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	filtered := r.filterRR(query, ci, answer.Answer)
	// If there's nothing left after applying the filter, return NXDOMAIN or send to the alternative resolver
	if len(filtered) == 0 && len(answer.Answer) > 0 {
		log := Log.With("qname", qName(query))
		if r.BlocklistResolver != nil {
			log.Debug("no answers after filtering, forwarding to blocklist-resolver", slog.String("resolver", r.BlocklistResolver.String()))
			return r.BlocklistResolver.Resolve(query, ci)
		}
		log.Debug("no answers after filtering, blocking response")
		return nxdomain(query), nil
	}
	answer.Answer = filtered
	answer.Ns = r.filterRR(query, ci, answer.Ns)
	answer.Extra = r.filterRR(query, ci, answer.Extra)
	return answer, nil
}

func (r *ResponseBlocklistIP) filterRR(query *dns.Msg, ci ClientInfo, rrs []dns.RR) []dns.RR {
	// Built only once a record is dropped, which for most responses is never.
	var newRRs []dns.RR
	for i, rr := range rrs {
		var ip net.IP
		switch r := rr.(type) {
		case *dns.A:
			ip = r.A
		case *dns.AAAA:
			ip = r.AAAA
		default:
			if newRRs != nil {
				newRRs = append(newRRs, rr)
			}
			continue
		}
		if match, ok := r.match(ip); ok != r.Inverted {
			if newRRs == nil { // the first one to go, take what came before it
				newRRs = make([]dns.RR, 0, len(rrs)-1)
				newRRs = append(newRRs, rrs[:i]...)
			}
			logger(r.id, query, ci).Debug("filtering response",
				slog.String("list", match.GetList()),
				slog.String("rule", match.GetRule()),
				slog.String("ip", ip.String()),
			)
			continue
		}
		if newRRs != nil {
			newRRs = append(newRRs, rr)
		}
	}
	if newRRs == nil { // nothing was filtered
		return rrs
	}
	return newRRs
}
