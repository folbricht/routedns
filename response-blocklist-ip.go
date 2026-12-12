package rdns

import (
	"fmt"
	"net"
	"slices"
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

// Returns true if an address should be removed or the response blocked because of it. The
// match is nil if the blocklist is inverted.
func (r *ResponseBlocklistIP) blocked(ip net.IP) (*BlocklistMatch, bool) {
	match, ok := r.match(ip)
	return match, ok != r.Inverted
}

func (r *ResponseBlocklistIP) blockIfMatch(query, answer *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	for _, records := range [][]dns.RR{answer.Answer, answer.Ns, answer.Extra} {
		for _, rr := range records {
			if ip, match, ok := r.blockedAddress(rr); ok {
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
		_, match, _ := r.blockedAddress(answer.Answer[0])
		answer = nxdomain(query)
		if err := r.EDNS0EDETemplate.Apply(answer, EDNS0EDEInput{query, match}); err != nil {
			log.Warn("failed to apply edns0ede template", "error", err)
		}
		return answer, nil
	}
	answer.Answer = filtered
	answer.Ns = r.filterRR(query, ci, answer.Ns)
	answer.Extra = r.filterRR(query, ci, answer.Extra)
	return answer, nil
}

// Returns the first address in a record that is blocked.
func (r *ResponseBlocklistIP) blockedAddress(rr dns.RR) (net.IP, *BlocklistMatch, bool) {
	switch rr := rr.(type) {
	case *dns.A:
		match, ok := r.blocked(rr.A)
		return rr.A, match, ok
	case *dns.AAAA:
		match, ok := r.blocked(rr.AAAA)
		return rr.AAAA, match, ok
	case *dns.HTTPS:
		return r.blockedHint(rr.Value)
	case *dns.SVCB:
		return r.blockedHint(rr.Value)
	}
	return nil, nil, false
}

// Returns the first address hint in the parameters of an SVCB (or HTTPS) record that is blocked.
func (r *ResponseBlocklistIP) blockedHint(params []dns.SVCBKeyValue) (net.IP, *BlocklistMatch, bool) {
	for _, param := range params {
		for _, ip := range addressHints(param) {
			if match, ok := r.blocked(ip); ok {
				return ip, match, true
			}
		}
	}
	return nil, nil, false
}

func (r *ResponseBlocklistIP) filterRR(query *dns.Msg, ci ClientInfo, rrs []dns.RR) []dns.RR {
	// Built only once a record is changed, which for most responses is never.
	var newRRs []dns.RR
	for i, rr := range rrs {
		ip, match, ok := r.blockedAddress(rr)
		if !ok {
			if newRRs != nil {
				newRRs = append(newRRs, rr)
			}
			continue
		}
		logger(r.id, query, ci).Debug("filtering response",
			slog.String("list", match.GetList()),
			slog.String("rule", match.GetRule()),
			slog.String("ip", ip.String()),
		)
		if newRRs == nil { // the first one to change, take what came before it
			newRRs = make([]dns.RR, 0, len(rrs))
			newRRs = append(newRRs, rrs[:i]...)
		}
		// Hints are optional, so the rest of the record stays
		switch rr := dns.Copy(rr).(type) {
		case *dns.HTTPS:
			rr.Value = r.filterHints(rr.Value)
			newRRs = append(newRRs, rr)
		case *dns.SVCB:
			rr.Value = r.filterHints(rr.Value)
			newRRs = append(newRRs, rr)
		}
	}
	if newRRs == nil { // nothing was filtered
		return rrs
	}
	return newRRs
}

// Returns the parameters of an SVCB (or HTTPS) record without the address hints that are blocked.
func (r *ResponseBlocklistIP) filterHints(params []dns.SVCBKeyValue) []dns.SVCBKeyValue {
	var removed []dns.SVCBKey
	params = slices.DeleteFunc(params, func(param dns.SVCBKeyValue) bool {
		var hint *[]net.IP
		switch param := param.(type) {
		case *dns.SVCBIPv4Hint:
			hint = &param.Hint
		case *dns.SVCBIPv6Hint:
			hint = &param.Hint
		default:
			return false
		}
		*hint = slices.DeleteFunc(*hint, func(ip net.IP) bool {
			_, ok := r.blocked(ip)
			return ok
		})
		if len(*hint) > 0 {
			return false
		}
		removed = append(removed, param.Key())
		return true
	})

	// What's no longer there can't be mandatory
	return slices.DeleteFunc(params, func(param dns.SVCBKeyValue) bool {
		mandatory, ok := param.(*dns.SVCBMandatory)
		if !ok {
			return false
		}
		mandatory.Code = slices.DeleteFunc(mandatory.Code, func(key dns.SVCBKey) bool {
			return slices.Contains(removed, key)
		})
		return len(mandatory.Code) == 0
	})
}

// Returns the addresses in a parameter of an SVCB (or HTTPS) record, if it's a hint.
func addressHints(param dns.SVCBKeyValue) []net.IP {
	switch param := param.(type) {
	case *dns.SVCBIPv4Hint:
		return param.Hint
	case *dns.SVCBIPv6Hint:
		return param.Hint
	}
	return nil
}
