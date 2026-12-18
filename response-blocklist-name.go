package rdns

import (
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// ResponseBlocklistName is a resolver that filters by matching the strings in CNAME, MX,
// NS, PTR and SRV response records against a blocklist.
type ResponseBlocklistName struct {
	id string
	ResponseBlocklistNameOptions
	resolver Resolver
	mu       sync.RWMutex
}

var _ Resolver = &ResponseBlocklistName{}

// Limit for the text in a response that is matched with regular expressions, which
// takes long with many rules. Compression and escaping can make the text much larger
// than the response.
const maxResponseText = dns.MaxMsgSize

type ResponseBlocklistNameOptions struct {
	// Optional, if the response is found to match the blocklist, send the query to this resolver.
	BlocklistResolver Resolver

	BlocklistDB BlocklistDB

	// Refresh period for the blocklist. Disabled if 0.
	BlocklistRefresh time.Duration

	// Inverted behavior, only allow responses that can be found on at least one list.
	Inverted bool

	// Optional, allows specifying extended errors to be used in the
	// response when blocking.
	EDNS0EDETemplate *EDNS0EDETemplate
}

// NewResponseBlocklistName returns a new instance of a response blocklist resolver.
func NewResponseBlocklistName(id string, resolver Resolver, opt ResponseBlocklistNameOptions) (*ResponseBlocklistName, error) {
	blocklist := &ResponseBlocklistName{id: id, resolver: resolver, ResponseBlocklistNameOptions: opt}

	// Start the refresh goroutines if we have a list and a refresh period was given
	if blocklist.BlocklistDB != nil && blocklist.BlocklistRefresh > 0 {
		go refreshDatabase(id, "blocklist", blocklist.BlocklistRefresh, &blocklist.mu, &blocklist.BlocklistDB)
	}
	return blocklist, nil
}

// Resolve a DNS query by first querying the upstream resolver, then checking any responses with
// strings against a blocklist. Responds with NXDOMAIN if the response matches the filter.
func (r *ResponseBlocklistName) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	answer, err := r.resolver.Resolve(q, ci)
	if err != nil || answer == nil {
		return answer, err
	}
	return r.blockIfMatch(q, answer, ci)
}

func (r *ResponseBlocklistName) String() string {
	return r.id
}

// Match a record against the blocklist while holding the lock to
// synchronize with the refresh loop swapping the database.
func (r *ResponseBlocklistName) match(msg *dns.Msg, name, text string) (*BlocklistMatch, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return matchRecord(r.BlocklistDB, msg, name, text)
}

// Reports whether the blocklist has regular expressions.
func (r *ResponseBlocklistName) hasRegexp() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	dbs := []BlocklistDB{r.BlocklistDB}
	if multi, ok := r.BlocklistDB.(MultiDB); ok {
		dbs = multi.dbs
	}
	return slices.ContainsFunc(dbs, func(db BlocklistDB) bool {
		_, ok := db.(*RegexpDB)
		return ok
	})
}

// Regular expressions match the text of a record, all other rules just the name in it.
func matchRecord(db BlocklistDB, msg *dns.Msg, name, text string) (*BlocklistMatch, bool) {
	msg.Question[0].Name = name
	switch d := db.(type) {
	case MultiDB:
		for _, db := range d.dbs {
			if match, ok := matchRecord(db, msg, name, text); ok {
				return match, true
			}
		}
		return nil, false
	case *RegexpDB:
		msg.Question[0].Name = text
	}
	_, _, match, ok := db.Match(msg)
	return match, ok
}

func (r *ResponseBlocklistName) blockIfMatch(query, answer *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	// One message carries each name to the matcher in turn, which takes a query
	// rather than a name. A response has a record for every name in it, so
	// building one per record was the bulk of what checking a response cost.
	msg := new(dns.Msg)
	msg.Question = make([]dns.Question, 1)
	var size int
	for _, records := range [][]dns.RR{answer.Answer, answer.Ns, answer.Extra} {
		for _, rr := range records {
			var name, text string
			switch r := rr.(type) {
			case *dns.CNAME:
				name = r.Target
			case *dns.MX:
				name = r.Mx
			case *dns.NS:
				name = r.Ns
			case *dns.PTR:
				name = r.Ptr
			case *dns.SRV:
				name = r.Target
			case *dns.HTTPS:
				name, text = r.Target, svcbString(&r.SVCB)
			case *dns.TXT:
				name = strings.Join(r.Txt, " ")
			case *dns.SVCB:
				name, text = r.Target, svcbString(r)
			case *dns.SOA:
				name = r.Ns
			default:
				continue
			}
			if text == "" {
				text = name
			}
			if size += len(text); size > maxResponseText && r.hasRegexp() {
				logger(r.id, query, ci).Warn("response has too much text to match regular expressions")
				return servfail(query), nil
			}
			if rule, ok := r.match(msg, name, text); ok != r.Inverted {
				log := logger(r.id, query, ci).With("rule", rule.GetRule())
				if r.BlocklistResolver != nil {
					log.Debug("blocklist match, forwarding to blocklist-resolver", "resolver", r.BlocklistResolver)
					return r.BlocklistResolver.Resolve(query, ci)
				}
				log.Debug("blocking response")
				answer = nxdomain(query)
				if err := r.EDNS0EDETemplate.Apply(answer, EDNS0EDEInput{query, rule}); err != nil {
					log.Warn("failed to apply edns0ede template", "error", err)
				}
				return answer, nil
			}
		}
	}
	return answer, nil
}

// Format an SVCB (and HTTPS) record as string like so "TARGET key1=value1 key2=value2"
// For example: ". alpn=h2,h3"
func svcbString(rr *dns.SVCB) string {
	var s strings.Builder
	s.WriteString(rr.Target)
	for _, v := range rr.Value {
		s.WriteString(" ")
		s.WriteString(v.Key().String())
		s.WriteString("=")
		s.WriteString(v.String())
	}
	return s.String()
}
