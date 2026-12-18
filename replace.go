package rdns

import (
	"regexp"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// Replace is a resolver that modifies queries according to regular expressions
// and forwards the modified queries to another resolver. Responses are then
// mapped back to the original query string.
type Replace struct {
	id       string
	resolver Resolver
	exp      replaceExpressions
}

var _ Resolver = &Replace{}

type replaceExp struct {
	from *regexp.Regexp
	to   string
}

type replaceExpressions []replaceExp

func (r replaceExpressions) apply(name string) string {
	for _, e := range r {
		name = e.from.ReplaceAllString(name, e.to)
	}
	return name
}

type ReplaceOperation struct {
	From string
	To   string
}

// NewReplace returns a new instance of a Replace resolver.
func NewReplace(id string, resolver Resolver, list ...ReplaceOperation) (*Replace, error) {
	var exp replaceExpressions
	for _, o := range list {
		re, err := regexp.Compile(o.From)
		if err != nil {
			return nil, err
		}
		exp = append(exp, replaceExp{re, o.To})
	}

	return &Replace{id: id, resolver: resolver, exp: exp}, nil
}

// Resolve a DNS query by first replacing the query string with another
// sending the query upstream and replace the name in the response with
// the original query string again.
func (r *Replace) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	oldName := q.Question[0].Name
	newName := r.exp.apply(oldName)
	log := logger(r.id, q, ci)

	// if nothing needs modifying, we can stop here and use the original query
	if newName == oldName {
		log.Debug("forwarding unmodified query to resolver")
		return r.resolver.Resolve(q, ci)
	}

	// Modify the query on a copy so the caller's message (which a listener
	// may reuse to build a SERVFAIL/error response) is never mutated and
	// the rewritten internal name cannot leak back to the client.
	q = q.Copy()
	q.Question[0].Name = newName

	// Send the query upstream
	log.Debug("forwarding modified query to resolver", "new-qname", newName, "resolver", r.resolver)
	a, err := r.resolver.Resolve(q, ci)
	if err != nil || a == nil {
		return nil, err
	}

	// Set the question back to the original name. A response from a
	// misbehaving upstream may have an empty question section, do not
	// trust it blindly.
	if len(a.Question) > 0 {
		a.Question[0].Name = oldName
	}

	// Now put the original name in all answer records that have the
	// new name
	for _, answer := range a.Answer {
		if strings.EqualFold(answer.Header().Name, newName) {
			answer.Header().Name = oldName
		}
	}

	// The authority and additional sections are about the zone of the new name,
	// which clients shouldn't see. Only keep what negative caching needs from
	// the SOA, and EDNS0.
	a.Ns = slices.DeleteFunc(a.Ns, func(rr dns.RR) bool {
		soa, ok := rr.(*dns.SOA)
		if ok {
			soa.Hdr.Name, soa.Ns, soa.Mbox = oldName, ".", "."
		}
		return !ok
	})
	a.Extra = slices.DeleteFunc(a.Extra, func(rr dns.RR) bool {
		return rr.Header().Rrtype != dns.TypeOPT
	})
	return a, nil
}

func (r *Replace) String() string {
	return r.id
}
