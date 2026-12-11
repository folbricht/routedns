package rdns

import (
	"github.com/miekg/dns"
)

// ResponseMinimize is a resolver that strips Extra and Authority records
// from responses, leaving just the answer records and EDNS0.
type ResponseMinimize struct {
	id       string
	resolver Resolver
}

var _ Resolver = &ResponseMinimize{}

// NewResponseMinimize returns a new instance of a response minimizer.
func NewResponseMinimize(id string, resolver Resolver) *ResponseMinimize {
	return &ResponseMinimize{id: id, resolver: resolver}
}

// Resolve a DNS query with the upstream resolver and strip out any extra or NS
// records in the response.
func (r *ResponseMinimize) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	answer, err := r.resolver.Resolve(q, ci)
	if err != nil || answer == nil {
		return answer, err
	}
	logger(r.id, q, ci).Debug("stripping response")
	// EDNS0 is part of the Extra records, but a response to a query with EDNS0
	// has to have it as well (RFC 6891 section 6.1.1).
	edns0 := answer.IsEdns0()
	answer.Extra = nil
	if edns0 != nil {
		answer.Extra = []dns.RR{edns0}
	}
	answer.Ns = nil
	return answer, nil
}

func (r *ResponseMinimize) String() string {
	return r.id
}
