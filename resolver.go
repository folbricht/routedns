package rdns

import (
	"fmt"

	"github.com/miekg/dns"
)

// Resolver is an interface to resolve DNS queries.
//
// The query belongs to the caller. A resolver may read it but must not modify
// it, nor hold on to it after Resolve returns, since the caller goes on using
// it: a listener reads the query it passed in to decide UDP truncation and DoT
// padding once the answer comes back, and elements along the way key their own
// state on it. One that needs to change a query, or to keep one past the call,
// works on a copy. Note that packing a message is a modification, as it writes
// the extended rcode into an OPT record.
type Resolver interface {
	Resolve(*dns.Msg, ClientInfo) (*dns.Msg, error)
	fmt.Stringer
}

// isSuccessResponse returns true if the response should be considered a
// successful result given the provided options. A nil response is always
// treated as success — it is a deliberate signal (e.g. from DropResolver)
// and must not be conflated with an empty DNS answer.
func isSuccessResponse(a *dns.Msg, servfailError, emptyError bool) bool {
	if a == nil {
		return true
	}
	if (a.Rcode == dns.RcodeServerFailure && servfailError) ||
		a.Rcode == dns.RcodeRefused ||
		a.Rcode == dns.RcodeNotImplemented {
		return false
	}
	if !emptyError {
		return true
	}
	if len(a.Answer) > 0 && len(a.Question) > 0 {
		// Check if the reply has useful records (SOA is not useful)
		for _, rr := range a.Answer {
			if rr.Header().Rrtype == a.Question[0].Qtype {
				return true
			}
		}
		if a.Question[0].Qtype == dns.TypeANY {
			return !(len(a.Answer) == 1 && a.Answer[0].Header().Rrtype == dns.TypeHINFO)
		}
	} else {
		// Check if the reply was deliberately empty
		if edns0 := a.IsEdns0(); edns0 != nil {
			for _, opt := range edns0.Option {
				if ede, ok := opt.(*dns.EDNS0_EDE); ok {
					switch ede.InfoCode {
					case dns.ExtendedErrorCodeBlocked, dns.ExtendedErrorCodeCensored, dns.ExtendedErrorCodeFiltered:
						return true
					}
				}
			}
		}
	}
	return false
}

// isResolverFailure returns true if a query that wasn't successful means there's something
// wrong with the resolver, and it should no longer be used for other queries. That's not the
// case for queries that resolvers commonly refuse or don't respond to. If those counted, a
// client would be able to take resolvers out of use for others.
func isResolverFailure(q *dns.Msg, err error) bool {
	if q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 || q.Question[0].Qclass != dns.ClassINET {
		return false
	}
	// Types that don't exist as records (RFC 6895 section 3.1), like ANY or AXFR
	if qtype := q.Question[0].Qtype; qtype == dns.TypeOPT || (qtype >= 128 && qtype <= 255) {
		return false
	}
	// Queries without RD could get any kind of response
	return err != nil || q.RecursionDesired
}
