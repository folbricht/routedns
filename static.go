package rdns

import (
	"fmt"

	"github.com/miekg/dns"
)

// StaticResolver is a resolver that always returns the same answer, to any question.
// Typically used in combination with a blocklist to define fixed block responses or
// with a router when building a walled garden.
type StaticResolver struct {
	id       string
	answer   []dns.RR
	ns       []dns.RR
	extra    []dns.RR
	rcode    int
	truncate bool
	opt      StaticResolverOptions
}

var _ Resolver = &StaticResolver{}

type StaticResolverOptions struct {
	// Records in zone-file format
	Answer   []string
	NS       []string
	Extra    []string
	RCode    int
	Truncate bool
	// Optional, allows specifying extended errors to be used in the
	// response when blocking.
	EDNS0EDETemplate *EDNS0EDETemplate
}

// NewStaticResolver returns a new instance of a StaticResolver resolver.
func NewStaticResolver(id string, opt StaticResolverOptions) (*StaticResolver, error) {
	r := &StaticResolver{id: id, opt: opt}

	var err error
	if r.answer, err = parseRecords(opt.Answer); err != nil {
		return nil, err
	}
	if r.ns, err = parseRecords(opt.NS); err != nil {
		return nil, err
	}
	if r.extra, err = parseRecords(opt.Extra); err != nil {
		return nil, err
	}
	r.rcode = opt.RCode
	r.truncate = opt.Truncate

	return r, nil
}

func parseRecords(records []string) ([]dns.RR, error) {
	var rrs []dns.RR
	for _, record := range records {
		rr, err := dns.NewRR(record)
		if err != nil {
			return nil, err
		}
		if rr == nil { // Empty or just a comment
			return nil, fmt.Errorf("no record in %q", record)
		}
		rrs = append(rrs, rr)
	}
	return rrs, nil
}

// Resolve a DNS query by returning a fixed response.
func (r *StaticResolver) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	answer := new(dns.Msg)
	answer.SetReply(q)
	answer.RecursionAvailable = true // we support recursion (even if we didn't actually do any)
	answer.Authoritative = true      // we made that reply up
	log := logger(r.id, q, ci)

	// Every response gets its own copy of the records. They're shared state and
	// whatever handles the response downstream is free to modify them.
	answer.Answer = copyRRs(r.answer)
	answer.Ns = copyRRs(r.ns)
	answer.Extra = copyRRs(r.extra)

	// Update the name of every answer record to match that of the query
	for _, rr := range answer.Answer {
		rr.Header().Name = qName(q)
	}
	answer.Rcode = r.rcode
	answer.Truncated = r.truncate

	if err := r.opt.EDNS0EDETemplate.Apply(answer, EDNS0EDEInput{q, nil}); err != nil {
		log.Warn("failed to apply edns0ede template", "error", err)
	}

	logger(r.id, q, ci).Debug("responding", "truncated", r.truncate)

	return answer, nil
}

func (r *StaticResolver) String() string {
	return r.id
}
