package rdns

import (
	"github.com/miekg/dns"
)

// Fastest is a resolver group that queries all resolvers concurrently for
// the same query, then returns the fastest response only.
type Fastest struct {
	id        string
	resolvers []Resolver
}

var _ Resolver = &Fastest{}

// NewFastest returns a new instance of a resolver group that returns the fastest
// response from all its resolvers.
func NewFastest(id string, resolvers ...Resolver) *Fastest {
	return &Fastest{
		id:        id,
		resolvers: resolvers,
	}
}

// Resolve a DNS query by sending it to all resolvers and returning the fastest
// successful response
func (r *Fastest) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	log := logger(r.id, q, ci)

	type response struct {
		r   Resolver
		a   *dns.Msg
		err error
	}

	responseCh := make(chan response, len(r.resolvers))

	// Send the query to all resolvers. The responses are collected in a buffered channel.
	// Give each resolver its own copy of the query since modifiers down the chain
	// modify the message in place, which would race between the branches. Make the
	// copy before starting the goroutine, since the caller can modify the query as
	// soon as the first response was returned.
	for _, resolver := range r.resolvers {
		q := q.Copy()
		go func() {
			a, err := resolver.Resolve(q, ci)
			responseCh <- response{resolver, a, err}
		}()
	}

	// Wait for responses, the first one that is successful is returned while the remaining open requests
	// are abandoned.
	var i int
	for resolverResponse := range responseCh {
		resolver, a, err := resolverResponse.r, resolverResponse.a, resolverResponse.err
		if err == nil && isSuccessResponse(a, true, false) { // Return immediately if successful
			log.Debug("using response from resolver", "resolver", resolver.String())
			return a, err
		}
		log.Debug("resolver returned failure, waiting for next response",
			"resolver", resolver.String(), "error", err)

		// If all responses were bad, return the last one
		if i++; i >= len(r.resolvers) {
			return a, err
		}
	}
	return nil, nil // should never be reached
}

func (r *Fastest) String() string {
	return r.id
}
