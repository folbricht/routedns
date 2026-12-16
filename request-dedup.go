package rdns

import (
	"sync"

	"github.com/miekg/dns"
)

type inflightRequest struct {
	answer *dns.Msg
	err    error
	done   chan struct{}
	copyMu sync.Mutex // held while copying the answer
}

// requestDedup passes individual requests normally. Subsequent
// queries for the same name are being held until the first query
// returns. In that case, all waiting requests are answered with
// the same response. This element is used to smooth out spikes
// of queries for the same name.
type requestDedup struct {
	id       string
	resolver Resolver
	mu       sync.Mutex
	inflight map[lruKey]*inflightRequest
}

var _ Resolver = &requestDedup{}

func NewRequestDedup(id string, resolver Resolver) *requestDedup {
	return &requestDedup{
		id:       id,
		resolver: resolver,
		inflight: make(map[lruKey]*inflightRequest),
	}
}

func (r *requestDedup) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	// Only combine regular queries with a single question. Anything else, like NOTIFY, can't be
	// told apart by its (first) question.
	if len(q.Question) > 1 || q.Opcode != dns.OpcodeQuery {
		return r.resolver.Resolve(q, ci)
	}

	k := lruKeyFromQuery(q)

	r.mu.Lock()
	req, ok := r.inflight[k]
	if !ok {
		req = &inflightRequest{
			done: make(chan struct{}),
		}
		r.inflight[k] = req
	}
	r.mu.Unlock()

	log := logger(r.id, q, ci)
	// If the request is already in flight, wait for that to complete and
	// return the same answer.
	if ok {
		log.Debug("duplicated request, waiting for first answer")
		<-req.done
		a, err := req.answer, req.err
		// Return a copy of the answer as other elements might be modifying it,
		// and restore this caller's transaction ID and Question section.
		// All waiting requests get here at once, so only make one copy at a
		// time to limit the memory used by large answers.
		if a != nil {
			req.copyMu.Lock()
			a = a.Copy()
			req.copyMu.Unlock()
			a.Id = q.Id
			a.Question = q.Question
		}
		return a, err
	}
	log.Debug("forwarding query to resolver", "resolver", r.resolver)

	// Always complete the request, even if the resolver panics. HTTP servers
	// recover from that, and later queries would wait for it forever.
	req.err = errDedupFailed
	defer func() {
		close(req.done) // release other goroutines waiting for the response

		// No longer in flight
		r.mu.Lock()
		delete(r.inflight, k)
		r.mu.Unlock()
	}()

	// Not already in flight, make the request
	a, err := r.resolver.Resolve(lowerCaseQuery(q), ci)
	req.answer = a
	req.err = err

	// Return a copy since it could be modified in the chain (i.e. in the listener)
	// but it's also stored for other goroutines which need to copy it.
	if a != nil {
		a = a.Copy()
		a.Id = q.Id
		a.Question = q.Question
		return a, err
	}
	return a, err
}

func (r *requestDedup) String() string {
	return r.id
}
