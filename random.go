package rdns

import (
	"errors"
	"math/rand"
	"slices"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Random is a resolver group that randomly picks a resolver from its list
// of resolvers. If one resolver fails, it is removed from the list of active
// resolvers for a period of time and the query retried. With no active ones
// left, it picks from all of them.
type Random struct {
	id        string
	resolvers []Resolver
	active    []Resolver
	mu        sync.RWMutex
	opt       RandomOptions
	metrics   *failRouterMetrics
}

var _ Resolver = &Random{}

// RandomOptions contain settings for the random resolver group.
type RandomOptions struct {
	// Re-enable resolvers after this time after a failure
	ResetAfter time.Duration

	// Determines if a SERVFAIL returned by a resolver should be considered an
	// error response and cause the resolver to be removed from the group temporarily.
	ServfailError bool

	// Determines if an empty response returned by a resolver should be considered an
	// error response and trigger a failover.
	EmptyError bool
}

// NewRandom returns a new instance of a random resolver group.
func NewRandom(id string, opt RandomOptions, resolvers ...Resolver) *Random {
	return &Random{
		id:        id,
		resolvers: resolvers,
		active:    slices.Clone(resolvers),
		opt:       opt,
		metrics:   newFailRouterMetrics(id, len(resolvers)),
	}
}

// Resolve a DNS query using a random resolver.
func (r *Random) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	log := logger(r.id, q, ci)
	var (
		err   = errors.New("no resolvers in group")
		a     *dns.Msg
		tried []Resolver
	)
	for {
		resolver := r.pick(tried)
		if resolver == nil {
			return a, err
		}

		r.metrics.route.Add(resolver.String(), 1)
		log.Debug("forwarding query to resolver", "resolver", resolver.String())
		a, err = resolver.Resolve(q, ci)
		if err == nil && r.isSuccessResponse(a) { // Return immediately if successful
			return a, err
		}
		log.Debug("resolver returned failure",
			"resolver", resolver.String(), "error", err)
		r.metrics.failure.Add(resolver.String(), 1)
		tried = append(tried, resolver)

		if isResolverFailure(q, a, err) {
			r.deactivate(resolver)
		}
	}
}

func (r *Random) String() string {
	return r.id
}

// Pick a random resolver from the list of active ones, or all if there are none, leaving out
// those that have been tried already. Returns nil if there are no more.
func (r *Random) pick(tried []Resolver) Resolver {
	r.mu.RLock()
	defer r.mu.RUnlock()
	candidates := r.active
	if len(candidates) == 0 {
		candidates = r.resolvers
	}
	if len(tried) > 0 {
		candidates = slices.DeleteFunc(slices.Clone(candidates), func(resolver Resolver) bool {
			return slices.Contains(tried, resolver)
		})
	}
	if len(candidates) == 0 {
		return nil
	}
	return candidates[rand.Intn(len(candidates))]
}

// Remove the resolver from the list of active ones and schedule it to
// come back in again later.
func (r *Random) deactivate(bad Resolver) {
	r.mu.Lock()
	defer r.mu.Unlock()
	filtered := make([]Resolver, 0, len(r.active))
	for _, resolver := range r.active {
		if resolver == bad {
			Log.Debug("de-activating resolver",
				"id", r.id,
				"resolver", bad.String(),
			)
			go r.reactivateLater(bad)
			continue
		}
		filtered = append(filtered, resolver)
	}
	// Another query may have deactivated the same resolver already, in which
	// case the group did not move off a resolver here.
	if len(filtered) == len(r.active) {
		return
	}
	r.metrics.failover.Add(1)
	r.active = filtered
	r.metrics.available.Set(int64(len(filtered)))
}

// Bring back a failed resolver after some time.
func (r *Random) reactivateLater(resolver Resolver) {
	time.Sleep(r.opt.ResetAfter)
	r.mu.Lock()
	defer r.mu.Unlock()
	Log.Debug("re-activating resolver",
		"id", r.id,
		"resolver", resolver.String(),
	)
	r.active = append(r.active, resolver)
	r.metrics.available.Set(int64(len(r.active)))
}

func (r *Random) isSuccessResponse(a *dns.Msg) bool {
	return isSuccessResponse(a, r.opt.ServfailError, r.opt.EmptyError)
}
