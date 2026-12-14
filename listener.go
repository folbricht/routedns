package rdns

import (
	"expvar"
	"fmt"
	"net"

	"github.com/miekg/dns"
)

// Listener is an interface for a DNS listener.
type Listener interface {
	Start() error
	Stop() error
	fmt.Stringer
}

// ClientInfo carries information about the client making the request that
// can be used to route requests.
type ClientInfo struct {
	SourceIP net.IP

	// DoH query path used by the client. Only populated when
	// the query was received over DoH.
	DoHPath string

	// TLS SNI server name
	TLSServerName string

	// Listener ID of the listener that first received the request. Can be
	// used to route queries.
	Listener string

	// Transport the query arrived on, such as "udp", "tcp", "dot", "doh",
	// "doq", "dtls" or "odoh". Empty for queries not produced by a listener.
	Protocol string

	// Address the receiving listener is bound to.
	ListenerAddr string
}

// Metrics that are available from listeners and clients.
type listenerMetrics struct {
	// DNS query count.
	query *expvar.Int
	// DNS response type counts.
	response *expvar.Map
	// Number of queries dropped (denied).
	drop *expvar.Int
	// RouteDNS failure reason counts.
	err *expvar.Map
	// Maximum number of queries queued (optional).
	maxQueueLen *expvar.Int
}

func newListenerMetrics(base string, id string) *listenerMetrics {
	return &listenerMetrics{
		query:       getVarInt(base, id, "query"),
		response:    getVarMap(base, id, "response"),
		drop:        getVarInt(base, id, "drop"),
		err:         getVarMap(base, id, "error"),
		maxQueueLen: getVarInt(base, id, "maxqueue"),
	}
}

// resolveClientQuery passes a query received by a listener on to a resolver. Queries with an
// unsupported EDNS version are answered here (RFC 6891 6.1.3).
func resolveClientQuery(r Resolver, q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	if a := badEDNSVersion(q); a != nil {
		return a, nil
	}
	return r.Resolve(q, ci)
}
