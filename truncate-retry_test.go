package rdns

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestTruncateRetry(t *testing.T) {
	respond := func(truncated bool) *TestResolver {
		return &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			a := new(dns.Msg)
			a.SetReply(q)
			a.Truncated = truncated
			return a, nil
		}}
	}
	failing := new(TestResolver)
	failing.SetFail(true)

	tests := map[string]struct {
		upstream *TestResolver
		retries  int
		fails    bool
	}{
		"truncated":     {respond(true), 1, false},
		"not truncated": {respond(false), 0, false},
		"dropped":       {&TestResolver{ResolveFunc: func(*dns.Msg, ClientInfo) (*dns.Msg, error) { return nil, nil }}, 0, false},
		"failed":        {failing, 0, true},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			retry := respond(false)
			r := NewTruncateRetry("test-truncate-retry", test.upstream, retry, TruncateRetryOptions{})
			a, err := r.Resolve(testResponseQuery(), ClientInfo{})
			require.Equal(t, test.fails, err != nil)
			require.True(t, a == nil || !a.Truncated)
			require.Equal(t, test.retries, retry.HitCount())
		})
	}
}
