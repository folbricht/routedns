package rdns

import (
	"errors"
	"maps"
	"math"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Responses to any query and response have to be valid, for every element that looks at them.
// Both can come from a system that isn't trusted.
func FuzzResolvers(f *testing.F) {
	var response *dns.Msg // Set by each run
	upstream := &TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			// Clients only return valid responses to the query
			if response == nil || validateResponseQuestion(q, response) != nil {
				return nil, errors.New("no response")
			}
			a := response.Copy()
			a.Id = q.Id
			return a, nil
		},
	}
	static := StaticResolverOptions{Answer: []string{"IN A 192.0.2.1"}}
	template := StaticResolverOptions{Answer: []string{`{{ .Question }} 60 IN TXT "{{ .ID }} {{ .QuestionType }}"`}}
	names, err := NewDomainDB("test", NewStaticLoader([]string{".example.com"}))
	require.NoError(f, err)
	ips, err := NewCidrDB("test", NewStaticLoader([]string{"192.0.2.0/24", "2001:db8::/32"}))
	require.NoError(f, err)
	backend := NewMemoryBackend(MemoryBackendOptions{GCPeriod: time.Hour})

	resolvers := make(map[string]Resolver)
	add := func(name string) func(r Resolver, err error) {
		return func(r Resolver, err error) {
			require.NoError(f, err)
			resolvers[name] = r
		}
	}
	const id = "test-fuzz"
	add("none")(upstream, nil)
	add("blocklist")(errResolver(NewBlocklist(id, upstream, BlocklistOptions{BlocklistDB: names})))
	add("cache")(NewCache(id, upstream, CacheOptions{Backend: backend, HardenBelowNXDOMAIN: true}), nil)
	add("client-blocklist")(errResolver(NewClientBlocklist(id, upstream, ClientBlocklistOptions{BlocklistDB: ips, UseECS: true})))
	add("dns64")(errResolver(NewDNS64(id, upstream, DNS64Options{})))
	add("dnssec")(errResolver(NewDNSSECValidator(id, upstream, DNSSECValidatorOptions{})))
	add("ecs-add")(errResolver(NewECSModifier(id, upstream, ECSModifierAdd(nil, 24, 56))))
	add("ecs-privacy")(errResolver(NewECSModifier(id, upstream, ECSModifierPrivacy(16, 32))))
	add("edns0-modifier")(errResolver(NewEDNS0Modifier(id, upstream, EDNS0ModifierAdd(65001, []byte("test")))))
	add("fail-rotate")(NewFailRotate(id, FailRotateOptions{EmptyError: true, ServfailError: true}, upstream, upstream), nil)
	add("query-log")(errResolver(NewQueryLogResolver(id, upstream, QueryLogResolverOptions{OutputFile: os.DevNull})))
	add("rate-limiter")(NewRateLimiter(id, upstream, RateLimiterOptions{Requests: math.MaxInt32}), nil)
	add("replace")(errResolver(NewReplace(id, upstream, ReplaceOperation{From: `^(.*)\.com\.$`, To: "$1.net."})))
	add("request-dedup")(NewRequestDedup(id, upstream), nil)
	add("response-blocklist-ip")(errResolver(NewResponseBlocklistIP(id, upstream, ResponseBlocklistIPOptions{BlocklistDB: ips})))
	add("response-blocklist-ip-filter")(errResolver(NewResponseBlocklistIP(id, upstream, ResponseBlocklistIPOptions{BlocklistDB: ips, Filter: true})))
	add("response-blocklist-name")(errResolver(NewResponseBlocklistName(id, upstream, ResponseBlocklistNameOptions{BlocklistDB: names})))
	add("response-collapse")(NewResponseCollapse(id, upstream, ResponseCollapseOptions{}), nil)
	add("response-minimize")(NewResponseMinimize(id, upstream), nil)
	add("static")(errResolver(NewStaticResolver(id, static)))
	add("static-template")(errResolver(NewStaticTemplateResolver(id, template)))
	add("truncate-retry")(NewTruncateRetry(id, upstream, upstream, TruncateRetryOptions{}), nil)
	add("ttl-modifier")(NewTTLModifier(id, upstream, TTLModifierOptions{SelectFunc: TTLSelectAverage, MinTTL: 10, MaxTTL: 3600}), nil)

	// Seed with responses that have a variety of records
	for _, records := range [][]string{
		nil,
		{"example.com. 60 IN A 192.0.2.1", "example.com. 60 IN A 198.51.100.1"},
		{"example.com. 60 IN CNAME a.example.com.", "a.example.com. 60 IN AAAA 2001:db8::1"},
		{"example.com. 60 IN MX 10 mail.example.com.", `example.com. 60 IN TXT "test"`},
		{`example.com. 60 IN HTTPS 1 . alpn="h3,h2" ipv4hint="192.0.2.1" ipv6hint="2001:db8::1"`},
		{"example.com. 60 IN DNAME example.net.", "example.com. 60 IN NSEC a.example.com. A RRSIG NSEC"},
		{"example.com. 60 IN DNSKEY 257 3 13 dGVzdA==", "example.com. 60 IN RRSIG A 13 2 60 20300101000000 20200101000000 1 example.com. dGVzdA=="},
		{"1.2.0.192.in-addr.arpa. 60 IN PTR example.com."},
	} {
		q := new(dns.Msg)
		a := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		for _, s := range records {
			rr, err := dns.NewRR(s)
			require.NoError(f, err)
			q.SetQuestion(rr.Header().Name, rr.Header().Rrtype)
			a.Answer = append(a.Answer, rr)
		}
		q.SetEdns0(1232, true)
		q.IsEdns0().Option = append(q.IsEdns0().Option, ecsOption(1, "192.0.2.0", 24), &dns.EDNS0_PADDING{Padding: make([]byte, 5)})
		a.SetReply(q)
		a.Ns = a.Answer
		a.Extra = append(a.Extra, a.Answer...)
		a.SetEdns0(1232, true)
		query, err := q.Pack()
		require.NoError(f, err)
		answer, err := a.Pack()
		require.NoError(f, err)
		f.Add(query, answer)
	}

	order := slices.Sorted(maps.Keys(resolvers))
	f.Fuzz(func(t *testing.T, query, answer []byte) {
		q := new(dns.Msg)
		if q.Unpack(query) != nil {
			t.Skip()
		}
		response = new(dns.Msg)
		if response.Unpack(answer) != nil {
			response = nil
		} else if len(q.Question) > 0 {
			response.Question = q.Copy().Question // Most would be rejected otherwise
		}
		backend.Flush()
		valid := canRepack(q) && (response == nil || canRepack(response))

		for _, name := range order {
			for _, protocol := range []string{"udp", "dot"} { // The second is a cache-hit
				w := new(testResponseWriter)
				req := q.Copy()
				listenHandler(id, protocol, "", resolvers[name], nil)(w, req)
				if len(q.Question) == 0 {
					require.Nil(t, w.packed)
					continue
				}
				require.NotEmpty(t, w.packed, name)
				if !valid {
					continue
				}
				a := new(dns.Msg)
				require.NoError(t, a.Unpack(w.packed), name)
				require.Equal(t, q.Id, a.Id, name)
				require.Equal(t, q.Question[0], a.Question[0], name)
				if q.IsEdns0() == nil {
					require.Nil(t, a.IsEdns0(), name)
				}
				if edns0 := q.IsEdns0(); protocol == "udp" && len(w.packed) > 512 {
					require.NotNil(t, edns0, name)
					require.LessOrEqual(t, len(w.packed), int(edns0.UDPSize()), name)
				}
			}
		}
	})
}

// canRepack returns true if a message is still valid after packing it. There are some that
// can be unpacked but are then changed or rejected.
func canRepack(m *dns.Msg) bool {
	b, err := m.Pack()
	return err == nil && new(dns.Msg).Unpack(b) == nil
}

// errResolver converts the results of functions that return a specific type of resolver.
func errResolver[R Resolver](r R, err error) (Resolver, error) {
	return r, err
}
