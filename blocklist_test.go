package rdns

import (
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestBlocklistRegexp(t *testing.T) {
	var ci ClientInfo
	q := new(dns.Msg)
	r := new(TestResolver)

	loader := NewStaticLoader([]string{
		`(^|\.)block\.test`,
		`(^|\.)evil\.test`,
	})
	m, err := NewRegexpDB("testlist", loader)
	require.NoError(t, err)

	opt := BlocklistOptions{
		BlocklistDB: m,
	}
	b, err := NewBlocklist("test-bl", r, opt)
	require.NoError(t, err)

	// First query a domain not blocked. Should be passed through to the resolver
	q.SetQuestion("test.com.", dns.TypeA)
	_, err = b.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 1, r.HitCount())

	// One domain from the blocklist should come back with NXDOMAIN
	q.SetQuestion("x.evil.test.", dns.TypeA)
	a, err := b.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 1, r.HitCount())
	require.Equal(t, dns.RcodeNameError, a.Rcode)

	// A mixed-case variation of a blocked name must still be blocked (DNS
	// names are case-insensitive); it must not be forwarded upstream.
	q.SetQuestion("X.EvIl.TeSt.", dns.TypeA)
	a, err = b.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 1, r.HitCount())
	require.Equal(t, dns.RcodeNameError, a.Rcode)
}

func TestBlocklistAllow(t *testing.T) {
	var ci ClientInfo
	q := new(dns.Msg)
	r := new(TestResolver)

	blockloader := NewStaticLoader([]string{
		`(^|\.)block\.test`,
		`(^|\.)evil\.test`,
	})
	allowloader := NewStaticLoader([]string{
		`(^|\.)good\.evil\.test`,
	})
	blockDB, err := NewRegexpDB("testlist", blockloader)
	require.NoError(t, err)
	allowDB, err := NewRegexpDB("testlist", allowloader)
	require.NoError(t, err)

	opt := BlocklistOptions{
		BlocklistDB: blockDB,
		AllowlistDB: allowDB,
	}
	b, err := NewBlocklist("test-bl", r, opt)
	require.NoError(t, err)

	// First query a domain not blocked. Should be passed through to the resolver
	q.SetQuestion("test.com.", dns.TypeA)
	_, err = b.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 1, r.HitCount())

	// One domain from the blocklist should come back with NXDOMAIN
	q.SetQuestion("x.evil.test.", dns.TypeA)
	a, err := b.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 1, r.HitCount())
	require.Equal(t, dns.RcodeNameError, a.Rcode)

	// One domain blocklist that also matches the allowlist should go through
	q.SetQuestion("good.evil.test.", dns.TypeA)
	_, err = b.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 2, r.HitCount())

	// A mixed-case blocked name must still be blocked (not forwarded).
	q.SetQuestion("X.EvIl.TeSt.", dns.TypeA)
	a, err = b.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 2, r.HitCount())
	require.Equal(t, dns.RcodeNameError, a.Rcode)

	// A mixed-case variation of an allowlisted name must still be allowed
	// through, consistent with case-insensitive DNS semantics.
	q.SetQuestion("GoOd.EvIl.TeSt.", dns.TypeA)
	_, err = b.Resolve(q, ci)
	require.NoError(t, err)
	require.Equal(t, 3, r.HitCount())
}

// Names with addresses in a hosts file are answered with those, and the addresses with names.
func TestBlocklistSpoof(t *testing.T) {
	db, err := NewHostsDB("testlist", NewStaticLoader([]string{
		"192.0.2.1 both.test alias.test",
		"192.0.2.2 both.test",
		"2001:db8::1 both.test",
		"192.0.2.3 ip4.test",
		"0.0.0.0 blocked.test",
	}))
	require.NoError(t, err)

	tests := []struct {
		name     string
		qtype    uint16
		expected []string // NXDOMAIN if empty
	}{
		{"both.test.", dns.TypeA, []string{"192.0.2.1", "192.0.2.2"}},
		{"both.test.", dns.TypeAAAA, []string{"2001:db8::1"}},
		{"both.test.", dns.TypeMX, nil},
		{"Both.Test.", dns.TypeA, []string{"192.0.2.1", "192.0.2.2"}},
		{"alias.test.", dns.TypeA, []string{"192.0.2.1"}},
		{"ip4.test.", dns.TypeA, []string{"192.0.2.3"}},
		{"ip4.test.", dns.TypeAAAA, nil},
		{"blocked.test.", dns.TypeA, nil},
		{"1.2.0.192.in-addr.arpa.", dns.TypePTR, []string{"both.test.", "alias.test."}},
		{"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", dns.TypePTR, []string{"both.test."}},
	}
	for _, test := range tests {
		upstream := new(TestResolver)
		b, err := NewBlocklist("test-bl", upstream, BlocklistOptions{BlocklistDB: db})
		require.NoError(t, err)
		q := new(dns.Msg)
		q.SetQuestion(test.name, test.qtype)
		a, err := b.Resolve(q, ClientInfo{})
		require.NoError(t, err)
		require.Equal(t, 0, upstream.HitCount())

		// As the client gets it
		packed, err := a.Pack()
		require.NoError(t, err)
		require.NoError(t, a.Unpack(packed))
		var answers []string
		for _, rr := range a.Answer {
			require.Equal(t, test.name, rr.Header().Name)
			require.Equal(t, test.qtype, rr.Header().Rrtype)
			answers = append(answers, dns.Field(rr, 1))
		}
		require.Equal(t, test.expected, answers, "%s %s", test.name, dns.TypeToString[test.qtype])
		if test.expected == nil {
			require.Equal(t, dns.RcodeNameError, a.Rcode)
		} else {
			require.Equal(t, dns.RcodeSuccess, a.Rcode)
		}
	}
}

// Queries that match the lists can be sent to other resolvers.
func TestBlocklistResolvers(t *testing.T) {
	blocked, err := NewHostsDB("testlist", NewStaticLoader([]string{
		"0.0.0.0 blocked.test both.test",
		"192.0.2.1 spoofed.test",
	}))
	require.NoError(t, err)
	allowed, err := NewDomainDB("testlist", NewStaticLoader([]string{"allowed.test", "both.test"}))
	require.NoError(t, err)

	tests := []struct {
		name                         string
		qtype                        uint16
		upstream, blocklist, allowed int
	}{
		{"other.test.", dns.TypeA, 1, 0, 0},
		{"blocked.test.", dns.TypeA, 0, 1, 0},
		{"spoofed.test.", dns.TypeA, 0, 1, 0},
		{"1.2.0.192.in-addr.arpa.", dns.TypePTR, 0, 0, 0},
		{"allowed.test.", dns.TypeA, 0, 0, 1},
		{"both.test.", dns.TypeA, 0, 0, 1},
	}
	for _, test := range tests {
		upstream, blocklistResolver, allowlistResolver := new(TestResolver), new(TestResolver), new(TestResolver)
		b, err := NewBlocklist("test-bl", upstream, BlocklistOptions{
			BlocklistDB:       blocked,
			BlocklistResolver: blocklistResolver,
			AllowlistDB:       allowed,
			AllowListResolver: allowlistResolver,
		})
		require.NoError(t, err)
		q := new(dns.Msg)
		q.SetQuestion(test.name, test.qtype)
		_, err = b.Resolve(q, ClientInfo{})
		require.NoError(t, err)
		require.Equal(t, test.upstream, upstream.HitCount(), test.name)
		require.Equal(t, test.blocklist, blocklistResolver.HitCount(), test.name)
		require.Equal(t, test.allowed, allowlistResolver.HitCount(), test.name)
	}
}

// Blocked queries get an extended error.
func TestBlocklistExtendedError(t *testing.T) {
	db, err := NewDomainDB("testlist", NewStaticLoader([]string{".example.com"}))
	require.NoError(t, err)
	b, err := NewBlocklist("test-bl", new(TestResolver), BlocklistOptions{BlocklistDB: db, EDNS0EDETemplate: blockedTemplate(t)})
	require.NoError(t, err)
	a, err := b.Resolve(testResponseQuery(), ClientInfo{})
	require.NoError(t, err)
	requireBlocked(t, "testlist .example.com", a)
}

// Queries keep matching while the blocklist and allowlist databases are
// replaced underneath them. Run with -race to verify the matching is
// synchronized with the swap.
func TestBlocklistConcurrentRefresh(t *testing.T) {
	blockDB, err := NewDomainDB("blocklist", NewStaticLoader([]string{"blocked.com."}))
	require.NoError(t, err)
	allowDB, err := NewDomainDB("allowlist", NewStaticLoader([]string{"allowed.com."}))
	require.NoError(t, err)

	b, err := NewBlocklist("test-bl", &TestResolver{}, BlocklistOptions{
		BlocklistDB:      blockDB,
		BlocklistRefresh: time.Millisecond,
		AllowlistDB:      allowDB,
		AllowlistRefresh: time.Millisecond,
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	for _, name := range []string{"blocked.com.", "allowed.com.", "neither.com."} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := new(dns.Msg)
			q.SetQuestion(name, dns.TypeA)
			for range 200 {
				_, err := b.Resolve(q, ClientInfo{})
				require.NoError(t, err)
			}
		}()
	}
	wg.Wait()
}
