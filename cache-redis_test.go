//go:build !noredis

package rdns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// fakeRedis handles the commands used by the backend in place of a server.
type fakeRedis struct {
	mu      sync.Mutex
	records map[string][]byte
	ttl     map[string]time.Duration
	scan    []string      // Keys left to return in the current scan
	err     error         // Returned from all commands
	block   chan struct{} // Commands wait for it to be closed
}

var _ redis.Hook = &fakeRedis{}

// newFakeRedis returns a backend and the fake server it uses.
func newFakeRedis(t *testing.T, opt RedisBackendOptions) (*redisBackend, *fakeRedis) {
	t.Helper()
	backend, err := NewRedisBackend(opt)
	require.NoError(t, err)
	t.Cleanup(func() { backend.Close() })
	b := backend.(*redisBackend)
	f := &fakeRedis{records: make(map[string][]byte), ttl: make(map[string]time.Duration)}
	b.client.AddHook(f)
	return b, f
}

func (f *fakeRedis) DialHook(next redis.DialHook) redis.DialHook { return next }

func (f *fakeRedis) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (f *fakeRedis) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if f.block != nil {
			<-f.block
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.err != nil {
			return f.err
		}
		args := cmd.Args()
		switch cmd.Name() {
		case "set": // set <key> <value> ex|px <ttl>
			key := args[1].(string)
			unit := map[any]time.Duration{"ex": time.Second, "px": time.Millisecond}[args[3]]
			f.records[key] = args[2].([]byte)
			f.ttl[key] = time.Duration(args[4].(int64)) * unit
		case "get": // get <key>
			value, ok := f.records[args[1].(string)]
			if !ok {
				return redis.Nil
			}
			cmd.(*redis.StringCmd).SetVal(string(value))
		case "scan": // scan <cursor> match <prefix>* count <n>
			if args[1].(uint64) == 0 {
				f.scan = slices.Sorted(maps.Keys(f.records))
			}
			// One key at a time, which can be an empty page if it doesn't match
			var page []string
			if len(f.scan) > 0 {
				if strings.HasPrefix(f.scan[0], strings.TrimSuffix(args[3].(string), "*")) {
					page = f.scan[:1]
				}
				f.scan = f.scan[1:]
			}
			cmd.(*redis.ScanCmd).SetVal(page, uint64(len(f.scan)))
		case "del": // del <key>...
			for _, key := range args[1:] {
				delete(f.records, key.(string))
			}
		case "dbsize":
			cmd.(*redis.IntCmd).SetVal(int64(len(f.records)))
		default:
			return fmt.Errorf("unexpected command %v", args)
		}
		return nil
	}
}

func redisTestItem(t testing.TB, name string) (*dns.Msg, *cacheAnswer) {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	a := new(dns.Msg)
	a.SetReply(q)
	rr, err := dns.NewRR(name + " 300 IN A 192.0.2.1")
	require.NoError(t, err)
	a.Answer = []dns.RR{rr}
	now := time.Now()
	return q, &cacheAnswer{Msg: a, Timestamp: now, Expiry: now.Add(time.Minute)}
}

func TestRedisStoreLookup(t *testing.T) {
	b, f := newFakeRedis(t, RedisBackendOptions{KeyPrefix: "test-", SyncSet: true})
	q, item := redisTestItem(t, "example.com.")

	_, _, ok := b.Lookup(q)
	require.False(t, ok)

	for _, eligible := range []bool{false, true} {
		item.PrefetchEligible = eligible
		b.Store(q, item)
		a, prefetch, ok := b.Lookup(q)
		require.True(t, ok)
		require.Equal(t, eligible, prefetch)
		require.Equal(t, q.Question, a.Question)
		require.Equal(t, "192.0.2.1", a.Answer[0].(*dns.A).A.String())
	}

	// Records are removed by Redis when they expire
	const key = "test-example.com.:IN:A::"
	require.Len(t, f.records, 1)
	require.Contains(t, f.records, key)
	require.InDelta(t, time.Minute, f.ttl[key], float64(10*time.Second))

	// Anything that can't be read isn't in the cache
	f.records[key] = []byte("invalid")
	_, _, ok = b.Lookup(q)
	require.False(t, ok)

	// Already expired, not stored
	q, item = redisTestItem(t, "expired.example.com.")
	item.Expiry = time.Now()
	b.Store(q, item)
	require.Len(t, f.records, 1)

	// Nothing is stored or found if Redis isn't available
	q, item = redisTestItem(t, "example.net.")
	b.Store(q, item)
	f.err = errors.New("failed")
	_, _, ok = b.Lookup(q)
	require.False(t, ok)
	require.Zero(t, b.Size())
	b.Store(q, item)
	b.Flush()
	require.Len(t, f.records, 2)
}

// Records are written in the background by default, up to a limit.
// With overlapping prefixes, caches can have the same key for different names.
func TestRedisOverlappingPrefix(t *testing.T) {
	a, f := newFakeRedis(t, RedisBackendOptions{SyncSet: true})
	b, fb := newFakeRedis(t, RedisBackendOptions{KeyPrefix: "test-", SyncSet: true})
	fb.records = f.records // Same database

	q, item := redisTestItem(t, "test-example.com.")
	a.Store(q, item)
	_, _, ok := a.Lookup(q)
	require.True(t, ok)

	q, item = redisTestItem(t, "Example.com.")
	require.Contains(t, f.records, b.keyFromQuery(q))
	_, _, ok = b.Lookup(q)
	require.False(t, ok)

	// It's replaced with the right one
	b.Store(q, item)
	q.Question[0].Name = "example.com."
	_, _, ok = b.Lookup(q)
	require.True(t, ok)
}

func TestRedisStoreAsync(t *testing.T) {
	b, f := newFakeRedis(t, RedisBackendOptions{})
	f.block = make(chan struct{})
	skipped := b.asyncSkipped.Value()

	for i := range redisAsyncWriteSemCapacity {
		q, item := redisTestItem(t, fmt.Sprintf("%d.example.com.", i))
		b.Store(q, item)
		item.Msg.Answer = nil // Belongs to the caller, could be modified
	}
	require.Equal(t, skipped, b.asyncSkipped.Value())
	q, item := redisTestItem(t, "skipped.example.com.")
	b.Store(q, item)
	require.Equal(t, skipped+1, b.asyncSkipped.Value())

	close(f.block)
	require.Eventually(t, func() bool { return b.Size() == redisAsyncWriteSemCapacity && len(b.asyncWriteSem) == 0 },
		5*time.Second, time.Millisecond)
	_, _, ok := b.Lookup(q)
	require.False(t, ok)
	b.Store(q, item)
	require.Eventually(t, func() bool { _, _, ok := b.Lookup(q); return ok }, 5*time.Second, time.Millisecond)

	q.SetQuestion("0.example.com.", dns.TypeA)
	a, _, ok := b.Lookup(q)
	require.True(t, ok)
	require.Len(t, a.Answer, 1)
}

// Only removes the records of this cache, the database can be shared.
func TestRedisFlush(t *testing.T) {
	b, f := newFakeRedis(t, RedisBackendOptions{KeyPrefix: "test-", SyncSet: true})
	f.records["other"] = nil
	f.records["zzz"] = nil
	for i := range 3 {
		q, item := redisTestItem(t, fmt.Sprintf("%d.example.com.", i))
		b.Store(q, item)
	}
	require.Equal(t, 5, b.Size())
	b.Flush()
	require.ElementsMatch(t, []string{"other", "zzz"}, slices.Collect(maps.Keys(f.records)))
}

// The Redis cache key must distinguish CD=0 from CD=1 (RFC 4035 §4.7 /
// RFC 6840 §5.9) and ECS responses with a different source-prefix length.
func TestRedisKeyFromQuery(t *testing.T) {
	b := &redisBackend{}

	queryCD := func(cd bool) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		q.CheckingDisabled = cd
		return q
	}
	require.NotEqual(t, b.keyFromQuery(queryCD(false)), b.keyFromQuery(queryCD(true)), "CD=0 and CD=1 queries produced the same Redis cache key")

	noRD := queryCD(false)
	noRD.RecursionDesired = false
	require.NotEqual(t, b.keyFromQuery(queryCD(false)), b.keyFromQuery(noRD), "RD=0 and RD=1 queries produced the same Redis cache key")

	queryECS := func(mask uint8) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		q.SetEdns0(4096, false)
		ecs := new(dns.EDNS0_SUBNET)
		ecs.Code = dns.EDNS0SUBNET
		ecs.Family = 1
		ecs.SourceNetmask = mask
		ecs.Address = net.IP{192, 0, 2, 0}
		q.IsEdns0().Option = append(q.IsEdns0().Option, ecs)
		return q
	}
	require.NotEqual(t, b.keyFromQuery(queryECS(24)), b.keyFromQuery(queryECS(16)), "ECS queries with different source-prefix lengths produced the same Redis cache key")

	other := queryECS(24)
	other.IsEdns0().Option = append(other.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART})
	require.NotEqual(t, b.keyFromQuery(queryECS(24)), b.keyFromQuery(other), "queries with different EDNS0 options produced the same Redis cache key")

	// The key format must remain stable so existing cache entries stay
	// valid across upgrades.
	require.Equal(t, "prefix:example.com.:IN:A::", (&redisBackend{opt: RedisBackendOptions{KeyPrefix: "prefix:"}}).keyFromQuery(queryCD(false)))
	require.Equal(t, "example.com.:IN:A::false:192.0.2.0/24", b.keyFromQuery(queryECS(24)))
}

func TestDecodeInvalidData(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"too short", []byte{0x01, 0x00}},
		{"wrong version", []byte{0x99, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
		{"invalid DNS", []byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decodeCacheAnswer(tt.data)
			require.Error(t, err)
		})
	}
}

func BenchmarkEncodeCacheRecord(b *testing.B) {
	msg := new(dns.Msg)
	msg.SetQuestion("bench.example.com.", dns.TypeA)
	msg.Response = true
	for i := range 4 {
		rr, err := dns.NewRR(fmt.Sprintf("bench.example.com. 300 IN A 192.0.2.%d", i+1))
		require.NoError(b, err)
		msg.Answer = append(msg.Answer, rr)
	}

	item := &cacheAnswer{
		Timestamp:        time.Now(),
		PrefetchEligible: true,
		Msg:              msg,
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := newCacheBlob(lruKey{}, item); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkKeyFromQuery(b *testing.B) {
	backend := &redisBackend{opt: RedisBackendOptions{KeyPrefix: "routedns:"}}
	q := new(dns.Msg)
	q.SetQuestion("bench.example.com.", dns.TypeA)
	q.SetEdns0(4096, true)

	b.ReportAllocs()
	for b.Loop() {
		_ = backend.keyFromQuery(q)
	}
}

// Records in the previous format are still read, there could be a version 1
// writer running somewhere.
func TestRedisReadsVersion1Records(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("legacy.example.", dns.TypeA)
	msg.Response = true

	encoded := encodeVersion1(t, &cacheAnswer{
		Timestamp:        time.Unix(1234567890, 0),
		PrefetchEligible: true,
		Msg:              msg,
	})
	require.Equal(t, byte(binaryFormatVersion), encoded[0])

	decoded, err := decodeRecord(encoded)
	require.NoError(t, err)
	require.True(t, decoded.PrefetchEligible)
	require.Equal(t, "legacy.example.", decoded.Msg.Question[0].Name)
}

// encodeVersion1 writes the format this backend used before it shared a layout
// with the memory backend. The production encoder is gone, so the compatibility
// path needs a fixture of its own; this goes when reading version 1 does.
func encodeVersion1(t testing.TB, item *cacheAnswer) []byte {
	t.Helper()
	wire, err := item.Msg.Pack()
	require.NoError(t, err)
	record := make([]byte, headerSize+len(wire))
	record[0] = binaryFormatVersion
	if item.PrefetchEligible {
		record[1] = flagPrefetchBit
	}
	binary.BigEndian.PutUint64(record[2:10], uint64(item.Timestamp.Unix()))
	copy(record[headerSize:], wire)
	return record
}

func TestDecodeRecordRejectsUnknownVersion(t *testing.T) {
	_, err := decodeRecord(nil)
	require.Error(t, err, "an empty record has no version to dispatch on")

	_, err = decodeRecord([]byte{0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported cache record version")
}

// Both backends decode a stored entry differently but have to age it the same
// way. The response carries an OPT record, which has no TTL and so must be
// left out of the ageing: counting it would age out every EDNS0 response the
// moment it was cached.
func TestBackendsAgeIdentically(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	answer := new(dns.Msg)
	answer.SetReply(q)
	for _, rr := range []string{
		"example.com. 300 IN A 192.0.2.1",
		"example.com. 600 IN NS ns1.example.com.",
	} {
		parsed, err := dns.NewRR(rr)
		require.NoError(t, err)
		answer.Answer = append(answer.Answer, parsed)
	}
	answer.SetEdns0(4096, false)

	stored := time.Now().Add(-90 * time.Second)
	item := &cacheAnswer{Msg: answer, Timestamp: stored, Expiry: stored.Add(time.Hour)}

	mem := NewMemoryBackend(MemoryBackendOptions{GCPeriod: time.Hour})
	defer mem.Close()
	mem.Store(q, item)
	fromMemory, _, ok := mem.Lookup(q)
	require.True(t, ok, "an answer carrying an OPT record must still be served")
	require.Equal(t, uint32(210), fromMemory.Answer[0].Header().Ttl)
	require.NotNil(t, fromMemory.IsEdns0(), "the OPT record must survive")

	backend, _ := newFakeRedis(t, RedisBackendOptions{SyncSet: true})
	backend.Store(q, item)
	fromRedis, _, ok := backend.Lookup(q)
	require.True(t, ok)

	for i, rr := range fromMemory.Answer {
		require.Equal(t, rr.Header().Ttl, fromRedis.Answer[i].Header().Ttl)
	}
}

// Records in a shared database could be written by something else.
func FuzzDecodeRecord(f *testing.F) {
	q, item := redisTestItem(f, "example.com.")
	b, err := newCacheBlob(lruKeyFromQuery(q), item)
	require.NoError(f, err)
	f.Add([]byte(b))
	f.Add(encodeVersion1(f, item))

	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := decodeRecord(b)
		if err != nil {
			return
		}
		ageCachedAnswer(a.Msg, q, 10)
	})
}
