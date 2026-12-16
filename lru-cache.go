package rdns

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/maphash"
	"io"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// lruCache holds cached DNS responses in a doubly-linked list ordered by
// recency, indexed by a 64-bit hash of the cache key.
//
// Indexing by hash rather than by lruKey directly keeps the 48-byte key out
// of every map slot, which matters because the item already holds the key.
// A lookup compares the full key, so a hash collision can only ever cause a
// cache miss. Two distinct keys colliding on 64 bits is rare enough that the
// loser is dropped rather than chained; the seed is random per instance, so
// a client cannot craft names that collide on purpose.
type lruCache struct {
	maxItems   int
	items      map[uint64]*cacheItem
	head, tail *cacheItem
	seed       maphash.Seed
}

// cacheItem is one entry in the queue, holding the stored form of a response.
type cacheItem struct {
	prev, next *cacheItem
	hash       uint64 // key hash, kept so eviction doesn't have to decode the blob
	blob       cacheBlob
}

type lruKey struct {
	Question dns.Question
	Net      string // ECS address, and a hash of other EDNS0 options
	Do       bool
	CD       bool  // RFC 4035 §4.7 / RFC 6840 §5.9: CD=1 responses are unvalidated and must not be served to CD=0 clients
	ECSMask  uint8 // ECS source prefix length; responses with differing scope must not collide

	// Query without RD. Resolvers refuse those or respond with just what they have already, which
	// must not be served to clients that asked for recursion. Keys of regular queries don't have
	// it, so it doesn't affect records in existing cache files.
	NoRD bool `json:",omitempty"`
}

type cacheAnswer struct {
	Timestamp        time.Time // Time the record was cached. Needed to adjust TTL
	Expiry           time.Time // Time the record expires and should be removed
	PrefetchEligible bool      // The cache can prefetch this record
	Msg              *dns.Msg
}

// How a cacheItem is written to, and read from, the cache file
// (MemoryBackendOptions.Filename). It mirrors cacheItem/cacheAnswer with the
// message in wire format, which is what makes the record marshalable.
//
// The cache types deliberately don't carry a MarshalJSON method of their own.
// One would have to build its output with json.Marshal, which the encoder then
// re-parses to compact it, encoding every record twice.
type cacheItemJSON struct {
	Key    lruKey
	Answer cacheAnswerJSON
}

type cacheAnswerJSON struct {
	Timestamp        time.Time
	Expiry           time.Time
	PrefetchEligible bool
	Msg              []byte
}

// Builds the on-disk form of an item. The stored blob already holds the
// message in wire format, so the record borrows those bytes rather than
// packing again.
func newCacheItemJSON(item *cacheItem) cacheItemJSON {
	return cacheItemJSON{
		Key: item.blob.key(),
		Answer: cacheAnswerJSON{
			Timestamp:        nanoTime(item.blob.timestamp()),
			Expiry:           nanoTime(item.blob.expiry()),
			PrefetchEligible: item.blob.prefetchEligible(),
			Msg:              item.blob.message(),
		},
	}
}

// Conversions between the time.Time a cacheAnswer carries and the unix
// nanoseconds an item holds. The zero time maps to zero, which UnixNano
// cannot represent, and back again; times are written out in UTC so a cache
// file doesn't depend on the timezone of the host that wrote it.
func unixNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func nanoTime(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// Builds the stored form of a record read from the cache file, returning false
// for one that can't be used, which includes records written by a version that
// stored different fields.
//
// The file already holds the message in wire format, so it goes into the blob
// as-is rather than being unpacked and packed again. It is still unpacked once
// to validate it, so a record that can't be decoded is kept out of the cache
// rather than taking up an entry until the lookup that finds it evicts it.
func (r cacheItemJSON) toCacheBlob() (cacheBlob, bool) {
	if r.Key.Question.Name == "" || len(r.Answer.Msg) == 0 {
		return nil, false
	}
	if err := new(dns.Msg).Unpack(r.Answer.Msg); err != nil {
		return nil, false
	}
	blob, err := newCacheBlobFromWire(r.Key, &cacheAnswer{
		Timestamp:        r.Answer.Timestamp,
		Expiry:           r.Answer.Expiry,
		PrefetchEligible: r.Answer.PrefetchEligible,
	}, r.Answer.Msg)
	if err != nil {
		return nil, false
	}
	return blob, true
}

func newLRUCache(capacity int) *lruCache {
	head := new(cacheItem)
	tail := new(cacheItem)
	head.next = tail
	tail.prev = head

	return &lruCache{
		maxItems: capacity,
		items:    make(map[uint64]*cacheItem),
		head:     head,
		tail:     tail,
		seed:     maphash.MakeSeed(),
	}
}

func (c *lruCache) addKey(key lruKey, blob cacheBlob) {
	h := c.hash(key)
	if item := c.touch(h, key); item != nil {
		// Already at the top of the list, so only the blob changes. The old
		// one is left for the collector; a reader may still be decoding it.
		item.blob = blob
		return
	}
	c.insert(&cacheItem{hash: h, blob: blob})
}

// Link a new item into the index and the top of the linked list.
func (c *lruCache) insert(item *cacheItem) {
	if existing := c.items[item.hash]; existing != nil {
		c.unlink(existing)
	}
	c.items[item.hash] = item

	item.next = c.head.next
	item.prev = c.head
	c.head.next.prev = item
	c.head.next = item

	c.resize()
}

// Unlink an item from both the index and the linked list.
func (c *lruCache) unlink(item *cacheItem) {
	item.prev.next = item.next
	item.next.prev = item.prev
	delete(c.items, item.hash)
}

func (c *lruCache) hash(key lruKey) uint64 {
	return maphash.Comparable(c.seed, key)
}

// Find an item by key without changing its position in the queue. The hash is
// passed in so a caller that needs it again, like addKey, computes it once.
func (c *lruCache) find(h uint64, key lruKey) *cacheItem {
	item := c.items[h]
	if item == nil || !item.blob.matchesKey(key) {
		return nil
	}
	return item
}

// Loads a cache item and puts it to the top of the queue (most recent).
func (c *lruCache) touch(h uint64, key lruKey) *cacheItem {
	item := c.find(h, key)
	if item == nil {
		return nil
	}
	// move the item to the top of the linked list
	item.prev.next = item.next
	item.next.prev = item.prev
	item.next = c.head.next
	item.prev = c.head
	c.head.next.prev = item
	c.head.next = item
	return item
}

func (c *lruCache) delete(q *dns.Msg) {
	key := lruKeyFromQuery(q)
	item := c.find(c.hash(key), key)
	if item == nil {
		return
	}
	c.unlink(item)
}

func (c *lruCache) get(query *dns.Msg) *cacheItem {
	key := lruKeyFromQuery(query)
	return c.touch(c.hash(key), key)
}

// Shrink the cache down to the maximum number of items.
func (c *lruCache) resize() {
	if c.maxItems <= 0 { // no size limit
		return
	}
	for len(c.items) > c.maxItems {
		c.unlink(c.tail.prev)
	}
}

// Clear the cache.
func (c *lruCache) reset() {
	head := new(cacheItem)
	tail := new(cacheItem)
	head.next = tail
	tail.prev = head

	c.head = head
	c.tail = tail
	c.items = make(map[uint64]*cacheItem)
}

// Iterate over the cached items and call the provided function. If it
// returns true, the item is deleted from the cache.
func (c *lruCache) deleteFunc(f func(*cacheItem) bool) {
	item := c.head.next
	for item != c.tail {
		next := item.next
		if f(item) {
			c.unlink(item)
		}
		item = next
	}
}

func (c *lruCache) size() int {
	return len(c.items)
}

func (c *lruCache) serialize(w io.Writer) error {
	enc := json.NewEncoder(w)
	for item := c.tail.prev; item != c.head; item = item.prev {
		if err := enc.Encode(newCacheItemJSON(item)); err != nil {
			return err
		}
	}
	return nil
}

func (c *lruCache) deserialize(r io.Reader) error {
	dec := json.NewDecoder(r)
	for dec.More() {
		var record cacheItemJSON
		if err := dec.Decode(&record); err != nil {
			return err
		}
		// Skip bad (or incompatible) records
		blob, ok := record.toCacheBlob()
		if !ok {
			continue
		}
		c.addKey(record.Key, blob)
	}
	return nil
}

// string renders the key as the caches that take a string key need it. The
// fixed width parts go first and the two that vary in length last, the
// variable one of them length prefixed, so that no two keys that differ can
// write the same bytes.
func (k lruKey) string() string {
	var fixed [8]byte
	binary.BigEndian.PutUint16(fixed[0:2], k.Question.Qtype)
	binary.BigEndian.PutUint16(fixed[2:4], k.Question.Qclass)
	fixed[4] = k.ECSMask
	if k.Do {
		fixed[5] |= 1
	}
	if k.CD {
		fixed[5] |= 2
	}
	if k.NoRD {
		fixed[5] |= 4
	}
	binary.BigEndian.PutUint16(fixed[6:8], uint16(len(k.Net)))

	var b strings.Builder
	b.Grow(len(fixed) + len(k.Net) + len(k.Question.Name))
	b.Write(fixed[:])
	b.WriteString(k.Net)
	b.WriteString(k.Question.Name)
	return b.String()
}

func lruKeyFromQuery(q *dns.Msg) lruKey {
	question := q.Question[0]
	// disregard case of the question name when storing
	question.Name = strings.ToLower(question.Name)
	key := lruKey{Question: question, CD: q.CheckingDisabled, NoRD: !q.RecursionDesired}

	edns0 := q.IsEdns0()
	if edns0 != nil {
		key.Do = edns0.Do()
		key.Net, key.ECSMask = optionsKey(edns0)
	}
	return key
}

// optionsKey returns what the EDNS0 options add to a cache key, since the response can
// depend on them. That's the address and mask of the client subnet. Other options follow
// the address as a hash, and so do subnets that aren't the first or that could be mistaken
// for another one. Options that only concern the connection to the client are ignored.
func optionsKey(edns0 *dns.OPT) (subnet string, mask uint8) {
	var options []dns.EDNS0
	for _, opt := range edns0.Option {
		switch opt := opt.(type) {
		case *dns.EDNS0_COOKIE, *dns.EDNS0_PADDING, *dns.EDNS0_TCP_KEEPALIVE:
			continue
		case *dns.EDNS0_SUBNET:
			is4 := opt.Address.To4() != nil
			if subnet == "" && opt.SourceScope == 0 && (opt.Family == 1 && is4 || opt.Family == 2 && !is4) {
				subnet, mask = opt.Address.String(), opt.SourceNetmask
				continue
			}
		}
		options = append(options, opt)
	}
	if len(options) == 0 {
		return subnet, mask
	}
	other := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}, Option: options}
	wire := make([]byte, dns.Len(other))
	if _, err := dns.PackRR(other, wire, 0, nil, false); err != nil {
		wire = []byte(other.String()) // can't be sent upstream, but there could still be a response
	}
	hash := sha256.Sum256(wire)
	return subnet + ";" + hex.EncodeToString(hash[:]), mask
}
