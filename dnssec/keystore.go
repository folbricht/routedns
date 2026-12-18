package dnssec

import (
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Maximum number of zones to keep keys for
const maxKeystoreZones = 2048

// keystore caches the validated keys of zones.
type keystore struct {
	zones map[string]keystoreEntry
	mu    sync.RWMutex
	now   func() time.Time
}

type keystoreEntry struct {
	expiresAt time.Time
	keys      []*dns.DNSKEY
}

func newKeystore(now func() time.Time) *keystore {
	return &keystore{
		zones: make(map[string]keystoreEntry),
		now:   now,
	}
}

func (s *keystore) addDNSKEY(zone string, keys []*dns.DNSKEY, ttl uint32) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.zones) >= maxKeystoreZones {
		s.evict(now)
	}
	s.zones[zone] = keystoreEntry{
		expiresAt: now.Add(time.Duration(ttl) * time.Second),
		keys:      keys,
	}
}

// evict removes all expired entries, or a random one if there are none.
func (s *keystore) evict(now time.Time) {
	var victim string
	before := len(s.zones)
	for zone, entry := range s.zones {
		if now.After(entry.expiresAt) {
			delete(s.zones, zone)
		}
		victim = zone
	}
	if len(s.zones) == before {
		delete(s.zones, victim)
	}
}

func (s *keystore) getDNSKEY(zone string) []*dns.DNSKEY {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.zones[zone]
	if !ok || s.now().After(entry.expiresAt) {
		return nil
	}
	return entry.keys
}

// ttl returns how much longer the keys of a zone are cached, in seconds.
func (s *keystore) ttl(zone string) uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return uint32(max(0, s.zones[zone].expiresAt.Sub(s.now())/time.Second))
}
