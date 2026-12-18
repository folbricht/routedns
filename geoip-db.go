package rdns

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/oschwald/maxminddb-golang"
)

// GeoIPDB holds blocklist rules based on location. When an IP is queried,
// its location is looked up in a database and the result is compared to the
// blocklist rules.
type GeoIPDB struct {
	name      string
	loader    BlocklistLoader
	geoDB     *maxminddb.Reader
	geoDBFile string
	db        map[uint64]struct{}
}

var _ IPBlocklistDB = &GeoIPDB{}

// NewGeoIPDB returns a new instance of a matcher for a location rules.
func NewGeoIPDB(name string, loader BlocklistLoader, geoDBFile string) (*GeoIPDB, error) {
	if geoDBFile == "" {
		geoDBFile = "/usr/share/GeoIP/GeoLite2-City.mmdb"
	}
	geoDB, err := maxminddb.Open(geoDBFile)
	if err != nil {
		return nil, fmt.Errorf("failed to open geo location database file: %w", err)
	}

	db := make(map[uint64]struct{})
	// The map file is open from here on, so every way out of this function
	// has to close it.
	err = loader.Load(func() { db = make(map[uint64]struct{}) }, func(r string) error {
		r = strings.TrimSpace(r)
		if strings.HasPrefix(r, "#") || r == "" {
			return nil
		}
		r = strings.Split(r, "#")[0] // possible comment at the end of the line
		r = strings.TrimSpace(r)
		value, err := strconv.ParseUint(r, 10, 64) // GeoNames ID
		if err != nil {
			return fmt.Errorf("unable to parse geoname id in rule '%s': %w", r, err)
		}
		db[value] = struct{}{}
		return nil
	})
	if err != nil {
		geoDB.Close()
		return nil, err
	}
	return &GeoIPDB{
		name:      name,
		geoDB:     geoDB,
		geoDBFile: geoDBFile,
		db:        db,
		loader:    loader,
	}, nil
}

func (m *GeoIPDB) Reload() (IPBlocklistDB, error) {
	db, err := NewGeoIPDB(m.name, m.loader, m.geoDBFile)
	if err != nil {
		// The rules already loaded stand. They are immutable and shared, but
		// the map file is opened again for a handle of its own to close.
		geoDB, oerr := maxminddb.Open(m.geoDBFile)
		if oerr != nil {
			return nil, errors.Join(err, fmt.Errorf("failed to open geo location database file: %w", oerr))
		}
		return &GeoIPDB{
			name:      m.name,
			loader:    m.loader,
			geoDB:     geoDB,
			geoDBFile: m.geoDBFile,
			db:        m.db,
		}, err
	}
	return db, err
}

func (m *GeoIPDB) Match(ip net.IP) (*BlocklistMatch, bool) {
	var record struct {
		Continent struct {
			GeoNameID uint64 `maxminddb:"geoname_id"`
		} `maxminddb:"continent"`
		Country struct {
			GeoNameID uint64 `maxminddb:"geoname_id"`
		} `maxminddb:"country"`
		City struct {
			GeoNameID uint64 `maxminddb:"geoname_id"`
		} `maxminddb:"city"`
		Subdivisions []struct {
			GeoNameID uint64 `maxminddb:"geoname_id"`
		} `maxminddb:"subdivisions"`
	}

	if err := m.geoDB.Lookup(embeddedIP4(ip), &record); err != nil {
		Log.Error("failed to lookup ip in geo location database",
			"ip", ip, "error", err)
		return nil, false
	}

	// Try to find the continent, country, or city GeoName ID in the blocklist
	ids := []uint64{record.Continent.GeoNameID, record.Country.GeoNameID, record.City.GeoNameID}
	for _, sd := range record.Subdivisions {
		ids = append(ids, sd.GeoNameID)
	}
	for _, id := range ids {
		if _, ok := m.db[id]; ok {
			return &BlocklistMatch{
				List: m.name,
				Rule: fmt.Sprintf("%d", id),
			}, true
		}
	}
	return nil, false
}

func (m *GeoIPDB) Close() error {
	return m.geoDB.Close()
}

func (m *GeoIPDB) String() string {
	return "GeoIP-blocklist"
}

var nat64Prefix = net.IPNet{IP: net.ParseIP("64:ff9b::"), Mask: net.CIDRMask(96, 128)}

// embeddedIP4 returns the IPv4 address in an address with the well-known NAT64
// prefix (RFC 6052). The databases only have the location and ASN of that one.
// Other addresses are returned as they are.
func embeddedIP4(ip net.IP) net.IP {
	if nat64Prefix.Contains(ip) {
		return ip[12:]
	}
	return ip
}
