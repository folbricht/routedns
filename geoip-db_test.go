package rdns

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGeoIPDB(t *testing.T) {
	place := func(id int) map[string]any { return map[string]any{"geoname_id": id} }
	geoDBFile := filepath.Join(t.TempDir(), "city.mmdb")
	writeMMDB(t, geoDBFile, map[string]any{
		"192.0.2.0/24": map[string]any{
			"continent":    place(1),
			"country":      place(2),
			"subdivisions": []any{place(3), place(4)},
			"city":         place(5),
		},
		"2001:db8::/32": map[string]any{"continent": place(1), "country": place(6)},
	})

	tests := []struct {
		rule     string
		ip4, ip6 bool
	}{
		{rule: "1", ip4: true, ip6: true},
		{rule: "2", ip4: true},
		{rule: "3", ip4: true},
		{rule: "4", ip4: true},
		{rule: "5", ip4: true},
		{rule: "6", ip6: true},
		{rule: "7"},
	}
	for _, test := range tests {
		db, err := NewGeoIPDB("testlist", NewStaticLoader([]string{"# comment", "", test.rule + " # comment"}), geoDBFile)
		require.NoError(t, err)
		requireIPMatch(t, db, "192.0.2.1", test.rule, test.ip4)
		requireIPMatch(t, db, "::ffff:192.0.2.1", test.rule, test.ip4)
		requireIPMatch(t, db, "64:ff9b::192.0.2.1", test.rule, test.ip4)
		requireIPMatch(t, db, "2001:db8::1", test.rule, test.ip6)
		requireIPMatch(t, db, "198.51.100.1", test.rule, false) // Not in the database
		requireIPMatch(t, db, "", test.rule, false)
		require.NoError(t, db.Close())
	}
}

func TestASNDB(t *testing.T) {
	geoDBFile := filepath.Join(t.TempDir(), "asn.mmdb")
	writeMMDB(t, geoDBFile, map[string]any{
		"192.0.2.0/24": map[string]any{
			"autonomous_system_number":       64496,
			"autonomous_system_organization": "Example",
		},
		"2001:db8::/32": map[string]any{"autonomous_system_number": 65551},
	})
	db, err := NewASNDB("testlist", NewStaticLoader([]string{"# comment", "", "64496 # comment", "64497"}), geoDBFile)
	require.NoError(t, err)
	defer db.Close()
	requireIPMatch(t, db, "192.0.2.1", "64496", true)
	requireIPMatch(t, db, "64:ff9b::192.0.2.1", "64496", true)
	requireIPMatch(t, db, "2001:db8::1", "", false)
	requireIPMatch(t, db, "198.51.100.1", "", false) // Not in the database

	db, err = NewASNDB("testlist", NewStaticLoader([]string{"65551"}), geoDBFile)
	require.NoError(t, err)
	defer db.Close()
	requireIPMatch(t, db, "192.0.2.1", "", false)
	requireIPMatch(t, db, "2001:db8::1", "65551", true)
}

// The GeoIP and ASN databases load the same kind of files, just with different records.
func TestGeoDBLoad(t *testing.T) {
	tests := map[string]struct {
		open   func(loader BlocklistLoader, geoDBFile string) (IPBlocklistDB, error)
		record func(id int) map[string]any
	}{
		"location": {
			open: func(loader BlocklistLoader, geoDBFile string) (IPBlocklistDB, error) {
				return NewGeoIPDB("testlist", loader, geoDBFile)
			},
			record: func(id int) map[string]any {
				return map[string]any{"country": map[string]any{"geoname_id": id}}
			},
		},
		"asn": {
			open: func(loader BlocklistLoader, geoDBFile string) (IPBlocklistDB, error) {
				return NewASNDB("testlist", loader, geoDBFile)
			},
			record: func(id int) map[string]any {
				return map[string]any{"autonomous_system_number": id}
			},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			geoDBFile := filepath.Join(dir, "geo.mmdb")
			rulesFile := filepath.Join(dir, "rules.txt")
			loader := NewFileLoader(rulesFile, FileLoaderOptions{})
			writeRules := func(rules string) {
				require.NoError(t, os.WriteFile(rulesFile, []byte(rules), 0644))
			}
			writeMMDB(t, geoDBFile, map[string]any{"192.0.2.0/24": test.record(1), "198.51.100.0/24": test.record(2)})

			// Files that can't be loaded
			writeRules("not-a-number")
			_, err := test.open(loader, geoDBFile)
			require.Error(t, err)
			writeRules("1")
			_, err = test.open(loader, filepath.Join(dir, "missing.mmdb"))
			require.Error(t, err)
			_, err = test.open(loader, rulesFile) // Not a database
			require.Error(t, err)

			db, err := test.open(loader, geoDBFile)
			require.NoError(t, err)
			requireIPMatch(t, db, "192.0.2.1", "1", true)
			requireIPMatch(t, db, "198.51.100.1", "", false)

			// Replaces the database with a new one, and closes the previous one like a refresh does
			reload := func(fails bool) {
				t.Helper()
				reloaded, err := db.Reload()
				require.Equal(t, fails, err != nil, "%v", err)
				require.NotNil(t, reloaded)
				require.NoError(t, db.Close())
				db = reloaded
			}

			// New rules
			writeRules("2")
			reload(false)
			requireIPMatch(t, db, "192.0.2.1", "", false)
			requireIPMatch(t, db, "198.51.100.1", "2", true)

			// New locations
			writeMMDB(t, geoDBFile, map[string]any{"192.0.2.0/24": test.record(2)})
			reload(false)
			requireIPMatch(t, db, "192.0.2.1", "2", true)
			requireIPMatch(t, db, "198.51.100.1", "", false)

			// The rules stay if the new ones can't be loaded
			writeRules("not-a-number")
			reload(true)
			requireIPMatch(t, db, "192.0.2.1", "2", true)

			// Without locations there's nothing to replace it with
			require.NoError(t, os.Remove(geoDBFile))
			reloaded, err := db.Reload()
			require.Error(t, err)
			require.Nil(t, reloaded)
			requireIPMatch(t, db, "192.0.2.1", "2", true)
			require.NoError(t, db.Close())
		})
	}
}

func requireIPMatch(t *testing.T, db IPBlocklistDB, ip, rule string, matches bool) {
	t.Helper()
	match, ok := db.Match(net.ParseIP(ip))
	require.Equal(t, matches, ok, "ip %q, rule %q", ip, rule)
	if !matches {
		require.Nil(t, match)
		return
	}
	require.Equal(t, &BlocklistMatch{List: "testlist", Rule: rule}, match)
}

// Writes a database in MaxMind DB format with a record for each of the networks, which can't
// overlap. See https://maxmind.github.io/MaxMind-DB/
func writeMMDB(t *testing.T, filename string, networks map[string]any) {
	t.Helper()

	// Each node in the tree has a value for a 0 and one for a 1 in the address. It's the index
	// of the next node, 0 if there's no record, or the negative position of the record after
	// the tree.
	const separator = 16
	tree := make([][2]int, 1)
	var records []byte
	for network, record := range networks {
		prefix := netip.MustParsePrefix(network)
		addr, bits := prefix.Addr().As16(), prefix.Bits()
		if prefix.Addr().Is4() { // Stored as ::a.b.c.d
			addr[10], addr[11] = 0, 0
			bits += 96
		}
		node := 0
		for i := range bits {
			bit := addr[i/8] >> (7 - i%8) & 1
			if i == bits-1 {
				tree[node][bit] = -(separator + len(records))
				break
			}
			if tree[node][bit] == 0 {
				tree = append(tree, [2]int{})
				tree[node][bit] = len(tree) - 1
			}
			node = tree[node][bit]
		}
		records = appendMMDB(t, records, record)
	}

	var b []byte
	for _, node := range tree {
		for _, value := range node {
			if value <= 0 {
				value = len(tree) - value
			}
			b = binary.BigEndian.AppendUint32(b, uint32(value))
		}
	}
	b = append(b, make([]byte, separator)...)
	b = append(b, records...)
	b = append(b, "\xab\xcd\xefMaxMind.com"...)
	b = appendMMDB(t, b, map[string]any{
		"binary_format_major_version": 2,
		"ip_version":                  6,
		"node_count":                  len(tree),
		"record_size":                 32,
	})

	// The file could be in use, so it can't be written to
	require.NoError(t, os.WriteFile(filename+".new", b, 0644))
	require.NoError(t, os.Rename(filename+".new", filename))
}

// Encodes a value in MaxMind DB format.
func appendMMDB(t *testing.T, b []byte, value any) []byte {
	t.Helper()
	switch value := value.(type) {
	case string:
		if len(value) < 29 {
			b = append(b, 2<<5|byte(len(value)))
		} else {
			b = append(b, 2<<5|29, byte(len(value)-29))
		}
		return append(b, value...)
	case int:
		return binary.BigEndian.AppendUint32(append(b, 6<<5|4), uint32(value))
	case map[string]any:
		b = append(b, 7<<5|byte(len(value)))
		for k, v := range value {
			b = appendMMDB(t, appendMMDB(t, b, k), v)
		}
		return b
	case []any:
		b = append(b, byte(len(value)), 11-7)
		for _, v := range value {
			b = appendMMDB(t, b, v)
		}
		return b
	}
	require.FailNow(t, "unsupported type", "%T", value)
	return nil
}
