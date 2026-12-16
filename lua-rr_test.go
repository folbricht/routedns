//go:build !nolua && (amd64 || arm64 || loong64 || mips64 || mips64le || ppc64 || ppc64le || riscv64 || s390x)

package rdns

import (
	"errors"
	"net"
	"reflect"
	"testing"

	lua "github.com/folbricht/glua"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Every record type the dns library knows has to be describable, so a
// dependency bump that adds a field shape the bindings cannot handle fails
// here. It used to panic while the package loaded instead, which took down
// every process, not only those running a script.
func TestBuildRRDBCoversEveryType(t *testing.T) {
	db, err := buildRRDB()
	require.NoError(t, err)
	require.Len(t, db, len(dns.TypeToRR))
}

// A field the bindings have no accessor for is reported rather than panicked on.
func TestRRFieldsForTypeRejectsUnsupportedField(t *testing.T) {
	type unsupportedRR struct {
		Hdr    dns.RR_Header
		Weight float64
	}

	require.NotPanics(t, func() {
		fields, err := rrFieldsForType(reflect.TypeFor[unsupportedRR](), nil)
		require.Nil(t, fields)
		require.ErrorContains(t, err, "unsupported RR field value type float64")
		require.ErrorContains(t, err, "unsupportedRR")
	})
}

// A database that cannot be built fails the group that asked for it, rather
// than the process. Nothing can make the real one fail today, so the failure
// is injected.
func TestLuaSurfacesRRDBError(t *testing.T) {
	original := loadRRDB
	loadRRDB = func() (rrFieldDB, error) { return nil, errors.New("injected build failure") }
	t.Cleanup(func() { loadRRDB = original })

	_, err := NewLua("test-lua", LuaOptions{Script: `function Resolve(msg, ci) return nil, nil end`})
	require.ErrorContains(t, err, "injected build failure")
}

func TestLuaIPv4Fields(t *testing.T) {
	const ipv6 = "2001:db8::1"
	tests := []struct {
		rr       dns.RR
		field    string
		ipv4Only bool
	}{
		{rr: &dns.A{}, field: "a", ipv4Only: true},
		{rr: &dns.AAAA{}, field: "aaaa"},
		{rr: &dns.L32{}, field: "locator32", ipv4Only: true},
		{rr: &dns.IPSECKEY{GatewayType: dns.IPSECGatewayIPv4}, field: "gatewayaddr", ipv4Only: true},
		{rr: &dns.IPSECKEY{GatewayType: dns.IPSECGatewayIPv6}, field: "gatewayaddr"},
		{rr: &dns.AMTRELAY{GatewayType: dns.AMTRELAYIPv4}, field: "gatewayaddr", ipv4Only: true},
		{rr: &dns.AMTRELAY{GatewayType: dns.AMTRELAYIPv6}, field: "gatewayaddr"},
	}
	db, err := buildRRDB()
	require.NoError(t, err)
	for _, test := range tests {
		require.NoError(t, db.set(test.rr, test.field, lua.String("192.0.2.1")))
		before := dns.Copy(test.rr)
		err := db.set(test.rr, test.field, lua.String(ipv6))
		if !test.ipv4Only {
			require.NoError(t, err)
			continue
		}
		require.Error(t, err)
		require.Equal(t, before, test.rr)
		require.NoError(t, db.set(test.rr, test.field, lua.Value{}))
	}

	// The type can also be changed after setting the address
	for _, rr := range []dns.RR{
		&dns.IPSECKEY{GatewayType: dns.IPSECGatewayIPv6, GatewayAddr: net.ParseIP(ipv6)},
		&dns.AMTRELAY{GatewayType: dns.AMTRELAYIPv6, GatewayAddr: net.ParseIP(ipv6)},
	} {
		require.Error(t, db.set(rr, "gatewaytype", lua.Int(1)))
	}
}
