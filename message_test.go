package rdns

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestSetUDPSize(t *testing.T) {
	tests := map[string]struct {
		before   uint16 // Size in the query, 0 if it doesn't have EDNS0
		size     uint16
		expected uint16
	}{
		"added":                  {0, 1232, 1232},
		"replaced":               {512, 1232, 1232},
		"disabled":               {512, 0, 512},
		"disabled without EDNS0": {0, 0, 0},
		"added above limit":      {0, 8192, 4096},
		"replaced above limit":   {512, 8192, 4096},
		"query above limit":      {8192, 0, 4096},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			q := new(dns.Msg)
			q.SetQuestion("example.com.", dns.TypeA)
			if test.before > 0 {
				q.SetEdns0(test.before, false)
			}
			setUDPSize(q, test.size, 4096)
			if test.expected == 0 {
				require.Empty(t, q.Extra)
				return
			}
			require.Len(t, q.Extra, 1)
			require.Equal(t, test.expected, q.IsEdns0().UDPSize())
		})
	}
}

func TestValidateResponseQuestion(t *testing.T) {
	query := func(name string, qtype uint16) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(name, qtype)
		return q
	}

	tests := []struct {
		name    string
		q, a    *dns.Msg
		wantErr bool
	}{
		{
			name: "matching question",
			q:    query("example.com.", dns.TypeA),
			a:    query("example.com.", dns.TypeA),
		},
		{
			name: "name case does not matter",
			q:    query("ExAmPlE.CoM.", dns.TypeA),
			a:    query("example.com.", dns.TypeA),
		},
		{
			name:    "name mismatch",
			q:       query("victim.example.", dns.TypeA),
			a:       query("attacker.example.", dns.TypeA),
			wantErr: true,
		},
		{
			name:    "type mismatch",
			q:       query("example.com.", dns.TypeA),
			a:       query("example.com.", dns.TypeAAAA),
			wantErr: true,
		},
		{
			name: "class mismatch",
			q:    query("example.com.", dns.TypeA),
			a: func() *dns.Msg {
				a := query("example.com.", dns.TypeA)
				a.Question[0].Qclass = dns.ClassCHAOS
				return a
			}(),
			wantErr: true,
		},
		{
			name:    "empty question in response",
			q:       query("example.com.", dns.TypeA),
			a:       new(dns.Msg),
			wantErr: true,
		},
		{
			// A query without a question can't be validated against.
			name: "empty question in query",
			q:    new(dns.Msg),
			a:    query("example.com.", dns.TypeA),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateResponseQuestion(test.q, test.a)
			if test.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

// repeatRecord returns a compressed message with count records, all the same.
func repeatRecord(t *testing.T, name string, qtype uint16, rdata string, count int) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.Compress = true
	rr, err := dns.NewRR(name + " 60 IN " + dns.Type(qtype).String() + " " + rdata)
	require.NoError(t, err)
	for range count {
		m.Answer = append(m.Answer, rr)
	}
	b, err := m.Pack()
	require.NoError(t, err)
	return b
}

func TestUnpackMsg(t *testing.T) {
	long := strings.Repeat(strings.Repeat("a", 61)+".", 4)

	for _, test := range []struct {
		name     string
		msg      []byte
		query    bool
		response bool
	}{
		{"small", repeatRecord(t, long, dns.TypeA, "192.0.2.1", 200), true, true},
		{"4000 addresses", repeatRecord(t, "www.example.com.", dns.TypeA, "192.0.2.1", 4000), false, true},
		{"long names", repeatRecord(t, long, dns.TypeA, "192.0.2.1", 4000), false, false},
		{"long names in data", repeatRecord(t, long, dns.TypePTR, long, 1000), false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			for limit, ok := range map[int]bool{maxQuerySize: test.query, maxResponseSize: test.response} {
				m, err := unpackMsg(test.msg, limit)
				if !ok {
					require.Equal(t, errMsgTooLarge, err)
					continue
				}
				require.NoError(t, err)
				want := new(dns.Msg)
				require.NoError(t, want.Unpack(test.msg))
				require.Equal(t, want, m)
			}
		})
	}

	// Multiple questions
	b := append(make([]byte, 12), bytes.Repeat([]byte{0, 0, 1, 0, 1}, 1000)...)
	binary.BigEndian.PutUint16(b[4:], 1000)
	_, err := unpackMsg(b, maxResponseSize)
	require.Equal(t, errMsgTooLarge, err)

	// Invalid records
	b = repeatRecord(t, "example.com.", dns.TypeA, "192.0.2.1", 1000)
	_, err = unpackMsg(b[:len(b)-1], maxResponseSize)
	require.Error(t, err)
	require.NotEqual(t, errMsgTooLarge, err)
}
