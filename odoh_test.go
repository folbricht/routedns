package rdns

import (
	"bytes"
	"slices"
	"testing"

	odoh "github.com/cloudflare/odoh-go"
	"github.com/stretchr/testify/require"
)

var invalidODoHMessages = [][]byte{
	{},
	{1},
	{1, 0, 0},
	{1, 0xff, 0xff},             // Key ID longer than the message
	{1, 0, 0, 0xff, 0xff},       // Encrypted message longer than the message
	{1, 0, 0, 0, 1, 0},          // Query without a key
	{2, 0, 0, 0, 1, 0},          // Response without a nonce
	bytes.Repeat([]byte{1}, 99), // Key ID longer than the message
}

func TestParseODoHConfigs(t *testing.T) {
	kp, err := odoh.CreateDefaultKeyPair()
	require.NoError(t, err)
	supported := kp.Config.Marshal()
	unsupported := []byte{0xff, 1, 0, 2, 0, 0}
	list := func(configs ...[]byte) []byte {
		b := slices.Concat(configs...)
		return slices.Concat([]byte{byte(len(b) >> 8), byte(len(b))}, b)
	}

	valid := map[string][]byte{
		"one":                 list(supported),
		"after unsupported":   list(unsupported, supported),
		"several":             list(supported, supported),
		"data after the list": append(list(supported), 1, 2, 3),
	}
	for name, b := range valid {
		t.Run(name, func(t *testing.T) {
			config, err := parseODoHConfigs(b)
			require.NoError(t, err)
			require.Equal(t, kp.Config, *config)
		})
	}

	invalid := map[string][]byte{
		"empty":             {},
		"short":             {0},
		"no configs":        list(),
		"unsupported":       list(unsupported),
		"truncated header":  list(supported[:3]),
		"truncated config":  list(supported[:20]),
		"truncated list":    list(supported)[:20],
		"after the list":    append(list(unsupported), supported...),
		"length overflow":   append([]byte{0xff, 0xff, 0xff, 1, 0xff, 0xfc}, make([]byte, 1<<16-5)...),
		"key size overflow": append([]byte{0xff, 0xff, 0, 1, 0xff, 0xfb, 0, 32, 0, 1, 0, 1, 0xff, 0xff}, make([]byte, 1<<16)...),
		"invalid length":    list(unsupported, []byte{0, 1, 0xff, 0xff}),
	}
	for name, b := range invalid {
		t.Run(name, func(t *testing.T) {
			_, err := parseODoHConfigs(b)
			require.Error(t, err)
		})
	}
}

// Nothing in a message or config from another system causes a panic or takes forever.
func FuzzODoH(f *testing.F) {
	kp, err := odoh.CreateKeyPairFromSeed(kemID, kdfID, aeadID, make([]byte, defaultSeedLength))
	require.NoError(f, err)
	query, queryContext, err := kp.Config.Contents.EncryptQuery(odoh.CreateObliviousDNSQuery([]byte("query"), 3))
	require.NoError(f, err)
	_, responseContext, err := kp.DecryptQuery(query)
	require.NoError(f, err)
	response, err := responseContext.EncryptResponse(odoh.CreateObliviousDNSResponse([]byte("response"), 3))
	require.NoError(f, err)

	config := kp.Config.Marshal()
	f.Add(append([]byte{0, byte(len(config))}, config...))
	f.Add(query.Marshal())
	f.Add(response.Marshal())
	for _, b := range invalidODoHMessages {
		f.Add(b)
	}

	f.Fuzz(func(t *testing.T, b []byte) {
		if config, err := parseODoHConfigs(b); err == nil {
			_, _, _ = config.Contents.EncryptQuery(odoh.CreateObliviousDNSQuery([]byte("query"), 3))
		}
		msg, err := unmarshalODoHMessage(b)
		if err != nil {
			return
		}
		_, _, _ = decryptODoHQuery(kp, msg)
		_, _ = decryptODoHResponse(queryContext, msg)
	})
}
