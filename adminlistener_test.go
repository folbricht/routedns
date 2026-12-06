package rdns

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestAdminListenerStopBeforeStart verifies Stop() is a no-op rather than a
// nil-panic when called before Start() has assigned the server, mirroring the
// netns supervisor stopping a listener whose namespace flapped before it bound.
func TestAdminListenerStopBeforeStart(t *testing.T) {
	tlsServerConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)

	for _, transport := range []string{"tcp", "quic"} {
		t.Run(transport, func(t *testing.T) {
			s, err := NewAdminListener("test-admin", "127.0.0.1:0", AdminListenerOptions{TLSConfig: tlsServerConfig, Transport: transport})
			require.NoError(t, err)
			require.NotPanics(t, func() {
				require.NoError(t, s.Stop())
			})
		})
	}
}

func TestAdminListenerAllowedNet(t *testing.T) {
	_, v4, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)
	_, v6, err := net.ParseCIDR("fe80::/10")
	require.NoError(t, err)
	restricted := []*net.IPNet{v4, v6}

	tests := []struct {
		allowedNet []*net.IPNet
		client     string
		status     int
	}{
		{nil, "192.0.2.1:1234", http.StatusOK},
		{restricted, "10.1.2.3:1234", http.StatusOK},
		{restricted, "[::ffff:10.1.2.3]:1234", http.StatusOK},
		{restricted, "[fe80::1%eth0]:1234", http.StatusOK},
		{restricted, "192.0.2.1:1234", http.StatusForbidden},
		{restricted, "[2001:db8::1]:1234", http.StatusForbidden},
		{restricted, "", http.StatusForbidden},
	}
	for _, test := range tests {
		s, err := NewAdminListener("test-admin", "127.0.0.1:0", AdminListenerOptions{ListenOptions: ListenOptions{AllowedNet: test.allowedNet}})
		require.NoError(t, err)

		r := httptest.NewRequest(http.MethodGet, "/routedns/vars", nil)
		r.RemoteAddr = test.client
		r.Header.Set("X-Forwarded-For", "10.1.2.3")
		w := httptest.NewRecorder()
		s.handler.ServeHTTP(w, r)
		require.Equal(t, test.status, w.Code, test.client)
	}
}
