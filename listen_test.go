package rdns

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// Clients can't use Multipath TCP, it would let them change their address.
func TestListenMultipathTCP(t *testing.T) {
	ln, err := ListenInNetNS(t.Context(), nil, "tcp", "127.0.0.1:0", SocketOptions{})
	require.NoError(t, err)
	defer ln.Close()

	var d net.Dialer
	d.SetMultipathTCP(true)
	conn, err := d.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	accepted, err := ln.Accept()
	require.NoError(t, err)
	defer accepted.Close()

	multipath, err := accepted.(*net.TCPConn).MultipathTCP()
	require.NoError(t, err)
	require.False(t, multipath)
}
