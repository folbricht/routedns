package rdns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/pion/dtls/v4"
	quic "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

// If there are too many connections, the client with the most loses its oldest.
func TestConnLimiter(t *testing.T) {
	l := newConnLimiter("test-conn-limiter", ListenOptions{MaxConnections: 4})
	closed := make(chan string, 10)
	open := func(name, ip string) func() {
		return l.add(&net.TCPAddr{IP: net.ParseIP(ip)}, func() { closed <- name })
	}

	open("a1", "192.0.2.1")
	open("b1", "2001:db8::1")
	removeB2 := open("b2", "2001:db8:0:ff::1") // Same /56 as b1
	open("b3", "2001:db8::1")
	require.Empty(t, closed)
	open("c1", "192.0.2.2")
	require.Equal(t, "b1", <-closed)
	open("a2", "::ffff:192.0.2.1")
	require.Equal(t, "a1", <-closed) // a and b have two, a1 is the oldest

	// Closed connections make room for new ones
	removeB2()
	removeB2()
	open("d1", "192.0.2.3")
	require.Empty(t, closed)
	require.Equal(t, 4, l.count)

	// All have one, the oldest is closed
	open("e1", "192.0.2.4")
	require.Equal(t, "b3", <-closed)
}

// The limit is used by all protocols that have connections.
func TestListenerMaxConnections(t *testing.T) {
	const limit = 3
	query := []byte{0, 17, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1}
	tlsConfig := &tls.Config{InsecureSkipVerify: true}

	// Return a function that waits for the connection to be closed
	dialStream := func(dial func(addr string) (net.Conn, error)) func(*testing.T, string) func(time.Duration) error {
		return func(t *testing.T, addr string) func(time.Duration) error {
			conn, err := dial(addr)
			require.NoError(t, err)
			t.Cleanup(func() { conn.Close() })
			return func(timeout time.Duration) error {
				_ = conn.SetReadDeadline(time.Now().Add(timeout))
				for {
					if _, err := conn.Read(make([]byte, 1000)); err != nil {
						return err
					}
				}
			}
		}
	}
	dialQUIC := func(protocol string) func(*testing.T, string) func(time.Duration) error {
		return func(t *testing.T, addr string) func(time.Duration) error {
			config := tlsConfig.Clone()
			config.NextProtos = []string{protocol}
			conn, err := quic.DialAddr(t.Context(), addr, config, nil)
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
			return func(timeout time.Duration) error {
				select {
				case <-conn.Context().Done():
					return errors.New("closed")
				case <-time.After(timeout):
					return os.ErrDeadlineExceeded
				}
			}
		}
	}
	tlsDial := func(addr string) (net.Conn, error) { return tls.Dial("tcp", addr, tlsConfig) }
	protocols := map[string]func(*testing.T, string) func(time.Duration) error{
		"tcp":      dialStream(func(addr string) (net.Conn, error) { return net.Dial("tcp", addr) }),
		"dot":      dialStream(tlsDial),
		"doh":      dialStream(tlsDial),
		"doh-quic": dialQUIC("h3"),
		"doq":      dialQUIC("doq"),
		"dtls": dialStream(func(addr string) (net.Conn, error) {
			udpAddr, err := net.ResolveUDPAddr("udp", addr)
			if err != nil {
				return nil, err
			}
			conn, err := dtls.Dial("udp", udpAddr, dtls.WithInsecureSkipVerify(true))
			if err != nil {
				return nil, err
			}
			_, err = conn.Write(query)
			return conn, err
		}),
	}
	for protocol, dial := range protocols {
		t.Run(protocol, func(t *testing.T) {
			addr := startTestListener(t, protocol, ListenOptions{MaxConnections: limit}, false, new(TestResolver))
			var waits []func(time.Duration) error
			for range limit + 1 {
				waits = append(waits, dial(t, addr))
				time.Sleep(20 * time.Millisecond)
			}
			require.False(t, isTimeout(waits[0](time.Second)))
			for _, wait := range waits[1:] {
				require.True(t, isTimeout(wait(50*time.Millisecond)))
			}
		})
	}
}

// Connections don't use memory after they're closed. They could be used to get
// around the limit otherwise.
func TestQUICListenerClosedConnections(t *testing.T) {
	const connections = 200
	heap := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	for listener, protocol := range map[string]string{"doq": "doq", "doh-quic": "h3"} {
		t.Run(listener, func(t *testing.T) {
			addr := startTestListener(t, listener, ListenOptions{}, false, new(TestResolver))
			before := heap()
			for range connections {
				conn, err := quic.DialAddr(t.Context(), addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{protocol}}, nil)
				require.NoError(t, err)
				require.NoError(t, conn.CloseWithError(0, ""))
			}
			require.Eventually(t, func() bool { return heap()-before < connections*10_000 }, 5*time.Second, 100*time.Millisecond)
		})
	}
}

// Clients that don't read are disconnected. A deadline set by the server still applies.
func TestListenerWriteTimeout(t *testing.T) {
	for name, test := range map[string]struct{ timeout, deadline time.Duration }{
		"no deadline":    {50 * time.Millisecond, 0},
		"later deadline": {50 * time.Millisecond, time.Minute},
		"deadline":       {time.Minute, 50 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			limiter := newConnLimiter("test-write-timeout", ListenOptions{})
			ln = &limitedTCPListener{Listener: ln, limiter: limiter, writeTimeout: test.timeout}
			defer ln.Close()
			client, err := net.Dial("tcp", ln.Addr().String())
			require.NoError(t, err)
			defer client.Close()
			conn, err := ln.Accept()
			require.NoError(t, err)
			defer conn.Close()
			if test.deadline > 0 {
				require.NoError(t, conn.SetDeadline(time.Now().Add(test.deadline)))
			}

			result := make(chan error, 1)
			go func() {
				_, err := conn.Write(make([]byte, 100<<20))
				result <- err
			}()
			select {
			case err := <-result:
				require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			case <-time.After(5 * time.Second):
				require.Fail(t, "still writing")
			}
			_, err = conn.Write([]byte{0})
			require.ErrorIs(t, err, net.ErrClosed)
			require.Zero(t, limiter.count)
		})
	}
}

// Clients that are asked for a certificate can't send a large one, even if it's valid.
func TestListenerHandshakeSize(t *testing.T) {
	ca, err := tls.LoadX509KeyPair("testdata/ca.crt", "testdata/ca.key")
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(ca.Certificate[0])
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	certificate := func(names int) tls.Certificate {
		crt, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(1),
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			DNSNames:     slices.Repeat([]string{"client.test"}, names),
		}, caCert, &key.PublicKey, ca.PrivateKey)
		require.NoError(t, err)
		return tls.Certificate{Certificate: [][]byte{crt}, PrivateKey: key}
	}
	small, large := certificate(500), certificate(8000) // 7 KB and 104 KB

	// Return an error if the listener closes the connection
	dialTCP := func(addr string, config *tls.Config) error {
		conn, err := tls.Dial("tcp", addr, config)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err = conn.Read(make([]byte, 1)); isTimeout(err) {
			return nil
		}
		return err
	}
	dialQUIC := func(protocol string) func(string, *tls.Config) error {
		return func(addr string, config *tls.Config) error {
			udpAddr, err := net.ResolveUDPAddr("udp", addr)
			require.NoError(t, err)
			udpConn, err := net.ListenUDP("udp", nil)
			require.NoError(t, err)
			defer udpConn.Close()
			config.NextProtos = []string{protocol}
			// The size is checked regularly, so don't complete the handshake before
			conn, err := quic.Dial(t.Context(), &stallingPacketConn{PacketConn: udpConn, remaining: 2 * maxQUICHandshake}, udpAddr, config, nil)
			if err != nil {
				return err
			}
			defer conn.CloseWithError(0, "")
			select {
			case <-conn.Context().Done():
				return context.Cause(conn.Context())
			case <-time.After(500 * time.Millisecond):
				return nil
			}
		}
	}
	for protocol, dial := range map[string]func(string, *tls.Config) error{
		"dot":      dialTCP,
		"doh":      dialTCP,
		"doh-quic": dialQUIC("h3"),
		"doq":      dialQUIC("doq"),
	} {
		t.Run(protocol, func(t *testing.T) {
			addr := startTestListener(t, protocol, ListenOptions{}, true, new(TestResolver))
			require.NoError(t, dial(addr, &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{small}}))
			require.Error(t, dial(addr, &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{large}}))
		})
	}
}

// stallingPacketConn drops everything after a number of bytes.
type stallingPacketConn struct {
	net.PacketConn
	remaining int
}

func (c *stallingPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.remaining -= len(b); c.remaining < 0 {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, addr)
}
