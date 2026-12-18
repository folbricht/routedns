package rdns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	quic "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

// doqLostServer is a DoQ server that answers every query. Several of them
// behind a doqRelay stand in for the instances behind one address.
type doqLostServer struct {
	addr *net.UDPAddr
}

func startDoQLostServer(t *testing.T, resetKey *quic.StatelessResetKey) *doqLostServer {
	t.Helper()
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	require.NoError(t, err)
	tr := &quic.Transport{Conn: udpConn, StatelessResetKey: resetKey}
	tlsServerConfig, err := TLSServerConfig("", "testdata/server.crt", "testdata/server.key", false)
	require.NoError(t, err)
	tlsServerConfig.NextProtos = []string{"doq"}
	ln, err := tr.Listen(tlsServerConfig, &quic.Config{MaxIdleTimeout: time.Minute})
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close(); tr.Close(); udpConn.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go answerDoQStream(stream)
				}
			}()
		}
	}()
	return &doqLostServer{addr: udpConn.LocalAddr().(*net.UDPAddr)}
}

func answerDoQStream(stream *quic.Stream) {
	defer stream.Close()
	var length uint16
	if err := binary.Read(stream, binary.BigEndian, &length); err != nil {
		return
	}
	b := make([]byte, length)
	if _, err := io.ReadFull(stream, b); err != nil {
		return
	}
	q := new(dns.Msg)
	if err := q.Unpack(b); err != nil {
		return
	}
	a := new(dns.Msg)
	a.SetReply(q)
	p, err := a.Pack()
	if err != nil {
		return
	}
	out := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(out, uint16(len(p)))
	copy(out[2:], p)
	_, _ = stream.Write(out)
}

// doqRelay forwards UDP between one client and the current backend. Switching
// the backend sends the client's packets to a server that doesn't know its
// connection, as happens when the instance holding it restarts or the load
// balancer moves the flow. The old backend gets nothing more and none of its
// packets reach the client: from the client's view the server went silent.
type doqRelay struct {
	front *net.UDPConn

	mu     sync.Mutex
	client *net.UDPAddr
	back   *net.UDPConn
}

func startDoQRelay(t *testing.T, backend *doqLostServer) *doqRelay {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	require.NoError(t, err)
	r := &doqRelay{front: front}
	t.Cleanup(func() {
		front.Close()
		r.mu.Lock()
		if r.back != nil {
			r.back.Close()
		}
		r.mu.Unlock()
	})
	r.switchTo(t, backend)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r.mu.Lock()
			r.client = from
			back := r.back
			r.mu.Unlock()
			_, _ = back.Write(buf[:n])
		}
	}()
	return r
}

func (r *doqRelay) addr() string { return r.front.LocalAddr().String() }

func (r *doqRelay) switchTo(t *testing.T, backend *doqLostServer) {
	t.Helper()
	back, err := net.DialUDP("udp", nil, backend.addr)
	require.NoError(t, err)
	r.mu.Lock()
	old := r.back
	r.back = back
	r.mu.Unlock()
	if old != nil {
		old.Close()
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			r.mu.Lock()
			client := r.client
			r.mu.Unlock()
			if client != nil {
				_, _ = r.front.WriteToUDP(buf[:n], client)
			}
		}
	}()
}

// A server that loses a connection without telling the client, and sends no
// stateless resets, never answers on it again. One query times out on it.
// The next one must use a new connection rather than wait for the same until
// quic-go's idle timeout ends it.
func TestDoQClientReplacesSilentConnection(t *testing.T) {
	const timeout = 500 * time.Millisecond
	relay := startDoQRelay(t, startDoQLostServer(t, nil))
	tlsClientConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	d, err := NewDoQClient("test-doq-silent", relay.addr(), DoQClientOptions{TLSConfig: tlsClientConfig, QueryTimeout: timeout})
	require.NoError(t, err)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	_, err = d.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	relay.switchTo(t, startDoQLostServer(t, nil))

	_, err = d.Resolve(q, ClientInfo{})
	require.Error(t, err, "the query on the lost connection can't be answered")

	start := time.Now()
	_, err = d.Resolve(q, ClientInfo{})
	require.NoError(t, err, "the next query must go to a new connection")
	require.Less(t, time.Since(start), timeout)
}

// A server that loses a connection and answers with a stateless reset tells
// the client right away. The query that got the reset must be sent again on a
// new connection instead of failing.
func TestDoQClientRetriesAfterStatelessReset(t *testing.T) {
	var key quic.StatelessResetKey
	_, err := rand.Read(key[:])
	require.NoError(t, err)
	relay := startDoQRelay(t, startDoQLostServer(t, &key))
	tlsClientConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	d, err := NewDoQClient("test-doq-reset", relay.addr(), DoQClientOptions{TLSConfig: tlsClientConfig, QueryTimeout: 2 * time.Second})
	require.NoError(t, err)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	_, err = d.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	// The new instance shares the reset key, like all instances behind an
	// address should.
	relay.switchTo(t, startDoQLostServer(t, &key))

	start := time.Now()
	_, err = d.Resolve(q, ClientInfo{})
	require.NoError(t, err, "the query must be retried on a new connection")
	require.Less(t, time.Since(start), time.Second)
}

// Replacing a silent connection closes it under the other queries still on it.
// Those that have time left must be sent again on the new connection rather
// than fail.
func TestDoQClientRetriesQueriesOnRetiredConnection(t *testing.T) {
	const timeout = time.Second
	relay := startDoQRelay(t, startDoQLostServer(t, nil))
	tlsClientConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	d, err := NewDoQClient("test-doq-retired", relay.addr(), DoQClientOptions{TLSConfig: tlsClientConfig, QueryTimeout: timeout})
	require.NoError(t, err)
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	_, err = d.Resolve(q, ClientInfo{})
	require.NoError(t, err)

	relay.switchTo(t, startDoQLostServer(t, nil))

	// The first query times out on the lost connection and replaces it. The
	// later ones are still waiting on it at that point.
	first := make(chan error, 1)
	go func() {
		_, err := d.Resolve(q, ClientInfo{})
		first <- err
	}()
	time.Sleep(timeout / 2)
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if _, err := d.Resolve(q, ClientInfo{}); err != nil {
				t.Errorf("a query on the replaced connection must be retried: %v", err)
			}
		})
	}
	require.Error(t, <-first, "the query on the lost connection can't be answered")
	wg.Wait()
}
