package rdns

import (
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A slow query doesn't hold up others on the same connection.
func TestStreamServerConcurrentQueries(t *testing.T) {
	tlsConfig, err := TLSClientConfig("testdata/ca.crt", "", "", "")
	require.NoError(t, err)
	dtlsConfig, err := DTLSClientConfig("testdata/ca.crt", "", "", nil)
	require.NoError(t, err)

	for protocol, newClient := range map[string]func(addr string) (Resolver, error){
		"tcp": func(addr string) (Resolver, error) {
			return NewDNSClient("test-stream-tcp", addr, "tcp", DNSClientOptions{})
		},
		"dot": func(addr string) (Resolver, error) {
			return NewDoTClient("test-stream-dot", addr, DoTClientOptions{TLSConfig: tlsConfig})
		},
		"dtls": func(addr string) (Resolver, error) {
			return NewDTLSClient("test-stream-dtls", addr, DTLSClientOptions{DTLSOptions: dtlsConfig})
		},
	} {
		t.Run(protocol, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
				if q.Question[0].Name == "slow.test." {
					close(started)
					<-release
				}
				return new(dns.Msg).SetReply(q), nil
			}}
			addr := startTestListener(t, protocol, ListenOptions{}, false, upstream)
			client, err := newClient(addr)
			require.NoError(t, err)

			slow := make(chan error, 1)
			go func() {
				_, err := client.Resolve(new(dns.Msg).SetQuestion("slow.test.", dns.TypeA), ClientInfo{})
				slow <- err
			}()
			<-started
			_, err = client.Resolve(new(dns.Msg).SetQuestion("fast.test.", dns.TypeA), ClientInfo{})
			close(release)
			require.NoError(t, err)
			require.NoError(t, <-slow)
		})
	}
}

// Queries over the limit wait, and all get a response even if the client doesn't send
// more. Large ones count as several.
func TestStreamServerLimit(t *testing.T) {
	for size, limit := range map[int]int32{0: maxStreamQueries, 2 * 4096: maxStreamQueries / 3} {
		var active atomic.Int32
		blocked := make(chan struct{})
		release := sync.OnceFunc(func() { close(blocked) })
		defer release()
		upstream := &TestResolver{ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			active.Add(1)
			<-blocked
			return new(dns.Msg).SetReply(q), nil
		}}
		conn := dialTestStream(t, startTestListener(t, "tcp", ListenOptions{}, false, upstream))
		q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
		q.SetEdns0(1232, false)
		q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: dns.EDNS0LOCALSTART, Data: make([]byte, size)}}
		for range limit + 10 {
			require.NoError(t, conn.WriteMsg(q))
		}
		require.NoError(t, conn.Conn.(*net.TCPConn).CloseWrite())

		require.Eventually(t, func() bool { return active.Load() == limit }, 5*time.Second, 10*time.Millisecond)
		time.Sleep(50 * time.Millisecond)
		require.Equal(t, limit, active.Load())

		release()
		for range limit + 10 {
			_, err := conn.ReadMsg()
			require.NoError(t, err)
		}
	}
}

// Clients that don't read can't keep the server from stopping.
func TestStreamServerShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, s := startTestStreamServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
			_ = w.WriteMsg(new(dns.Msg).SetReply(q))
		})
		require.NoError(t, conn.WriteMsg(new(dns.Msg).SetQuestion("example.com.", dns.TypeA)))
		synctest.Wait()
		start := time.Now()
		require.NoError(t, s.Shutdown())
		require.Equal(t, streamCloseTimeout, time.Since(start))
	})
}

// Invalid messages don't reach the resolver, and the connection can still be used.
func TestStreamServerInvalidQueries(t *testing.T) {
	upstream := new(TestResolver)
	addr := startTestListener(t, "tcp", ListenOptions{}, false, upstream)
	conn := dialTestStream(t, addr)
	query := func() *dns.Msg { return new(dns.Msg).SetQuestion("example.com.", dns.TypeA) }

	// No response
	_, err := conn.Write([]byte{1, 2, 3})
	require.NoError(t, err)
	require.NoError(t, conn.WriteMsg(new(dns.Msg).SetReply(query())))

	update := query()
	update.Opcode = dns.OpcodeUpdate
	require.NoError(t, conn.WriteMsg(update))
	a, err := conn.ReadMsg()
	require.NoError(t, err)
	require.Equal(t, update.Id, a.Id)
	require.Equal(t, dns.RcodeNotImplemented, a.Rcode)

	truncated, err := query().Pack()
	require.NoError(t, err)
	_, err = conn.Write(truncated[:len(truncated)-10])
	require.NoError(t, err)
	a, err = conn.ReadMsg()
	require.NoError(t, err)
	require.Equal(t, dns.RcodeFormatError, a.Rcode)

	// Too large when decoded, the names are compressed
	large := query()
	large.Compress = true
	name := strings.Repeat(strings.Repeat("a", 61)+".", 4)
	large.Question[0].Name = name
	for range 1000 {
		large.Extra = append(large.Extra, &dns.NS{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: name})
	}
	b, err := large.Pack()
	require.NoError(t, err)
	b[10], b[11] = 0, 1 // Not rejected because of the number of records
	_, err = conn.Write(b)
	require.NoError(t, err)
	a, err = conn.ReadMsg()
	require.NoError(t, err)
	require.Equal(t, dns.RcodeFormatError, a.Rcode)

	require.Zero(t, upstream.HitCount())
	require.NoError(t, conn.WriteMsg(query()))
	a, err = conn.ReadMsg()
	require.NoError(t, err)
	require.Equal(t, dns.RcodeSuccess, a.Rcode)
}

func dialTestStream(t *testing.T, addr string) *dns.Conn {
	t.Helper()
	conn, err := dns.DialTimeout("tcp", addr, time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	return conn
}

// A connection isn't idle while there are queries without a response.
func TestStreamServerIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, _ := startTestStreamServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
			if q.Question[0].Name == "slow.test." {
				time.Sleep(2 * streamIdleTimeout)
			}
			_ = w.WriteMsg(new(dns.Msg).SetReply(q))
		})
		start := time.Now()
		require.NoError(t, conn.WriteMsg(new(dns.Msg).SetQuestion("slow.test.", dns.TypeA)))
		time.Sleep(streamIdleTimeout + time.Second)
		require.NoError(t, conn.WriteMsg(new(dns.Msg).SetQuestion("fast.test.", dns.TypeA)))
		for _, name := range []string{"fast.test.", "slow.test."} {
			a, err := conn.ReadMsg()
			require.NoError(t, err)
			require.Equal(t, name, a.Question[0].Name)
		}

		_, err := conn.ReadMsg()
		require.ErrorIs(t, err, io.EOF)
		require.Less(t, time.Since(start), 4*streamIdleTimeout)
	})
}

// Clients that don't read are disconnected, even if they send more queries.
func TestStreamServerWriteTimeout(t *testing.T) {
	ln, err := listenTCP("test-stream-write-timeout", "tcp", "127.0.0.1:0", ListenOptions{})
	require.NoError(t, err)
	ln.(*limitedTCPListener).writeTimeout = 200 * time.Millisecond
	s := newStreamServer("", "tcp", dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		size := 100
		if q.Question[0].Name == "large.test." {
			size = dns.MaxMsgSize
		}
		_, _ = w.Write(make([]byte, size))
	}))
	s.Listener = ln
	go s.ActivateAndServe()
	defer s.Shutdown()

	conn := dialTestStream(t, ln.Addr().String())
	require.NoError(t, conn.Conn.(*net.TCPConn).SetReadBuffer(4096))
	for range 100 { // More than fits in the buffers
		require.NoError(t, conn.WriteMsg(new(dns.Msg).SetQuestion("large.test.", dns.TypeA)))
	}
	require.Eventually(t, func() bool {
		return conn.WriteMsg(new(dns.Msg).SetQuestion("small.test.", dns.TypeA)) != nil
	}, 2*time.Second, 100*time.Millisecond)
}

// startTestStreamServer starts a server and returns it with a connection to it. They
// don't use the network, so it works with synctest.
func startTestStreamServer(t *testing.T, handler dns.HandlerFunc) (*dns.Conn, *dns.Server) {
	t.Helper()
	client, server := net.Pipe()
	ln := pipeListener{conns: make(chan net.Conn, 1), closed: make(chan struct{})}
	ln.conns <- server
	s := newStreamServer("", "tcp", handler)
	s.Listener = ln
	go s.ActivateAndServe()
	t.Cleanup(func() {
		client.Close()
		_ = s.Shutdown()
	})
	return &dns.Conn{Conn: client}, s
}

type pipeListener struct {
	net.Listener
	conns  chan net.Conn
	closed chan struct{}
}

func (l pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l pipeListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}
