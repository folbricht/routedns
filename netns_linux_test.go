//go:build linux

package rdns

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// newTestNetNS returns the path of a new network namespace. Skips the test without the
// privileges to make one, which even root may not have in a container.
func newTestNetNS(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ns")
	require.NoError(t, os.WriteFile(path, nil, 0o000))

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := os.Open("/proc/thread-self/ns/net")
	require.NoError(t, err)
	defer orig.Close()
	err = unix.Setns(int(orig.Fd()), unix.CLONE_NEWNET) // Make sure it's possible to go back
	if err == nil {
		err = unix.Unshare(unix.CLONE_NEWNET)
	}
	if err == nil {
		err = unix.Mount("/proc/thread-self/ns/net", path, "none", unix.MS_BIND, "")
		require.NoError(t, unix.Setns(int(orig.Fd()), unix.CLONE_NEWNET))
	}
	if errors.Is(err, unix.EPERM) {
		t.Skip("requires privileges to create a network namespace")
	}
	require.NoError(t, err)
	t.Cleanup(func() { unix.Unmount(path, unix.MNT_DETACH) }) //nolint:errcheck
	return path
}

// All threads need to be back in the original namespace after functions ran in another one.
func TestRunInNetNS(t *testing.T) {
	ns := &NetNS{Name: newTestNetNS(t)}
	current := func() string {
		name, err := os.Readlink("/proc/thread-self/ns/net")
		require.NoError(t, err)
		return name
	}
	original := current()

	// Run enough at the same time to use all threads, including the main thread
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			err := RunInNetNS(ns, func() error {
				before := current()
				time.Sleep(20 * time.Millisecond)
				if before == original || before != current() {
					return errors.New("not in the namespace")
				}
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	threads, err := filepath.Glob("/proc/self/task/*/ns/net")
	require.NoError(t, err)
	require.NotEmpty(t, threads)
	for _, thread := range threads {
		name, err := os.Readlink(thread)
		if errors.Is(err, os.ErrNotExist) { // Ended
			continue
		}
		require.NoError(t, err)
		require.Equal(t, original, name, thread)
	}
}

func TestListenInNetNS(t *testing.T) {
	ns := &NetNS{Name: newTestNetNS(t)}
	ln, err := ListenInNetNS(t.Context(), nil, "tcp4", ":0", SocketOptions{})
	require.NoError(t, err)
	defer ln.Close()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)

	// The port is only available in the other namespace
	_, err = ListenInNetNS(t.Context(), nil, "tcp4", ":"+port, SocketOptions{})
	require.ErrorIs(t, err, unix.EADDRINUSE)
	ln2, err := ListenInNetNS(t.Context(), ns, "tcp4", ":"+port, SocketOptions{})
	require.NoError(t, err)
	ln2.Close()

	// And the new one doesn't have any networks
	conn, err := DialInNetNS(nil, "tcp4", "127.0.0.1:"+port, new(net.Dialer))
	require.NoError(t, err)
	conn.Close()
	_, err = DialInNetNS(ns, "tcp4", "127.0.0.1:"+port, new(net.Dialer))
	require.ErrorIs(t, err, unix.ENETUNREACH)
}

// Connections to a host with IPv4 and IPv6 addresses have to be made in the namespace too.
func TestDialHostInNetNS(t *testing.T) {
	ns := &NetNS{Name: newTestNetNS(t)}
	ln, err := net.Listen("tcp", ":0")
	require.NoError(t, err)
	defer ln.Close()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)

	// Names starting with "retry" don't exist the first time they're looked up. Resolvers look
	// them up themselves, but leave it to the dialer if that fails.
	var (
		mu   sync.Mutex
		seen = make(map[dns.Question]bool)
	)
	defaultResolver := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = defaultResolver })
	net.DefaultResolver = NewNetResolver(&TestResolver{
		ResolveFunc: func(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
			mu.Lock()
			defer mu.Unlock()
			question := q.Question[0]
			if strings.HasPrefix(question.Name, "retry") && !seen[question] {
				seen[question] = true
				return nxdomain(q), nil
			}
			a := new(dns.Msg)
			a.SetReply(q)
			switch question.Qtype {
			case dns.TypeA:
				a.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(127, 0, 0, 1),
				}}
			case dns.TypeAAAA:
				a.Answer = []dns.RR{&dns.AAAA{
					Hdr:  dns.RR_Header{Name: question.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
					AAAA: net.IPv6loopback,
				}}
			}
			return a, nil
		},
	})

	dialers := map[string]func(ns *NetNS, address string) (net.Conn, error){
		"retry-dns.test.": func(ns *NetNS, address string) (net.Conn, error) {
			conn, err := GenericDNSClient{Net: "tcp", Timeout: time.Second, NetNS: ns}.Dial(address)
			if err != nil {
				return nil, err
			}
			return conn.Conn, nil
		},
		"retry-doh.test.": func(ns *NetNS, address string) (net.Conn, error) {
			tr, err := dohTcpTransport(DoHClientOptions{NetNS: ns, LocalAddr: net.IPv4zero})
			require.NoError(t, err)
			return tr.(*http.Transport).DialContext(context.Background(), "tcp", address)
		},
		"socks5.test.": func(ns *NetNS, address string) (net.Conn, error) {
			var conn net.Conn
			err := RunInNetNS(ns, func() error {
				var err error
				conn, err = socks5SockOptsDialer(SocketOptions{}, time.Second)("tcp", "", address)
				return err
			})
			return conn, err
		},
	}
	for host, dial := range dialers {
		t.Run(host, func(t *testing.T) {
			// The new namespace doesn't have any networks
			conn, err := dial(ns, net.JoinHostPort(host, port))
			if err == nil {
				conn.Close()
			}
			require.ErrorAs(t, err, new(*net.OpError))
			require.NotErrorAs(t, err, new(*net.DNSError))

			conn, err = dial(nil, net.JoinHostPort(host, port))
			require.NoError(t, err)
			conn.Close()
		})
	}
}
