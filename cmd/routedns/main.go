package main

import (
	"cmp"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"time"

	syslog "github.com/RackSec/srslog"
	"github.com/coreos/go-systemd/v22/daemon"
	rdns "github.com/folbricht/routedns"
	"github.com/heimdalr/dag"
	"github.com/spf13/cobra"
)

type options struct {
	logLevel uint32
	version  bool
	check    bool
}

func main() {
	var opt options
	cmd := &cobra.Command{
		Use:   "routedns <config> [<config>..]",
		Short: "DNS stub resolver, proxy and router",
		Long: `DNS stub resolver, proxy and router.

Listens for incoming DNS requests, routes, modifies and
forwards to upstream resolvers. Supports plain DNS over
UDP and TCP as well as DNS-over-TLS and DNS-over-HTTPS
as listener and client protocols.

Routes can be defined to send requests for certain queries;
by record type, query name or client-IP to different modifiers
or upstream resolvers.

Configuration can be split over multiple files with listeners,
groups and routers defined in different files and provided as
arguments.

Use --check to validate a configuration without serving any
queries. It builds everything the config defines and exits,
non-zero if anything failed.
`,
		Example: `  routedns config.toml
  routedns --check config.toml`,
		Args: cobra.MinimumNArgs(0),
		RunE: func(cmd *cobra.Command, args []string) error {
			return start(opt, args)
		},
		SilenceUsage: true,
	}

	cmd.Flags().Uint32VarP(&opt.logLevel, "log-level", "l", 4, "log level; 1=None,2=Error,3=Warn,4=Info,5=Debug,6=Trace")
	cmd.Flags().BoolVarP(&opt.version, "version", "v", false, "Prints code version string")
	cmd.Flags().BoolVar(&opt.check, "check", false, "Validate the configuration and exit without serving queries")

	cmd.AddCommand(fdServerCommand())

	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}

}

type fdServerOptions struct {
	logLevel     uint32
	mode         string
	unrestricted bool
}

// fdServerCommand returns the "fd-server" sub-command which runs a server
// compatible with xsocket-server (https://github.com/koro666/xsocket) that
// can be used with the 'xsocket' listener and resolver option.
func fdServerCommand() *cobra.Command {
	var opt fdServerOptions
	cmd := &cobra.Command{
		Use:   "fd-server <socket-path>",
		Short: "Run an xsocket-compatible fd-server",
		Long: `Runs a server compatible with xsocket-server
(https://github.com/koro666/xsocket). It listens on a Unix socket and hands
out socket file descriptors created in its own network namespace. Run it
inside a network namespace to let an unprivileged RouteDNS instance (using
the 'xsocket' option) listen and resolve in that namespace without holding
CAP_SYS_ADMIN. A leading '@' in the socket path denotes an abstract socket.

By default only IPv4/IPv6 TCP and UDP sockets are handed out; --unrestricted
removes that limit. Access control relies entirely on the permissions of the
socket and its parent directory; --mode sets the socket permissions. Each
request is logged together with the pid/uid/gid of the requesting process
(SO_PEERCRED).
`,
		Example: `  ip netns exec ns1 routedns fd-server --mode 0660 /var/tmp/xsocket/ns1`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFDServer(opt, args[0])
		},
		SilenceUsage: true,
	}
	cmd.Flags().Uint32VarP(&opt.logLevel, "log-level", "l", 4, "log level; 1=None,2=Error,3=Warn,4=Info,5=Debug,6=Trace")
	cmd.Flags().StringVar(&opt.mode, "mode", "", "permissions (octal) to set on the socket, e.g. 0660")
	cmd.Flags().BoolVar(&opt.unrestricted, "unrestricted", false, "hand out any requested socket type, not just IPv4/IPv6 TCP and UDP")
	return cmd
}

func runFDServer(opt fdServerOptions, path string) error {
	level, err := slogLevel(opt.logLevel)
	if err != nil {
		return err
	}
	rdns.Log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	var mode fs.FileMode
	if opt.mode != "" {
		m, err := strconv.ParseUint(opt.mode, 8, 32)
		if err != nil || m > 0777 {
			return fmt.Errorf("invalid mode %q: must be octal permission bits up to 0777", opt.mode)
		}
		mode = fs.FileMode(m)
	}
	srv := rdns.NewXSocketServer(path, rdns.XSocketServerOptions{
		Unrestricted: opt.unrestricted,
		SocketMode:   mode,
	})

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		rdns.Log.Info("stopping")
		_ = srv.Stop()
	}()
	rdns.Log.Info("starting xsocket fd-server", "socket", path)
	return srv.Start()
}

// slogLevel converts the numeric log level from the command line to a slog
// level.
func slogLevel(logLevel uint32) (slog.Level, error) {
	switch logLevel {
	case 0, 1:
		return math.MaxInt, nil // Basically disables logging
	case 2:
		return slog.LevelError, nil
	case 3:
		return slog.LevelWarn, nil
	case 4:
		return slog.LevelInfo, nil
	case 5, 6:
		return slog.LevelDebug, nil
	default:
		return 0, fmt.Errorf("invalid log level: %d", logLevel)
	}
}

type Node struct {
	id    string
	value any
}

// bootstrapResolverID is the reserved ID of the resolver defined in the
// [bootstrap-resolver] section. It can be referenced like any other resolver.
const bootstrapResolverID = "bootstrap-resolver"

var _ dag.IDInterface = Node{}

func (n Node) ID() string {
	return n.id
}

// Functions to call on shutdown
var onClose []func()

// uniqueIDs returns the ids with blanks and duplicates removed. One node can
// legitimately reference the same resolver through more than one option, such
// as a blocklist that sends allowlist matches to the upstream it already
// forwards to, but the DAG rejects an edge it already has. Sorting is what
// makes slices.Compact see every duplicate, not just adjacent ones; the order
// is otherwise irrelevant since these only become graph edges.
func uniqueIDs(ids []string) []string {
	ids = slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return id == "" })
	slices.Sort(ids)
	return slices.Compact(ids)
}

func hasKey[V any](m map[string]V, key string) bool {
	_, ok := m[key]
	return ok
}

type pendingListener struct {
	id     string
	nsName string // empty unless the listener is bound to a netns
	build  func() (rdns.Listener, error)
	ln     rdns.Listener // pre-built for non-netns listeners
}

// buildDeferredListeners builds the listeners that were left unbuilt because
// they are bound to a netns and get built lazily by the supervisor once the
// namespace shows up. Used by --check to validate their options too. The
// listener constructors don't bind sockets, so this doesn't need the
// namespace to exist.
func buildDeferredListeners(listeners []pendingListener) error {
	for _, pl := range listeners {
		if pl.ln != nil {
			continue
		}
		if _, err := pl.build(); err != nil {
			return fmt.Errorf("listener '%s': %w", pl.id, err)
		}
	}
	return nil
}

func start(opt options, args []string) error {
	// Set the log level in the library package
	level, err := slogLevel(opt.logLevel)
	if err != nil {
		return err
	}
	if opt.version {
		printVersion()
		os.Exit(0)
	} else {
		if len(args) < 1 {
			return errors.New("not enough arguments")
		}

	}
	rdns.Log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	return run(opt, args)
}

// run builds everything the config defines and, unless --check was given,
// starts it and blocks until told to stop. Kept separate from start() so it
// can be called without reassigning the library logger, which components
// already running read from.
func run(opt options, args []string) error {
	config, err := loadConfig(args...)
	if err != nil {
		return err
	}

	// Map to hold all the resolvers extracted from the config, key'ed by resolver ID. It
	// holds configured resolvers, groups, as well as routers (since they all implement
	// rdns.Resolver)
	resolvers := make(map[string]rdns.Resolver)

	// See if a bootstrap-resolver was defined in the config. If so, instantiate it,
	// wrap it in a net.Resolver wrapper and replace the net.DefaultResolver with it
	// for all other entities to use.
	var hasBootstrapResolver bool
	if config.BootstrapResolver.Address != "" {
		// The ID is reserved while a bootstrap-resolver is defined. Without this
		// an element of the same name would be built again by the loop below and
		// replace it in the map, leaving net.DefaultResolver pointing at one
		// resolver while everything referencing the ID by name got the other.
		if hasKey(config.Resolvers, bootstrapResolverID) ||
			hasKey(config.Groups, bootstrapResolverID) ||
			hasKey(config.Routers, bootstrapResolverID) {
			return fmt.Errorf("'%s' is reserved when a [bootstrap-resolver] is defined", bootstrapResolverID)
		}
		if err := instantiateResolver(bootstrapResolverID, config.BootstrapResolver, resolvers); err != nil {
			return fmt.Errorf("failed to instantiate bootstrap-resolver: %w", err)
		}
		net.DefaultResolver = rdns.NewNetResolver(resolvers[bootstrapResolverID])
		hasBootstrapResolver = true
	}
	// Add all types of nodes to a DAG, this is to find duplicates. Then populate the edges (dependencies).
	graph := dag.NewDAG()
	edges := make(map[string][]string)
	for id, v := range config.Resolvers {
		node := &Node{id, v}
		_, err := graph.AddVertex(node)
		if err != nil {
			return err
		}
	}
	for id, v := range config.Groups {
		node := &Node{id, v}
		_, err := graph.AddVertex(node)
		if err != nil {
			return err
		}
		ids := append([]string{}, v.Resolvers...)
		ids = append(ids, v.AllowListResolver, v.BlockListResolver, v.LimitResolver, v.RetryResolver)
		edges[id] = uniqueIDs(ids)
	}
	for id, v := range config.Routers {
		node := &Node{id, v}
		_, err := graph.AddVertex(node)
		if err != nil {
			return err
		}
		ids := make([]string, 0, len(v.Routes))
		for _, route := range v.Routes {
			ids = append(ids, route.Resolver)
		}
		edges[id] = uniqueIDs(ids)
	}
	// Add the edges to the DAG. This will fail if there is recursion or missing nodes.
	for id, es := range edges {
		for _, e := range es {
			// The bootstrap-resolver is built before the graph, since
			// net.DefaultResolver has to be replaced before anything that may
			// perform a lookup is instantiated. It has no vertex to point at and
			// nothing needs to wait for it, so references to it carry no
			// ordering constraint.
			if hasBootstrapResolver && e == bootstrapResolverID {
				continue
			}
			if err := graph.AddEdge(id, e); err != nil {
				return err
			}
		}
	}

	// Instantiate the elements from leaves to the root nodes
	for graph.GetOrder() > 0 {
		leaves := graph.GetLeaves()
		for id, v := range leaves {
			node := v.(*Node)
			if r, ok := node.value.(resolver); ok {
				if err := instantiateResolver(id, r, resolvers); err != nil {
					return err
				}
			}
			if g, ok := node.value.(group); ok {
				if err := instantiateGroup(id, g, resolvers); err != nil {
					return err
				}
			}
			if r, ok := node.value.(router); ok {
				if err := instantiateRouter(id, r, resolvers); err != nil {
					return err
				}
			}
			if err := graph.DeleteVertex(id); err != nil {
				return err
			}
		}
	}

	// Build the Listeners last as they can point to routers, groups or resolvers directly.
	var listeners []pendingListener
	for id, l := range config.Listeners {
		resolver, ok := resolvers[l.Resolver]
		// All Listeners should route queries (except the admin service).
		if !ok && l.Protocol != "admin" {
			return fmt.Errorf("listener '%s' references non-existent resolver, group or router '%s'", id, l.Resolver)
		}
		allowedNet, err := parseCIDRList(l.AllowedNet)
		if err != nil {
			return err
		}

		if l.IPVersion != 4 && l.IPVersion != 6 && l.IPVersion != 0 {
			return errors.New("ip-version must be 4 or 6")
		}
		// See the equivalent check for resolvers: the options are on the shared
		// listener struct, so they have to be rejected where they do nothing.
		if (l.PSK != "" || l.PSKIdentity != "") && l.Protocol != "dtls" {
			return fmt.Errorf("listener '%s': psk and psk-identity are only supported by the dtls protocol", id)
		}
		if l.MaxConns < 0 {
			return fmt.Errorf("listener '%s': max-connections must not be negative", id)
		}
		if l.MaxConns != 0 && l.Protocol == "udp" {
			return fmt.Errorf("listener '%s': max-connections is not supported by the udp protocol", id)
		}

		netns, err := buildNetNS(l.NetNS, l.XSocket)
		if err != nil {
			return fmt.Errorf("listener '%s': %w", id, err)
		}

		opt := rdns.ListenOptions{
			AllowedNet:     allowedNet,
			NetNS:          netns,
			SocketOptions:  rdns.SocketOptions{FWMark: l.FWMark, BindInterface: l.BindInterface},
			MaxConnections: l.MaxConns,
		}

		var build func() (rdns.Listener, error)
		switch l.Protocol {
		case "tcp", "udp":
			network := networkForIPVersion(l.Protocol, l.IPVersion)
			l.Address = rdns.AddressWithDefault(l.Address, rdns.PlainDNSPort)
			build = func() (rdns.Listener, error) {
				return rdns.NewDNSListener(id, l.Address, network, opt, resolver), nil
			}
		case "admin":
			tlsConfig, err := rdns.TLSServerConfig(l.CA, l.ServerCrt, l.ServerKey, l.MutualTLS)
			if err != nil {
				return err
			}
			adminOpt := rdns.AdminListenerOptions{
				TLSConfig:     tlsConfig,
				ListenOptions: opt,
				Transport:     l.Transport,
			}
			build = func() (rdns.Listener, error) {
				return rdns.NewAdminListener(id, l.Address, adminOpt)
			}
		case "dot":
			network := networkForIPVersion("tcp", l.IPVersion)
			l.Address = rdns.AddressWithDefault(l.Address, rdns.DoTPort)
			tlsConfig, err := rdns.TLSServerConfig(l.CA, l.ServerCrt, l.ServerKey, l.MutualTLS)
			if err != nil {
				return err
			}
			build = func() (rdns.Listener, error) {
				return rdns.NewDoTListener(id, l.Address, network, rdns.DoTListenerOptions{TLSConfig: tlsConfig, ListenOptions: opt}, resolver), nil
			}
		case "dtls":
			l.Address = rdns.AddressWithDefault(l.Address, rdns.DTLSPort)
			psk, err := parsePSK(l.PSK, l.PSKIdentity)
			if err != nil {
				return fmt.Errorf("listener '%s': %w", id, err)
			}
			dtlsConfig, err := rdns.DTLSServerConfig(l.CA, l.ServerCrt, l.ServerKey, l.MutualTLS, psk)
			if err != nil {
				return fmt.Errorf("listener '%s': %w", id, err)
			}
			build = func() (rdns.Listener, error) {
				return rdns.NewDTLSListener(id, l.Address, rdns.DTLSListenerOptions{DTLSOptions: dtlsConfig, ListenOptions: opt}, resolver), nil
			}
		case "doh":
			if l.Transport == "quic" {
				l.Address = rdns.AddressWithDefault(l.Address, rdns.DohQuicPort)
			} else {
				l.Address = rdns.AddressWithDefault(l.Address, rdns.DoHPort)
			}
			var tlsConfig *tls.Config
			if l.NoTLS {
				if l.Transport == "quic" {
					return errors.New("no-tls is not supported for doh servers with quic transport")
				}
			} else {
				tlsConfig, err = rdns.TLSServerConfig(l.CA, l.ServerCrt, l.ServerKey, l.MutualTLS)
				if err != nil {
					return err
				}
			}
			var httpProxyNet *net.IPNet
			if l.Frontend.HTTPProxyNet != "" {
				_, httpProxyNet, err = net.ParseCIDR(l.Frontend.HTTPProxyNet)
				if err != nil {
					return fmt.Errorf("listener '%s' trusted-proxy '%s': %v", id, l.Frontend.HTTPProxyNet, err)
				}
			}
			dohOpt := rdns.DoHListenerOptions{
				TLSConfig:     tlsConfig,
				ListenOptions: opt,
				Transport:     l.Transport,
				HTTPProxyNet:  httpProxyNet,
				NoTLS:         l.NoTLS,
			}
			build = func() (rdns.Listener, error) {
				return rdns.NewDoHListener(id, l.Address, dohOpt, resolver)
			}
		case "doq":
			l.Address = rdns.AddressWithDefault(l.Address, rdns.DoQPort)

			tlsConfig, err := rdns.TLSServerConfig(l.CA, l.ServerCrt, l.ServerKey, l.MutualTLS)
			if err != nil {
				return err
			}
			build = func() (rdns.Listener, error) {
				return rdns.NewQUICListener(id, l.Address, rdns.DoQListenerOptions{TLSConfig: tlsConfig, ListenOptions: opt}, resolver), nil
			}
		case "odoh":
			l.Address = rdns.AddressWithDefault(l.Address, rdns.DoHPort)
			tlsConfig, err := rdns.TLSServerConfig(l.CA, l.ServerCrt, l.ServerKey, l.MutualTLS)
			if err != nil {
				return err
			}
			odohOpt := rdns.ODoHListenerOptions{
				TLSConfig:     tlsConfig,
				KeySeed:       l.KeySeed,
				OdohMode:      l.OdohMode,
				AllowDoH:      l.AllowDoH,
				ListenOptions: opt,
			}
			build = func() (rdns.Listener, error) {
				return rdns.NewODoHListener(id, l.Address, odohOpt, resolver)
			}
		default:
			return fmt.Errorf("unsupported protocol '%s' for listener '%s'", l.Protocol, id)
		}

		// The lazy supervisor watches /var/run/netns by name and can't track
		// an absolute namespace path (e.g. /proc/<pid>/ns/net). Those fall
		// back to eager start + retry, which binds via NetNS.nsPath() exactly
		// as before this feature.
		nsName := l.NetNS
		if filepath.IsAbs(nsName) {
			nsName = ""
		}
		pl := pendingListener{id: id, nsName: nsName, build: build}
		if pl.nsName == "" {
			pl.ln, err = build()
			if err != nil {
				return err
			}
		}
		listeners = append(listeners, pl)
	}

	// In check mode everything the config defines has been built by now, which
	// is the validation. Report and exit without starting anything.
	//
	// Note this returns before the onClose handlers rather than running them.
	// A memory cache backend writes its content to file on close, so running
	// them here would flush an empty cache over the file of an instance that
	// is actually serving.
	if opt.check {
		if err := buildDeferredListeners(listeners); err != nil {
			return err
		}
		rdns.Log.Info("configuration is valid",
			"listeners", len(listeners),
			"resolvers", len(config.Resolvers),
			"groups", len(config.Groups),
			"routers", len(config.Routers))
		return nil
	}

	// Start the listeners. Listeners bound to a netns are run through a
	// supervisor that watches /var/run/netns/ via inotify and gates the
	// inner listener on namespace presence: warn-and-wait when absent,
	// build+Start when present, Stop when removed.
	for _, pl := range listeners {
		if pl.nsName == "" {
			go func(l rdns.Listener) {
				for {
					err := l.Start()
					rdns.Log.Error("listener failed", "error", err)
					time.Sleep(time.Second)
				}
			}(pl.ln)
			continue
		}
		go superviseNetNSListener(pl.id, pl.nsName, pl.build)
	}

	// Notify Systemd that we are done starting, i.e. the listeners are up.
	// This is a no-op unless $NOTIFY_SOCKET is set.
	_, err = daemon.SdNotify(false, daemon.SdNotifyReady)
	if err != nil {
		rdns.Log.Error("daemon notification failed", "error", err)
		// carry on
	}

	// Graceful shutdown
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	<-sig
	rdns.Log.Info("stopping")
	for _, f := range onClose {
		f()
	}

	return nil
}

// Instantiate a group object based on configuration and add to the map of resolvers by ID.
func instantiateGroup(id string, g group, resolvers map[string]rdns.Resolver) error {
	var gr []rdns.Resolver
	var err error
	for _, rid := range g.Resolvers {
		resolver, ok := resolvers[rid]
		if !ok {
			return fmt.Errorf("group '%s' references non-existent resolver or group '%s'", id, rid)
		}
		gr = append(gr, resolver)
	}
	switch g.Type {
    case "lock-duplicate-request":
		if len(gr) != 1 {
			return fmt.Errorf("type lock-duplicate-request only supports one resolver in '%s'", id)
		}
		resolvers[id] = rdns.NewlockDuplicateRequest(id, gr[0])
	case "round-robin":
		resolvers[id] = rdns.NewRoundRobin(id, gr...)
	case "fail-rotate":
		opt := rdns.FailRotateOptions{
			ServfailError: g.ServfailError,
			EmptyError:    g.EmptyError,
		}
		resolvers[id] = rdns.NewFailRotate(id, opt, gr...)
	case "fail-back":
		var resetAfterDefault int = 60
		if g.ResetAfter == nil {
			g.ResetAfter = &resetAfterDefault
		}
		opt := rdns.FailBackOptions{
			ResetAfter:    time.Duration(time.Duration(*g.ResetAfter) * time.Second),
			ServfailError: g.ServfailError,
			EmptyError:    g.EmptyError,
		}
		resolvers[id] = rdns.NewFailBack(id, opt, gr...)
	case "fastest":
		resolvers[id] = rdns.NewFastest(id, gr...)
	case "load-balance":
		opt := rdns.LoadBalanceOptions{
			FailurePenalty: time.Duration(g.FailurePenalty) * time.Second,
			HedgeDelay:     time.Duration(g.HedgeDelay) * time.Millisecond,
			ServfailError:  g.ServfailError,
			EmptyError:     g.EmptyError,
		}
		resolvers[id] = rdns.NewLoadBalance(id, opt, gr...)
	case "random":
		var resetAfterDefault int = 60
		if g.ResetAfter == nil {
			g.ResetAfter = &resetAfterDefault
		}
		opt := rdns.RandomOptions{
			ResetAfter:    time.Duration(time.Duration(*g.ResetAfter) * time.Second),
			ServfailError: g.ServfailError,
			EmptyError:    g.EmptyError,
		}
		resolvers[id] = rdns.NewRandom(id, opt, gr...)
	case "blocklist":
		if len(gr) != 1 {
			return fmt.Errorf("type blocklist only supports one resolver in '%s'", id)
		}
		if len(g.Blocklist) > 0 && g.Source != "" {
			return fmt.Errorf("static blocklist can't be used with 'source' in '%s'", id)
		}
		blocklistDB, err := newBlocklistDB(list{Name: id, Format: g.Format, Source: g.Source}, g.Blocklist)
		if err != nil {
			return err
		}
		opt := rdns.BlocklistOptions{
			BlocklistDB:      blocklistDB,
			BlocklistRefresh: time.Duration(g.Refresh) * time.Second,
		}
		resolvers[id], err = rdns.NewBlocklist(id, gr[0], opt)
		if err != nil {
			return err
		}
	case "blocklist-v2":
		if len(gr) != 1 {
			return fmt.Errorf("type blocklist-v2 only supports one resolver in '%s'", id)
		}
		if len(g.Blocklist) > 0 && len(g.BlocklistSource) > 0 {
			return fmt.Errorf("static blocklist can't be used with 'source' in '%s'", id)
		}
		if len(g.Allowlist) > 0 && len(g.AllowlistSource) > 0 {
			return fmt.Errorf("static allowlist can't be used with 'source' in '%s'", id)
		}
		blocklistDB, err := buildBlocklistDB(id, g.BlocklistFormat, g.Blocklist, g.BlocklistSource)
		if err != nil {
			return err
		}
		// A static allowlist is in allowlist-format when one is given, and in
		// the blocklist's format otherwise, which is the format such a list
		// has always been read in.
		allowlistFormat := g.AllowlistFormat
		if allowlistFormat == "" {
			allowlistFormat = g.BlocklistFormat
		}
		allowlistDB, err := buildBlocklistDB(id, allowlistFormat, g.Allowlist, g.AllowlistSource)
		if err != nil {
			return err
		}
		edeTpl, err := rdns.NewEDNS0EDETemplate(g.EDNS0EDE.Code, g.EDNS0EDE.Text)
		if err != nil {
			return fmt.Errorf("failed to parse edn0 template in %q: %w", id, err)
		}
		opt := rdns.BlocklistOptions{
			BlocklistResolver: resolvers[g.BlockListResolver],
			BlocklistDB:       blocklistDB,
			BlocklistRefresh:  time.Duration(g.BlocklistRefresh) * time.Second,
			AllowListResolver: resolvers[g.AllowListResolver],
			AllowlistDB:       allowlistDB,
			AllowlistRefresh:  time.Duration(g.AllowlistRefresh) * time.Second,
			EDNS0EDETemplate:  edeTpl,
		}
		resolvers[id], err = rdns.NewBlocklist(id, gr[0], opt)
		if err != nil {
			return err
		}
	case "replace":
		if len(gr) != 1 {
			return fmt.Errorf("type replace only supports one resolver in '%s'", id)
		}
		resolvers[id], err = rdns.NewReplace(id, gr[0], g.Replace...)
		if err != nil {
			return err
		}
	case "ttl-modifier":
		if len(gr) != 1 {
			return fmt.Errorf("type ttl-modifier only supports one resolver in '%s'", id)
		}
		var selectFunc rdns.TTLSelectFunc
		switch g.TTLSelect {
		case "lowest":
			selectFunc = rdns.TTLSelectLowest
		case "highest":
			selectFunc = rdns.TTLSelectHighest
		case "average":
			selectFunc = rdns.TTLSelectAverage
		case "first":
			selectFunc = rdns.TTLSelectFirst
		case "last":
			selectFunc = rdns.TTLSelectLast
		case "random":
			selectFunc = rdns.TTLSelectRandom
		case "":
		default:
			return fmt.Errorf("invalid ttl-select value: %q", g.TTLSelect)
		}
		opt := rdns.TTLModifierOptions{
			SelectFunc: selectFunc,
			MinTTL:     g.TTLMin,
			MaxTTL:     g.TTLMax,
		}
		resolvers[id] = rdns.NewTTLModifier(id, gr[0], opt)
	case "truncate-retry":
		if len(gr) != 1 {
			return fmt.Errorf("type truncate-retry only supports one resolver in '%s'", id)
		}
		retryResolver := resolvers[g.RetryResolver]
		if retryResolver == nil {
			return errors.New("type truncate-retry requires 'retry-resolver' option")
		}
		opt := rdns.TruncateRetryOptions{}
		resolvers[id] = rdns.NewTruncateRetry(id, gr[0], retryResolver, opt)
	case "request-dedup":
		if len(gr) != 1 {
			return fmt.Errorf("type request-dedup only supports one resolver in '%s'", id)
		}
		resolvers[id] = rdns.NewRequestDedup(id, gr[0])
	case "fastest-tcp":
		if len(gr) != 1 {
			return fmt.Errorf("type fastest-tcp only supports one resolver in '%s'", id)
		}
		opt := rdns.FastestTCPOptions{
			Port:          g.Port,
			WaitAll:       g.WaitAll,
			SuccessTTLMin: g.SuccessTTLMin,
		}
		resolvers[id] = rdns.NewFastestTCP(id, gr[0], opt)
	case "ecs-modifier":
		if len(gr) != 1 {
			return fmt.Errorf("type ecs-modifier only supports one resolver in '%s'", id)
		}
		var f rdns.ECSModifierFunc
		switch g.ECSOp {
		case "add":
			f = rdns.ECSModifierAdd(g.ECSAddress, g.ECSPrefix4, g.ECSPrefix6)
		case "add-if-missing":
			f = rdns.ECSModifierAddIfMissing(g.ECSAddress, g.ECSPrefix4, g.ECSPrefix6)
		case "delete":
			f = rdns.ECSModifierDelete
		case "privacy":
			f = rdns.ECSModifierPrivacy(g.ECSPrefix4, g.ECSPrefix6)
		case "":
		default:
			return fmt.Errorf("unsupported ecs-modifier operation '%s'", g.ECSOp)
		}
		resolvers[id], err = rdns.NewECSModifier(id, gr[0], f)
		if err != nil {
			return err
		}
	case "edns0-modifier":
		if len(gr) != 1 {
			return fmt.Errorf("type edns0-modifier only supports one resolver in '%s'", id)
		}
		var f rdns.EDNS0ModifierFunc
		switch g.EDNS0Op {
		case "add":
			f = rdns.EDNS0ModifierAdd(g.EDNS0Code, g.EDNS0Data)
		case "delete":
			f = rdns.EDNS0ModifierDelete(g.EDNS0Code)
		case "":
		default:
			return fmt.Errorf("unsupported edns0-modifier operation '%s'", g.EDNS0Op)
		}
		resolvers[id], err = rdns.NewEDNS0Modifier(id, gr[0], f)
		if err != nil {
			return err
		}
	case "syslog":
		if len(gr) != 1 {
			return fmt.Errorf("type syslog only supports one resolver in '%s'", id)
		}
		var priority int
		switch g.Priority {
		case "emergency", "":
			priority = int(syslog.LOG_EMERG)
		case "alert":
			priority = int(syslog.LOG_ALERT)
		case "critical":
			priority = int(syslog.LOG_CRIT)
		case "error":
			priority = int(syslog.LOG_ERR)
		case "warning":
			priority = int(syslog.LOG_WARNING)
		case "notice":
			priority = int(syslog.LOG_NOTICE)
		case "info":
			priority = int(syslog.LOG_INFO)
		case "debug":
			priority = int(syslog.LOG_DEBUG)
		default:
			return fmt.Errorf("unsupported syslog priority %q", g.Priority)
		}
		opt := rdns.SyslogOptions{
			Network:     g.Network,
			Address:     g.Address,
			Priority:    priority,
			Tag:         g.Tag,
			LogRequest:  g.LogRequest,
			LogResponse: g.LogResponse,
			Verbose:     g.Verbose,
		}
		resolvers[id] = rdns.NewSyslog(id, gr[0], opt)
	case "cache":
		if len(gr) != 1 {
			return fmt.Errorf("type cache only supports one resolver in '%s'", id)
		}
		var shuffleFunc rdns.AnswerShuffleFunc
		switch g.CacheAnswerShuffle {
		case "": // default
		case "random":
			shuffleFunc = rdns.AnswerShuffleRandom
		case "round-robin":
			shuffleFunc = rdns.NewAnswerShuffleRoundRobin()
		default:
			return fmt.Errorf("unsupported shuffle function %q", g.CacheAnswerShuffle)
		}

		cacheRcodeMaxTTL := make(map[int]uint32)
		for k, v := range g.CacheRcodeMaxTTL {
			code, err := strconv.Atoi(k)
			if err != nil {
				return fmt.Errorf("failed to decode key in cache-rcode-max-ttl: %w", err)
			}
			cacheRcodeMaxTTL[code] = v
		}

		opt := rdns.CacheOptions{
			GCPeriod:            time.Duration(g.GCPeriod) * time.Second,
			Capacity:            g.CacheSize,
			NegativeTTL:         g.CacheNegativeTTL,
			CacheRcodeMaxTTL:    cacheRcodeMaxTTL,
			ShuffleAnswerFunc:   shuffleFunc,
			HardenBelowNXDOMAIN: g.CacheHardenBelowNXDOMAIN,
			FlushQuery:          g.CacheFlushQuery,
			PrefetchTrigger:     g.PrefetchTrigger,
			PrefetchEligible:    g.PrefetchEligible,
		}
		if g.Backend != nil {
			var backend rdns.CacheBackend
			switch g.Backend.Type {
			case "memory":
				switch g.Backend.FileFormat {
				case "", rdns.CacheFileFormatJSON, rdns.CacheFileFormatRaw:
				default:
					return fmt.Errorf("unsupported cache file-format '%s' in group '%s'", g.Backend.FileFormat, id)
				}
				backend = rdns.NewMemoryBackend(rdns.MemoryBackendOptions{
					Capacity:     cmp.Or(g.Backend.Size, g.CacheSize),
					GCPeriod:     time.Duration(cmp.Or(g.Backend.GCPeriod, g.GCPeriod)) * time.Second,
					Filename:     g.Backend.Filename,
					SaveInterval: time.Duration(g.Backend.SaveInterval) * time.Second,
					FileFormat:   g.Backend.FileFormat,
				})
				onClose = append(onClose, func() { backend.Close() })
			case "redis":
				minRetryBackoff := time.Duration(g.Backend.RedisMinRetryBackoff) * time.Millisecond
				if g.Backend.RedisMinRetryBackoff == -1 {
					minRetryBackoff = -1
				}
				maxRetryBackoff := time.Duration(g.Backend.RedisMaxRetryBackoff) * time.Millisecond
				if g.Backend.RedisMaxRetryBackoff == -1 {
					maxRetryBackoff = -1
				}
				var err error
				backend, err = rdns.NewRedisBackend(rdns.RedisBackendOptions{
					Network:         g.Backend.RedisNetwork,
					Address:         g.Backend.RedisAddress,
					Username:        g.Backend.RedisUsername,
					Password:        g.Backend.RedisPassword,
					DB:              g.Backend.RedisDB,
					KeyPrefix:       g.Backend.RedisKeyPrefix,
					MaxRetries:      g.Backend.RedisMaxRetries,
					MinRetryBackoff: minRetryBackoff,
					MaxRetryBackoff: maxRetryBackoff,
					SyncSet:         g.Backend.RedisSyncSet,
				})
				if err != nil {
					return err
				}
			default:
				return fmt.Errorf("unsupported cache backend %q", g.Backend.Type)
			}
			opt.Backend = backend
		}
		resolvers[id] = rdns.NewCache(id, gr[0], opt)
	case "prefetch":
		if len(gr) != 1 {
			return fmt.Errorf("type prefetch only supports one resolver in '%s'", id)
		}
		opt := rdns.PrefetchOptions{
			PrefetchWindow:    g.PrefetchWindow,
			PrefetchThreshold: g.PrefetchThreshold,
			PrefetchCacheSize: g.PrefetchCacheSize,
			PrefetchMaxItems:  g.PrefetchMaxItems,
		}
		resolvers[id] = rdns.NewPrefetch(id, gr[0], opt)
	case "response-blocklist-ip", "response-blocklist-cidr": // "response-blocklist-cidr" has been retired/renamed to "response-blocklist-ip"
		if len(gr) != 1 {
			return fmt.Errorf("type response-blocklist-ip only supports one resolver in '%s'", id)
		}
		if len(g.Blocklist) > 0 && len(g.BlocklistSource) > 0 {
			return fmt.Errorf("static blocklist can't be used with 'blocklist-source' in '%s'", id)
		}
		blocklistDB, err := buildIPBlocklistDB(id, g.BlocklistFormat, g.LocationDB, g.Blocklist, g.BlocklistSource)
		if err != nil {
			return err
		}
		edeTpl, err := rdns.NewEDNS0EDETemplate(g.EDNS0EDE.Code, g.EDNS0EDE.Text)
		if err != nil {
			return fmt.Errorf("failed to parse edn0 template in %q: %w", id, err)
		}
		opt := rdns.ResponseBlocklistIPOptions{
			BlocklistResolver: resolvers[g.BlockListResolver],
			BlocklistDB:       blocklistDB,
			BlocklistRefresh:  time.Duration(g.BlocklistRefresh) * time.Second,
			Filter:            g.Filter,
			Inverted:          g.Inverted,
			EDNS0EDETemplate:  edeTpl,
		}
		resolvers[id], err = rdns.NewResponseBlocklistIP(id, gr[0], opt)
		if err != nil {
			return err
		}
	case "response-blocklist-name":
		if len(gr) != 1 {
			return fmt.Errorf("type response-blocklist-name only supports one resolver in '%s'", id)
		}
		if len(g.Blocklist) > 0 && len(g.BlocklistSource) > 0 {
			return fmt.Errorf("static blocklist can't be used with 'blocklist-source' in '%s'", id)
		}
		blocklistDB, err := buildBlocklistDB(id, g.BlocklistFormat, g.Blocklist, g.BlocklistSource)
		if err != nil {
			return err
		}
		edeTpl, err := rdns.NewEDNS0EDETemplate(g.EDNS0EDE.Code, g.EDNS0EDE.Text)
		if err != nil {
			return fmt.Errorf("failed to parse edn0 template in %q: %w", id, err)
		}
		opt := rdns.ResponseBlocklistNameOptions{
			BlocklistResolver: resolvers[g.BlockListResolver],
			BlocklistDB:       blocklistDB,
			BlocklistRefresh:  time.Duration(g.BlocklistRefresh) * time.Second,
			Inverted:          g.Inverted,
			EDNS0EDETemplate:  edeTpl,
		}
		resolvers[id], err = rdns.NewResponseBlocklistName(id, gr[0], opt)
		if err != nil {
			return err
		}
	case "client-blocklist":
		if len(gr) != 1 {
			return fmt.Errorf("type client-blocklist only supports one resolver in '%s'", id)
		}
		if len(g.Blocklist) > 0 && len(g.BlocklistSource) > 0 {
			return fmt.Errorf("static blocklist can't be used with 'blocklist-source' in '%s'", id)
		}
		blocklistDB, err := buildIPBlocklistDB(id, g.BlocklistFormat, g.LocationDB, g.Blocklist, g.BlocklistSource)
		if err != nil {
			return err
		}
		opt := rdns.ClientBlocklistOptions{
			BlocklistResolver: resolvers[g.BlockListResolver],
			BlocklistDB:       blocklistDB,
			BlocklistRefresh:  time.Duration(g.BlocklistRefresh) * time.Second,
			Inverted:          g.Inverted,
			UseECS:            g.UseECS,
		}
		resolvers[id], err = rdns.NewClientBlocklist(id, gr[0], opt)
		if err != nil {
			return err
		}

	case "static-responder":
		edeTpl, err := rdns.NewEDNS0EDETemplate(g.EDNS0EDE.Code, g.EDNS0EDE.Text)
		if err != nil {
			return fmt.Errorf("failed to parse edn0 template in %q: %w", id, err)
		}
		opt := rdns.StaticResolverOptions{
			Answer:           g.Answer,
			NS:               g.NS,
			Extra:            g.Extra,
			RCode:            g.RCode,
			Truncate:         g.Truncate,
			EDNS0EDETemplate: edeTpl,
		}
		resolvers[id], err = rdns.NewStaticResolver(id, opt)
		if err != nil {
			return err
		}
	case "static-template":
		edeTpl, err := rdns.NewEDNS0EDETemplate(g.EDNS0EDE.Code, g.EDNS0EDE.Text)
		if err != nil {
			return fmt.Errorf("failed to parse edn0 template in %q: %w", id, err)
		}
		opt := rdns.StaticResolverOptions{
			Answer:           g.Answer,
			NS:               g.NS,
			Extra:            g.Extra,
			RCode:            g.RCode,
			Truncate:         g.Truncate,
			EDNS0EDETemplate: edeTpl,
		}
		resolvers[id], err = rdns.NewStaticTemplateResolver(id, opt)
		if err != nil {
			return err
		}
	case "response-minimize":
		if len(gr) != 1 {
			return fmt.Errorf("type response-minimize only supports one resolver in '%s'", id)
		}
		resolvers[id] = rdns.NewResponseMinimize(id, gr[0])
	case "response-collapse":
		if len(gr) != 1 {
			return fmt.Errorf("type response-collapse only supports one resolver in '%s'", id)
		}
		opt := rdns.ResponseCollapseOptions{
			NullRCode: g.NullRCode,
		}
		resolvers[id] = rdns.NewResponseCollapse(id, gr[0], opt)
	case "drop":
		resolvers[id] = rdns.NewDropResolver(id)
	case "rate-limiter":
		if len(gr) != 1 {
			return fmt.Errorf("type rate-limiter only supports one resolver in '%s'", id)
		}
		opt := rdns.RateLimiterOptions{
			Requests:      g.Requests,
			Window:        g.Window,
			Prefix4:       g.Prefix4,
			Prefix6:       g.Prefix6,
			LimitResolver: resolvers[g.LimitResolver],
		}
		resolvers[id] = rdns.NewRateLimiter(id, gr[0], opt)
	case "query-log":
		if len(gr) != 1 {
			return fmt.Errorf("type query-log only supports one resolver in '%s'", id)
		}
		opt := rdns.QueryLogResolverOptions{
			OutputFile:   g.OutputFile,
			OutputFormat: rdns.LogFormat(g.OutputFormat),
		}
		resolvers[id], err = rdns.NewQueryLogResolver(id, gr[0], opt)
		if err != nil {
			return fmt.Errorf("failed to initialize 'query-log': %w", err)
		}
	case "lua":
		// Determine script content: inline or from file
		script := g.LuaScript
		if g.LuaScriptSource != "" {
			b, err := os.ReadFile(g.LuaScriptSource)
			if err != nil {
				return fmt.Errorf("failed to read lua script '%s' for group '%s': %w", g.LuaScriptSource, id, err)
			}
			script = string(b)
		}
		if script == "" {
			return fmt.Errorf("group '%s' of type 'lua' requires 'lua-script' or 'lua-script-source'", id)
		}
		opt := rdns.LuaOptions{
			Script:    script,
			NoSandbox: g.LuaNoSandbox,
			Timeout:   time.Duration(g.LuaTimeout) * time.Second,
		}
		resolvers[id], err = rdns.NewLua(id, opt, gr...)
		if err != nil {
			return err
		}
	case "dnssec-validator":
		if len(gr) != 1 {
			return fmt.Errorf("type dnssec-validator only supports one resolver in '%s'", id)
		}
		var anchors []rdns.TrustAnchor
		for _, ta := range g.DNSSECTrustAnchors {
			anchors = append(anchors, rdns.TrustAnchor{
				Owner:      ta.Owner,
				KeyTag:     ta.KeyTag,
				Algorithm:  ta.Algorithm,
				DigestType: ta.DigestType,
				Digest:     ta.Digest,
			})
		}
		opt := rdns.DNSSECValidatorOptions{
			TrustAnchors:   anchors,
			TrustAnchorURL: g.DNSSECTrustAnchorURL,
			LogOnly:        g.DNSSECLogOnly,
		}
		resolvers[id], err = rdns.NewDNSSECValidator(id, gr[0], opt)
		if err != nil {
			return err
		}
	case "dns64":
		if len(gr) != 1 {
			return fmt.Errorf("type dns64 only supports one resolver in '%s'", id)
		}
		opt := rdns.DNS64Options{
			Prefixes: g.DNS64Prefix,
		}
		resolvers[id], err = rdns.NewDNS64(id, gr[0], opt)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported group type '%s' for group '%s'", g.Type, id)
	}
	return nil
}

// Instantiate a router object based on configuration and add to the map of resolvers by ID.
func instantiateRouter(id string, r router, resolvers map[string]rdns.Resolver) error {
	router := rdns.NewRouter(id)
	for _, route := range r.Routes {
		resolver, ok := resolvers[route.Resolver]
		if !ok {
			return fmt.Errorf("router '%s' references non-existent resolver or group '%s'", id, route.Resolver)
		}
		types := route.Types
		if route.Type != "" { // Support the deprecated "Type" by just adding it to "Types" if defined
			types = append(types, route.Type)
		}
		r, err := rdns.NewRoute(route.Name, route.Class, types, route.Weekdays, route.Before, route.After, route.Source, route.ECSSource, route.DoHPath, route.Listener, route.TLSServerName, resolver)
		if err != nil {
			return fmt.Errorf("failure parsing routes for router '%s' : %s", id, err.Error())
		}
		r.Invert(route.Invert)
		router.Add(r)
	}
	resolvers[id] = router
	return nil
}

// The blocklist database for a group, built from the rules given inline in the
// config, or from every source it names combined into one.
func buildBlocklistDB(id, format string, rules []string, sources []list) (rdns.BlocklistDB, error) {
	if len(rules) > 0 {
		return newBlocklistDB(list{Name: id, Format: format}, rules)
	}
	dbs := make([]rdns.BlocklistDB, 0, len(sources))
	for _, s := range sources {
		db, err := newBlocklistDB(s, nil)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		dbs = append(dbs, db)
	}
	return rdns.NewMultiDB(dbs...)
}

// The same for the databases that match on IP rather than name.
func buildIPBlocklistDB(id, format, locationDB string, rules []string, sources []list) (rdns.IPBlocklistDB, error) {
	if len(rules) > 0 {
		return newIPBlocklistDB(list{Name: id, Format: format}, locationDB, rules)
	}
	dbs := make([]rdns.IPBlocklistDB, 0, len(sources))
	for _, s := range sources {
		db, err := newIPBlocklistDB(s, locationDB, nil)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		dbs = append(dbs, db)
	}
	return rdns.NewMultiIPDB(dbs...)
}

// Loads a list from the rules given inline in the config, or from the file or
// URL it names.
func newBlocklistLoader(l list, rules []string) (rdns.BlocklistLoader, error) {
	loc, err := url.Parse(l.Source)
	if err != nil {
		return nil, err
	}
	if len(rules) > 0 {
		return rdns.NewStaticLoader(rules), nil
	}
	switch loc.Scheme {
	case "http", "https":
		opt := rdns.HTTPLoaderOptions{
			CacheDir:     l.CacheDir,
			AllowFailure: l.AllowFailure,
		}
		return rdns.NewHTTPLoader(l.Source, opt), nil
	case "":
		opt := rdns.FileLoaderOptions{
			AllowFailure: l.AllowFailure,
		}
		return rdns.NewFileLoader(l.Source, opt), nil
	default:
		return nil, fmt.Errorf("unsupported scheme '%s' in '%s'", loc.Scheme, l.Source)
	}
}

// The name a list is known by in logs and in the match it returns. EDE texts can
// send it to clients, so the parts of a URL that can have credentials are removed.
func listName(l list) string {
	if l.Name != "" {
		return l.Name
	}
	loc, err := url.Parse(l.Source)
	if err != nil || loc.Scheme == "" {
		return l.Source
	}
	return (&url.URL{Scheme: loc.Scheme, Host: loc.Host, Path: loc.Path}).String()
}

func newBlocklistDB(l list, rules []string) (rdns.BlocklistDB, error) {
	loader, err := newBlocklistLoader(l, rules)
	if err != nil {
		return nil, err
	}
	name := listName(l)
	switch l.Format {
	case "regexp", "":
		return rdns.NewRegexpDB(name, loader)
	case "domain":
		return rdns.NewDomainDB(name, loader)
	case "domain-subdomain":
		return rdns.NewDomainSubdomainDB(name, loader)
	case "domain-compact":
		return rdns.NewDomainCompactDB(name, loader)
	case "domain-subdomain-compact":
		return rdns.NewDomainSubdomainCompactDB(name, loader)
	case "hosts":
		return rdns.NewHostsDB(name, loader)
	case "mac":
		return rdns.NewMACDB(name, loader)
	default:
		return nil, fmt.Errorf("unsupported format '%s'", l.Format)
	}
}

func newIPBlocklistDB(l list, locationDB string, rules []string) (rdns.IPBlocklistDB, error) {
	loader, err := newBlocklistLoader(l, rules)
	if err != nil {
		return nil, err
	}
	name := listName(l)
	switch l.Format {
	case "cidr", "":
		return rdns.NewCidrDB(name, loader)
	case "location":
		return rdns.NewGeoIPDB(name, loader, locationDB)
	case "asn":
		return rdns.NewASNDB(name, loader, locationDB)
	default:
		return nil, fmt.Errorf("unsupported format '%s'", l.Format)
	}
}

func networkForIPVersion(base string, ipVersion int) string {
	if ipVersion == 0 {
		return base
	}
	return base + strconv.Itoa(ipVersion)
}

// netnsRetryInterval is how long the supervisor waits before retrying a
// listener that failed to build or start while its namespace is present. It
// matches the retry cadence used for listeners that aren't bound to a
// namespace.
const netnsRetryInterval = time.Second

// netnsReadyTimeout is the longest the supervisor waits for a namespace that
// just appeared to become fully set up (see waitNetNSReady) before trying to
// start the listener anyway. Normally the wait completes within a few
// milliseconds; the timeout only matters in pathological cases such as a
// stray non-namespace file under /var/run/netns.
const netnsReadyTimeout = time.Second

// waitNetNSReady is rdns.WaitNetNSReady, indirected so tests can stub it out.
var waitNetNSReady = rdns.WaitNetNSReady

// superviseNetNSListener gates a listener on the presence of a network
// namespace. When the namespace appears, build is called and the resulting
// listener is started; when it disappears, the listener is stopped. A fresh
// instance is constructed on each cycle because some listener types
// (http.Server-backed) cannot be restarted after Shutdown.
func superviseNetNSListener(id, nsName string, build func() (rdns.Listener, error)) {
	events, cancel, err := rdns.SubscribeNetNS(nsName)
	if err != nil {
		rdns.Log.Error("netns watcher unavailable, listener disabled", "id", id, "error", err)
		return
	}
	defer cancel()
	runNetNSSupervisor(id, nsName, events, build)
}

// runNetNSSupervisor drives the listener lifecycle off namespace state events.
// It builds and starts the listener when the namespace is present, stops it
// when the namespace goes away, and retries on a timer when a build or start
// fails (or the listener exits) while the namespace is still present, so a
// transient failure such as a temporarily-bound address doesn't leave the
// listener down until the namespace happens to flap.
func runNetNSSupervisor(id, nsName string, events <-chan rdns.NetNSState, build func() (rdns.Listener, error)) {
	var (
		ln       rdns.Listener
		startErr chan error
		present  bool
		retryC   <-chan time.Time // non-nil while a (re)start is pending
	)

	launch := func() {
		retryC = nil
		inner, err := build()
		if err != nil {
			rdns.Log.Warn("failed to build listener, retrying", "id", id, "error", err)
			retryC = time.After(netnsRetryInterval)
			return
		}
		ln = inner
		startErr = make(chan error, 1)
		go func(l rdns.Listener, done chan error) {
			done <- l.Start()
		}(ln, startErr)
	}

	for {
		select {
		case state, ok := <-events:
			if !ok {
				return
			}
			switch state {
			case rdns.NetNSPresent:
				present = true
				if ln != nil {
					continue
				}
				rdns.Log.Info("netns present, starting listener", "netns", nsName, "id", id)
				// "ip netns add" creates the namespace file before mounting
				// the actual namespace onto it, and the inotify event fires on
				// the former. Wait for the mount so the listener doesn't try
				// to bind into the placeholder. On error (namespace deleted
				// again, timeout, ...) still attempt the start: a failure
				// there is visible to the user and retried on a timer.
				if err := waitNetNSReady(nsName, netnsReadyTimeout); err != nil {
					rdns.Log.Warn("netns not ready", "netns", nsName, "id", id, "error", err)
				}
				launch()
			case rdns.NetNSAbsent:
				present = false
				retryC = nil // namespace is gone; cancel any pending retry
				if ln == nil {
					rdns.Log.Warn("netns not present, waiting", "netns", nsName, "id", id)
					continue
				}
				rdns.Log.Warn("netns gone, stopping listener", "netns", nsName, "id", id)
				stopNetNSListener(id, ln, startErr)
				ln = nil
				startErr = nil
			}
		case err := <-startErr:
			startErr = nil
			ln = nil
			if err != nil {
				rdns.Log.Warn("listener exited", "id", id, "error", err)
			}
			// The listener stopped on its own while the namespace is still
			// present (crash or transient bind failure); retry on a timer.
			if present {
				retryC = time.After(netnsRetryInterval)
			}
		case <-retryC:
			retryC = nil
			if present && ln == nil {
				rdns.Log.Info("retrying listener start", "netns", nsName, "id", id)
				launch()
			}
		}
	}
}

// stopNetNSListener stops a running listener and waits for its Start
// goroutine to return. Stop is retried on a short interval because for some
// listener types it is a no-op until the listener is actually serving: a
// dns.Server's Shutdown returns "server not started" before it begins
// serving, and a freshly-built DoQ listener isn't bound yet. A single early
// Stop would then leave Start serving forever and this call blocking on its
// result. Gives up after a few seconds so a listener that refuses to stop
// can't wedge the supervisor permanently.
func stopNetNSListener(id string, ln rdns.Listener, startErr <-chan error) {
	const (
		retryInterval = 100 * time.Millisecond
		maxAttempts   = 30
	)
	for attempt := 0; ; attempt++ {
		if err := ln.Stop(); err != nil {
			rdns.Log.Warn("error stopping listener", "id", id, "error", err)
		}
		select {
		case err := <-startErr:
			rdns.Log.Debug("listener stopped", "id", id, "error", err)
			return
		case <-time.After(retryInterval):
			if attempt >= maxAttempts {
				rdns.Log.Error("listener did not stop, abandoning", "id", id)
				return
			}
		}
	}
}

// buildNetNS constructs the namespace target for a listener or resolver from the
// netns and xsocket options. The two are mutually exclusive; nil is returned
// when neither is configured.
func buildNetNS(name, xsocket string) (*rdns.NetNS, error) {
	if name != "" && xsocket != "" {
		return nil, errors.New("'netns' and 'xsocket' are mutually exclusive")
	}
	if name == "" && xsocket == "" {
		return nil, nil
	}
	return &rdns.NetNS{Name: name, XSocket: xsocket}, nil
}

func printVersion() {
	b := rdns.CurrentBuild()
	fmt.Println("Version: ", b.Version)
	if b.Commit != "" {
		fmt.Println("Commit:  ", b.Commit)
	}
	if b.Date != "" {
		fmt.Println("Built:   ", b.Date)
	}
	fmt.Println("Go:      ", runtime.Version())
	fmt.Println("OS/Arch: ", runtime.GOOS+"/"+runtime.GOARCH)
}
