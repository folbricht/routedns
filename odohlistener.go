package rdns

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/cisco/go-hpke"
	odoh "github.com/cloudflare/odoh-go"
	"github.com/miekg/dns"
)

const (
	// HPKE constants
	kemID  = hpke.DHKEM_X25519
	kdfID  = hpke.KDF_HKDF_SHA256
	aeadID = hpke.AEAD_AESGCM128

	defaultSeedLength = 32
)

// ODoHListener is an Oblivious DNS over HTTPS listener.
type ODoHListener struct {
	id          string
	addr        string
	proxyClient *http.Client // Client for proxy forwarding if acting as ODoH proxy
	doh         *DoHListener
	config      []byte

	r           Resolver // Forwarding DNS queries if acting as ODoH Target
	opt         ODoHListenerOptions
	odohKeyPair odoh.ObliviousDoHKeyPair
}

type ODoHListenerOptions struct {
	ListenOptions

	OdohMode  string
	AllowDoH  bool
	KeySeed   string
	TLSConfig *tls.Config
}

var _ Listener = &ODoHListener{}

// NewODoHListener returns an instance of an oblivious DNS-over-HTTPS listener.
func NewODoHListener(id, addr string, opt ODoHListenerOptions, resolver Resolver) (*ODoHListener, error) {
	keyPair, err := getKeyPair(opt)
	if err != nil {
		return nil, fmt.Errorf("failed to generate HPKE key pair: %w", err)
	}

	proxyTransport := http.DefaultTransport.(*http.Transport).Clone()
	proxyTransport.MaxResponseHeaderBytes = maxDoHResponseHeaderSize

	configSet := odoh.CreateObliviousDoHConfigs([]odoh.ObliviousDoHConfig{keyPair.Config})
	l := &ODoHListener{
		id:   id,
		addr: addr,
		r:    resolver,
		opt:  opt,
		proxyClient: &http.Client{
			Timeout: dohServerTimeout, // Includes the time to read the response
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: proxyTransport,
		},
		odohKeyPair: keyPair,
		config:      configSet.Marshal(),
	}

	mux := http.NewServeMux()
	switch opt.OdohMode {
	case "dual":
		mux.HandleFunc(ODOH_PROXY_PATH, l.ODoHproxyHandler)
		mux.HandleFunc(ODOH_QUERY_PATH, l.ODoHqueryHandler)
		mux.HandleFunc(ODOH_CONFIG_PATH, l.configHandler)
	case "proxy":
		mux.HandleFunc(ODOH_PROXY_PATH, l.ODoHproxyHandler)
	case "target", "":
		mux.HandleFunc(ODOH_QUERY_PATH, l.ODoHqueryHandler)
		mux.HandleFunc(ODOH_CONFIG_PATH, l.configHandler)
	}

	dohOpt := DoHListenerOptions{
		TLSConfig:     opt.TLSConfig,
		ListenOptions: opt.ListenOptions,
		customMux:     allowedNetHandler(opt.AllowedNet, mux),
	}
	dohListen, err := NewDoHListener(id, addr, dohOpt, resolver)
	if err != nil {
		return nil, fmt.Errorf("failed to spawn DoH listener:  %w", err)
	}

	l.doh = dohListen
	return l, nil
}

func (s *ODoHListener) Start() error {
	return s.doh.Start()
}

func (s *ODoHListener) Stop() error {
	return s.doh.Stop()
}

func (s *ODoHListener) ODoHproxyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "only POST allowed", http.StatusMethodNotAllowed)
		return
	}
	contentType := r.Header.Get("Content-Type")
	if contentType == "" || contentType != ODOH_CONTENT_TYPE {
		http.Error(w, "invalid or missing Content-Type", http.StatusBadRequest)
		return
	}

	host := r.URL.Query().Get("targethost")
	if host == "" {
		http.Error(w, "no targethost specified", http.StatusBadRequest)
		return
	}

	if len(host) > 253 || !regexp.MustCompile(`^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$`).MatchString(host) {
		http.Error(w, "invalid targethost", http.StatusBadRequest)
		return
	}

	path := r.URL.Query().Get("targetpath")
	if path == "" || len(path) > 1024 || !strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
		http.Error(w, "invalid targetpath", http.StatusBadRequest)
		return
	}

	b, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}

	Log.Debug("forwarding query to ODoH target",
		"id", s.id,
		"client", r.RemoteAddr,
		"target", host,
	)
	response, err := forwardProxyRequest(r.Context(), s.proxyClient, host, path, b, contentType)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		http.Error(w, http.StatusText(response.StatusCode), response.StatusCode)
		return
	}
	if response.Header.Get("Content-Type") != ODOH_CONTENT_TYPE {
		http.Error(w, "unexpected response content type from target", http.StatusBadGateway)
		return
	}

	// Read all of it first. Data from the target would be buffered otherwise if the
	// client is slow.
	b, err = readBoundedBody(response.Body, maxDoHResponseSize)
	if err != nil {
		http.Error(w, "failed to read response from target", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", ODOH_CONTENT_TYPE)
	_, _ = w.Write(b)
}

func forwardProxyRequest(ctx context.Context, client *http.Client, host string, path string, body []byte, contentType string) (*http.Response, error) {
	url := &url.URL{
		Scheme: "https",
		Host:   host,
		Path:   path,
	}
	targetURL := url.String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		Log.Error("Failed creating target POST request", "error", err)
		return nil, errors.New("failed creating target POST request")
	}
	req.Header.Set("Content-Type", contentType)
	return client.Do(req)
}

func (s *ODoHListener) ODoHqueryHandler(w http.ResponseWriter, r *http.Request) {
	// The oblivious and the plain DoH path publish one set of metrics under the
	// listener id, so a dual-mode listener counts both in the same place.
	metrics := s.doh.metrics

	qHeader := r.Header.Get("Content-Type")
	if r.Method != http.MethodPost || qHeader == DOH_CONTENT_TYPE {
		if s.opt.AllowDoH {
			Log.Debug("forwarding DoH query", "id", s.id)
			s.doh.dohHandler(w, r)
			return
		} else {
			Log.Debug("DoH queries disabled, dropping DoH message", "id", s.id)
			metrics.err.Add("contenttype", 1)
			http.Error(w, "only contentType oblivious-dns-message allowed", http.StatusMethodNotAllowed)
			return
		}
	}

	if qHeader != ODOH_CONTENT_TYPE {
		metrics.err.Add("contenttype", 1)
		http.Error(w, "only contentType oblivious-dns-message allowed", http.StatusMethodNotAllowed)
		return
	}
	metrics.query.Add(1)
	b, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		metrics.err.Add("read", 1)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	msg, err := unmarshalODoHMessage(b)
	if err != nil {
		metrics.err.Add("unmarshal", 1)
		http.Error(w, "error while parsing oblivious query", http.StatusBadRequest)
		return
	}

	obliviousQuery, responseContext, err := decryptODoHQuery(s.odohKeyPair, msg)
	if err != nil {
		metrics.err.Add("decrypt", 1)
		http.Error(w, "error while decrypting oblivious query", http.StatusBadRequest)
		return
	}

	q := &dns.Msg{}
	if q.Unpack(obliviousQuery.Message()) != nil {
		metrics.err.Add("unpack", 1)
		http.Error(w, "unpacking oblivious query failed", http.StatusBadRequest)
		return
	}

	ci := ClientInfo{
		Listener:     s.id,
		Protocol:     "odoh",
		ListenerAddr: s.addr,
	}
	if r.TLS != nil {
		ci.TLSServerName = r.TLS.ServerName
	}
	log := logger(s.id, q, ci)

	if err := validateQuery(q); err != nil {
		metrics.err.Add("invalidquery", 1)
		log.Warn("dropping invalid query", "error", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	log.Debug("received query")

	a, err := s.r.Resolve(q, ci)
	if err != nil {
		metrics.err.Add("resolve", 1)
		log.Warn("failed to resolve", "error", err)
		a = servfail(q)
	}

	// A nil response from the resolvers means "drop", return blank response
	if a == nil {
		metrics.drop.Add(1)
		w.WriteHeader(http.StatusForbidden)
		return
	}

	// Name servers must compress responses (RFC 1123 6.1.2.4)
	a.Compress = true
	stripEDNS0(q, a)

	metrics.response.Add(rCode(a), 1)
	// The buffer only has to last until the response is encrypted below, which
	// copies what it is given.
	p, bufPtr, err := packToPool(a)
	if err != nil {
		metrics.err.Add("pack", 1)
		log.Error("failed to encode response", "error", err)
		if p, bufPtr, err = packServfail(q, false); err != nil {
			return
		}
	}
	defer putPackBuf(bufPtr)

	response := odoh.CreateObliviousDNSResponse(p, odohPadLen(p, ResponsePaddingBlockSize))
	obliviousResponse, err := responseContext.EncryptResponse(response)
	if err != nil {
		metrics.err.Add("encrypt", 1)
		http.Error(w, "failed to encrypt oblivious response", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", ODOH_CONTENT_TYPE)
	_, _ = w.Write(obliviousResponse.Marshal())
}

func (s *ODoHListener) String() string {
	return s.id
}

func (s *ODoHListener) configHandler(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write(s.config)
}

func getKeyPair(opt ODoHListenerOptions) (odoh.ObliviousDoHKeyPair, error) {
	var seed []byte
	var err error
	if opt.KeySeed != "" {
		seed, err = hex.DecodeString(opt.KeySeed)
		if err != nil {
			return odoh.ObliviousDoHKeyPair{}, fmt.Errorf("failed to read key seed: %w", err)
		}
	} else {
		seed = make([]byte, defaultSeedLength)
		if _, err := rand.Read(seed); err != nil {
			return odoh.ObliviousDoHKeyPair{}, fmt.Errorf("failed to generate random seed: %w", err)
		}
	}
	return odoh.CreateKeyPairFromSeed(kemID, kdfID, aeadID, seed)
}
