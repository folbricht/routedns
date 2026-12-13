package rdns

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"github.com/pion/dtls/v4"
	"github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
)

// PSK is a DTLS pre-shared key and the identity presented alongside it. Used
// as an alternative to certificates, typically with constrained devices that
// can't do a full certificate exchange.
type PSK struct {
	// Key is the shared secret itself.
	Key []byte

	// Identity names the key so the server can select the right one. Required
	// for clients, which send it during the handshake. Servers have a single
	// key and accept any identity, they don't use this.
	Identity string
}

// pskCipherSuites are the suites used with a pre-shared key. They have to be
// selected explicitly: pion's default list holds only certificate suites for
// DTLS 1.2, so peers limited to that version would have no suite in common.
//
// The first two are for DTLS 1.3, where the suite is independent of the key
// exchange and connections between RouteDNS peers have forward secrecy. The
// one with SHA384 is left out because it needs a key set up for that hash.
//
// The rest are for DTLS 1.2. The ECDHE suites come first because they are the
// only ones that provide forward secrecy. The others derive their keys from
// the shared secret alone, so anyone who later obtains the key can decrypt
// traffic captured earlier, and the key sits in a config file for its whole
// lifetime. A server picks the first entry of this list that it also supports,
// so peers that can do ECDHE get forward secrecy while constrained ones still
// negotiate a suite further down.
var pskCipherSuites = []ciphersuite.ID{
	ciphersuite.TLS_AES_128_GCM_SHA256,
	ciphersuite.TLS_CHACHA20_POLY1305_SHA256,

	ciphersuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256,
	ciphersuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256,
	ciphersuite.TLS_PSK_WITH_AES_128_GCM_SHA256,
	ciphersuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256,
	ciphersuite.TLS_PSK_WITH_AES_128_CCM,
	ciphersuite.TLS_PSK_WITH_AES_128_CCM_8,
	ciphersuite.TLS_PSK_WITH_AES_256_CCM_8,
	ciphersuite.TLS_PSK_WITH_AES_128_CBC_SHA256,
}

// recommendedPSKLength is the key size the documentation suggests generating.
// Shorter keys are allowed, since embedded peers sometimes use them, but they
// are the only thing authenticating the connection so a short one is worth
// pointing out.
const recommendedPSKLength = 16

// validatePSK checks a pre-shared key. Certificates and a PSK are mutually
// exclusive here: pion can offer both, but the mix makes it unclear which one
// a peer actually used, so a config asking for both is rejected instead.
func validatePSK(psk *PSK, crtFile, keyFile string) error {
	if len(psk.Key) == 0 {
		return errors.New("psk must not be empty")
	}
	// A half-specified certificate counts as well, it would be dropped without
	// a word otherwise.
	if crtFile != "" || keyFile != "" {
		return errors.New("psk cannot be combined with a certificate and key, they are alternatives")
	}
	if len(psk.Key) < recommendedPSKLength {
		Log.Warn("psk is shorter than recommended",
			"bytes", len(psk.Key), "recommended", recommendedPSKLength)
	}
	return nil
}

// DTLSServerConfig is a convenience function that builds the options for DTLS servers
// based on common options and certificate+key files. A non-nil psk configures
// pre-shared key authentication instead of certificates.
func DTLSServerConfig(caFile, crtFile, keyFile string, mutualTLS bool, psk *PSK) ([]dtls.ServerOption, error) {
	if mutualTLS && caFile == "" {
		return nil, errors.New("mutual-tls requires a ca to be configured to verify client certificates")
	}
	// A PSK handshake never carries a client certificate, so requiring one
	// leaves a listener that starts up but fails every handshake.
	if mutualTLS && psk != nil {
		return nil, errors.New("psk cannot be combined with mutual-tls, a pre-shared key handshake has no client certificate")
	}
	var opts []dtls.ServerOption
	if mutualTLS {
		opts = append(opts, dtls.WithClientAuth(dtls.RequireAndVerifyClientCert))
	}
	if caFile != "" {
		certPool, err := loadCertPool(caFile)
		if err != nil {
			return nil, err
		}
		opts = append(opts, dtls.WithClientCAs(certPool))
	}
	if crtFile != "" && keyFile != "" {
		crt, err := tls.LoadX509KeyPair(crtFile, keyFile)
		if err != nil {
			return nil, err
		}
		opts = append(opts, dtls.WithCertificates(crt))
	}
	if psk != nil {
		if err := validatePSK(psk, crtFile, keyFile); err != nil {
			return nil, err
		}
		// There is only one key, use it for whichever identity the client has
		selectPSK := func(identities [][]byte) (*dtls.PSK, error) {
			if len(identities) == 0 {
				return nil, nil
			}
			return &dtls.PSK{Identity: identities[0], Key: psk.Key}, nil
		}
		opts = append(opts, dtls.WithPSK(nil, selectPSK), dtls.WithCipherSuites(pskCipherSuites...))
	}
	return opts, nil
}

// DTLSClientConfig is a convenience function that builds the options for DTLS clients
// based on common options and certificate+key files. The name in the server certificate
// has to match serverName, or the address of the server if it's empty. A non-nil psk
// configures pre-shared key authentication instead of certificates.
func DTLSClientConfig(caFile, crtFile, keyFile, serverName string, psk *PSK) ([]dtls.ClientOption, error) {
	var opts []dtls.ClientOption
	if serverName != "" {
		opts = append(opts, dtls.WithServerName(serverName))
	}

	// Add client key/cert if provided
	if crtFile != "" && keyFile != "" {
		crt, err := tls.LoadX509KeyPair(crtFile, keyFile)
		if err != nil {
			return nil, err
		}
		opts = append(opts, dtls.WithCertificates(crt))
	}

	// Load custom CA set if provided
	if caFile != "" {
		certPool, err := loadCertPool(caFile)
		if err != nil {
			return nil, err
		}
		opts = append(opts, dtls.WithRootCAs(certPool))
	}
	if psk != nil {
		if psk.Identity == "" {
			return nil, errors.New("psk-identity is required when using a psk on a resolver")
		}
		if err := validatePSK(psk, crtFile, keyFile); err != nil {
			return nil, err
		}
		offerPSK := func() ([]dtls.PSK, error) {
			return []dtls.PSK{{Identity: []byte(psk.Identity), Key: psk.Key}}, nil
		}
		opts = append(opts, dtls.WithPSK(offerPSK, nil), dtls.WithCipherSuites(pskCipherSuites...))
	}
	return opts, nil
}

// loadCertPool reads the CA certificates in a PEM file.
func loadCertPool(caFile string) (*x509.CertPool, error) {
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	certPool := x509.NewCertPool()
	if ok := certPool.AppendCertsFromPEM(b); !ok {
		return nil, fmt.Errorf("no CA certificates found in %s", caFile)
	}
	return certPool, nil
}
