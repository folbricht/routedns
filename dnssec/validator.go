package dnssec

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/miekg/dns"
)

var (
	ErrNoSignature          = errors.New("dnssec: no RRSIG for RRset")
	ErrNoKey                = errors.New("dnssec: no matching DNSKEY")
	ErrSignatureInvalid     = errors.New("dnssec: signature verification failed")
	ErrSignatureExpired     = errors.New("dnssec: RRSIG outside its validity period")
	ErrDSMismatch           = errors.New("dnssec: DNSKEY doesn't match DS")
	ErrNoTrustAnchor        = errors.New("dnssec: no trust anchor")
	ErrInsecureDelegation   = errors.New("dnssec: insecure delegation")
	ErrSignerOutOfBailiwick = errors.New("dnssec: RRSIG signer name out of bailiwick")
	ErrDenialOfExistence    = errors.New("dnssec: denial of existence not proven")
	ErrLimitExceeded        = errors.New("dnssec: too much work to validate response")
	ErrRcode                = errors.New("dnssec: response code can't be validated")
)

// Limits on the work done for a single response. A malicious zone can make it
// arbitrarily expensive otherwise (CVE-2023-50387, CVE-2023-50868).
const (
	maxLookups   = 100 // DNS queries
	maxCryptoOps = 256 // Signature verifications and hashes
	maxAliases   = 20  // CNAME and DNAME redirections

	maxLookupTime = 5 * time.Second // No more DNS queries are started after that
)

// Limits on the DNSKEY RRset of a zone, since all of its keys are cached.
const (
	maxZoneKeys     = 32
	maxZoneKeysSize = 16 << 10 // Names and encoded public keys
)

type Validator struct {
	ks      *keystore
	anchors map[string][]*dns.DS

	now      func() time.Time
	resolver func(q *dns.Msg) (*dns.Msg, error)
}

type ValidatorOption func(*Validator)

// WithTime allows tests to set the current time. Defaults to time.Now
func WithTime(f func() time.Time) ValidatorOption {
	return func(v *Validator) {
		v.now = f
	}
}

// WithResolver sets a function the validator uses to resolve DNSSEC records
// as needed. It is strongly recommended to set this. Defaults to using
// plain UDP with Cloudflare DNS.
func WithResolver(f func(q *dns.Msg) (*dns.Msg, error)) ValidatorOption {
	return func(v *Validator) {
		v.resolver = f
	}
}

func NewValidator(opts ...ValidatorOption) *Validator {
	v := &Validator{
		anchors: make(map[string][]*dns.DS),
		now:     time.Now,
		resolver: func(q *dns.Msg) (*dns.Msg, error) {
			return dns.Exchange(q, "1.1.1.1:53")
		},
	}
	for _, opt := range opts {
		opt(v)
	}
	v.ks = newKeystore(v.now)
	return v
}

// SetAnchor adds a trust anchor to the validator. Typically the owner would be "." for the root key,
// but other anchors on sub-domains can be set as well, which are then used for names below those.
// Must not be called concurrently with Validate.
func (v *Validator) SetAnchor(owner string, tag uint16, alg, digestType uint8, digest string) {
	owner = dns.CanonicalName(owner)
	ds := &dns.DS{
		Hdr: dns.RR_Header{
			Name:   owner,
			Rrtype: dns.TypeDS,
			Class:  dns.ClassINET,
			Ttl:    math.MaxUint32,
		},
		KeyTag:     tag,
		Algorithm:  alg,
		DigestType: digestType,
		Digest:     strings.ToUpper(digest),
	}
	v.anchors[owner] = append(v.anchors[owner], ds)
}

// validation is the state of validating a single response.
type validation struct {
	*Validator

	resolver func(q *dns.Msg) (*dns.Msg, error)

	// Authority section of the response
	ns       []dns.RR
	nsRRsets map[rrsetKey][]dns.RR
	nsSigs   map[rrsetKey][]*dns.RRSIG
	signers  map[rrsetKey]string // Set by nsSigners()

	keys         map[string][]*dns.DNSKEY // Keys of zones looked up for this response
	usedCache    bool                     // Set if keys from the cache were used
	skipCache    bool                     // Don't use keys from the cache
	lookupFailed bool                     // Set if a DNS query got no response

	noDS      map[string]bool // Names without DS, true if it's an insecure delegation
	hashes    map[nsec3Hash]string
	lookups   int       // Remaining DNS queries
	deadline  time.Time // For starting DNS queries
	cryptoOps int       // Remaining signature verifications and hashes
}

func (v *Validator) newValidation(ns []dns.RR) *validation {
	rrsets, sigs := groupRRsByTypeAndName(ns)
	return &validation{
		Validator: v,
		resolver:  v.resolver,
		ns:        ns,
		nsRRsets:  rrsets,
		nsSigs:    sigs,
		keys:      make(map[string][]*dns.DNSKEY),
		noDS:      make(map[string]bool),
		hashes:    make(map[nsec3Hash]string),
		lookups:   maxLookups,
		deadline:  v.now().Add(maxLookupTime),
		cryptoOps: maxCryptoOps,
	}
}

// spendCryptoOp fails once the limit for the response is reached.
func (v *validation) spendCryptoOp() error {
	if v.cryptoOps <= 0 {
		return ErrLimitExceeded
	}
	v.cryptoOps--
	return nil
}

// Validate checks the DNSSEC signatures in a DNS response message.
// It groups the answer section into RRsets and validates those that answer the
// question, including aliases, against a chain of trust. If there are none, the
// response must prove that there is no answer. Other records in the answer section
// are ignored, and removed unless validation fails. Returns ErrInsecureDelegation
// if any part of the response is from a provably unsigned zone and the rest is
// valid. Otherwise, the TTLs in a valid response are limited to what the signatures
// allow, and records that aren't authenticated are removed from the authority
// section. Only NOERROR and NXDOMAIN responses can be valid.
func (v *Validator) Validate(answer *dns.Msg) error {
	return v.ValidateWithResolver(answer, v.resolver)
}

// ValidateWithResolver is like Validate, but uses the given function to resolve the
// DNSSEC records needed for this response. The keys of zones are still cached for all
// responses. Since resolvers can return different keys for a zone, those in the cache
// aren't used to reject a response.
func (v *Validator) ValidateWithResolver(answer *dns.Msg, resolver func(q *dns.Msg) (*dns.Msg, error)) error {
	if len(answer.Question) == 0 {
		return fmt.Errorf("%w: response has no question", ErrDenialOfExistence)
	}
	// This includes the extended RCODE, the one in the header can still be
	// NOERROR or NXDOMAIN.
	if answer.Rcode != dns.RcodeSuccess && answer.Rcode != dns.RcodeNameError {
		return fmt.Errorf("%w: %d", ErrRcode, answer.Rcode)
	}
	val := v.newValidation(answer.Ns)
	val.resolver = resolver
	err := val.validate(answer)
	if err != nil && val.usedCache && !val.lookupFailed && !errors.Is(err, ErrInsecureDelegation) && !errors.Is(err, ErrLimitExceeded) {
		// The cached keys could be from a resolver with another version of the zone, or
		// outdated. Try again without them, but within the same limits. That includes
		// failed lookups, since the zone that is in the cache might not be signed here
		// and its server might not support DS. Not if there was no response, since that
		// can take a long time.
		val.skipCache = true
		val.signers = nil
		err = val.validate(answer)
	}
	return err
}

// validate the response as described in Validate. It is not modified if that fails,
// other than lowering the TTL of records with a valid signature.
func (v *validation) validate(answer *dns.Msg) error {
	qtype := answer.Question[0].Qtype
	rrsets, sigs := groupRRsByTypeAndName(answer.Answer)
	name, answered, related, synthesized := v.followAliases(rrsets, answer.Question[0].Name, qtype)

	// An insecure RRset must not hide a bogus one, so look at all of them
	// before reporting it.
	var insecure error
	for key, rrset := range rrsets {
		if synthesized[key] || !related[key] {
			continue
		}
		err := v.validateAnswerRRset(key, rrset, sigs[key])
		if errors.Is(err, ErrInsecureDelegation) {
			insecure = err
		} else if err != nil {
			return err
		}
	}

	if !answered || answer.Rcode == dns.RcodeNameError {
		if err := v.validateDenial(name, qtype, answer.Rcode); err != nil {
			return err
		}
	}
	answer.Answer = removeUnrelated(answer.Answer, related)
	if insecure == nil {
		answer.Ns = v.authenticatedNs()
	}
	return insecure
}

// removeUnrelated returns the records in the related RRsets and their signatures.
// Clients that don't look at the names would take the others for an answer too.
func removeUnrelated(answer []dns.RR, related map[rrsetKey]bool) []dns.RR {
	var out []dns.RR
	for _, rr := range answer {
		if related[keyOf(rr)] {
			out = append(out, rr)
		}
	}
	return out
}

// nsSigners returns the names of the zones that signed the RRsets in the
// authority section, without those that aren't valid. Nothing in there should be
// expanded from a wildcard, see isWildcardExpansion.
func (v *validation) nsSigners() map[rrsetKey]string {
	if v.signers == nil {
		v.signers = make(map[rrsetKey]string)
		for key, rrset := range v.nsRRsets {
			sig, err := v.verifyRRset(rrset, v.nsSigs[key])
			if err == nil && !isWildcardExpansion(sig) {
				v.signers[key] = dns.CanonicalName(sig.SignerName)
			}
		}
	}
	return v.signers
}

// authenticatedNs returns the valid records in the authority section.
func (v *validation) authenticatedNs() []dns.RR {
	var ns []dns.RR
	for _, rr := range v.ns {
		if _, ok := v.nsSigners()[keyOf(rr)]; ok {
			ns = append(ns, rr)
		}
	}
	return ns
}

// followAliases follows the CNAME and DNAME records in an answer, starting at
// qname. It returns the name at the end of the chain and whether there are
// records of type qtype for it, as well as the RRsets in the chain including
// the answer, and the CNAMEs that were synthesized from a DNAME. Those aren't
// signed (RFC 6672 §5.3.1), the DNAME is.
func (v *Validator) followAliases(rrsets map[rrsetKey][]dns.RR, qname string, qtype uint16) (name string, answered bool, related, synthesized map[rrsetKey]bool) {
	name = dns.CanonicalName(qname)
	related = make(map[rrsetKey]bool)
	synthesized = make(map[rrsetKey]bool)

	// Limited in case the aliases form a loop
	for range maxAliases + 1 {
		var target string
		cnameKey := rrsetKey{name: name, rrtype: dns.TypeCNAME}
		cname := rrsets[cnameKey]
		if len(cname) > 0 {
			target = dns.CanonicalName(cname[0].(*dns.CNAME).Target)
		}
		if dnameKey, t, ok := v.dnameTarget(rrsets, name); ok {
			if len(cname) == 1 && target == t {
				synthesized[cnameKey] = true
			}
			related[dnameKey] = true
			target = t
		}
		if hasRRset(rrsets, name, qtype) {
			for key := range rrsets {
				if key.name == name && (key.rrtype == qtype || qtype == dns.TypeANY) {
					related[key] = true
				}
			}
			return name, true, related, synthesized
		}
		if target == "" {
			break
		}
		if len(cname) > 0 {
			related[cnameKey] = true
		}
		name = target
	}
	return name, false, related, synthesized
}

// dnameTarget returns the key of the DNAME above name, if there is one in
// rrsets, and the name it redirects to. Those above the closest trust anchor
// don't apply to name. There's no redirect if the new name would be too long
// (RFC 6672 §2.2).
func (v *Validator) dnameTarget(rrsets map[rrsetKey][]dns.RR, name string) (rrsetKey, string, bool) {
	top := max(dns.CountLabel(v.closestAnchor(name, false)), 1)
	for n := dns.CountLabel(name) - 1; n >= top; n-- {
		key := rrsetKey{name: lastNLabels(name, n), rrtype: dns.TypeDNAME}
		if dname := rrsets[key]; len(dname) > 0 {
			target := strings.TrimSuffix(name, key.name) + dname[0].(*dns.DNAME).Target
			if _, ok := dns.IsDomainName(target); !ok {
				break
			}
			return key, dns.CanonicalName(target), true
		}
	}
	return rrsetKey{}, "", false
}

func hasRRset(rrsets map[rrsetKey][]dns.RR, name string, rrtype uint16) bool {
	if rrtype != dns.TypeANY {
		return len(rrsets[rrsetKey{name: name, rrtype: rrtype}]) > 0
	}
	for key := range rrsets {
		if key.name == name {
			return true
		}
	}
	return false
}

// validateAnswerRRset validates an RRset from the answer section. If it is not
// signed, it has to be from a provably unsigned zone.
func (v *validation) validateAnswerRRset(key rrsetKey, rrset []dns.RR, sigs []*dns.RRSIG) error {
	if len(sigs) > 0 {
		return v.validateRRset(rrset, sigs)
	}
	if err := v.checkInsecureDelegation(key.name); err != nil {
		return err
	}
	return fmt.Errorf("%w: %s/%s", ErrNoSignature, key.name, dns.TypeToString[key.rrtype])
}

// checkInsecureDelegation returns ErrInsecureDelegation if name is in a provably
// unsigned zone.
func (v *validation) checkInsecureDelegation(name string) error {
	_, _, err := v.findZone(name)
	return err
}

// validateRRset validates a set of RRs against the provided RRSIGs. One that was
// expanded from a wildcard also needs proof, in the authority section, that the
// wildcard applies to its owner name.
func (v *validation) validateRRset(rrset []dns.RR, sigs []*dns.RRSIG) error {
	sig, err := v.verifyRRset(rrset, sigs)
	if err != nil {
		return err
	}
	if isWildcardExpansion(sig) {
		return v.validateWildcard(sig)
	}
	return nil
}

// verifyRRset returns the first of the provided RRSIGs that verifies, by building
// a chain of trust to each signer's DNSKEY. One is enough; this tolerates ZSK
// rollovers, where the set carries signatures from both the outgoing and incoming
// keys and only one is valid against the currently-published DNSKEY RRset.
func (v *validation) verifyRRset(rrset []dns.RR, sigs []*dns.RRSIG) (*dns.RRSIG, error) {
	owner := dns.CanonicalName(rrset[0].Header().Name)
	rrtype := rrset[0].Header().Rrtype
	anchor := v.closestAnchor(owner, false)
	// The zone above an anchor can have a DS and NSEC with the same name
	top := v.closestAnchor(owner, rrtype == dns.TypeDS || rrtype == dns.TypeNSEC)
	lastErr := ErrNoSignature
	for _, sig := range sigs {
		// RFC 4035 §5.3.1: the RRSIG Signer's Name MUST be the zone that
		// contains the RRset, i.e. equal to or an ancestor of the owner name.
		// Verify() checks this as well, but checking it here first avoids
		// building a chain of trust for a signer that can't be valid. Neither can
		// one above the closest trust anchor.
		signer := dns.CanonicalName(sig.SignerName)
		// dns.IsSubDomain(parent, child): true when child is at or below parent.
		if !dns.IsSubDomain(signer, owner) || !dns.IsSubDomain(top, signer) {
			lastErr = fmt.Errorf("%w: %s cannot sign %s", ErrSignerOutOfBailiwick, signer, owner)
			continue
		}
		keys, err := v.buildChainOfTrust(signer)
		if errors.Is(err, ErrInsecureDelegation) && !dns.IsSubDomain(anchor, signer) {
			// The owner has a trust anchor, so it isn't insecure even if the zone above is
			err = fmt.Errorf("%w: %s is unsigned and cannot sign %s", ErrSignerOutOfBailiwick, signer, owner)
		}
		if err != nil {
			lastErr = err
			continue
		}
		if err := v.verifyRRSIG(sig, keys, rrset); err != nil {
			lastErr = err
			continue
		}
		return sig, nil
	}
	return nil, lastErr
}

// closestAnchor returns the zone of the closest trust anchor at or above name, or
// only above it with parentSide. That's for records in the parent zone, like DS.
// Returns the root if there is none.
func (v *Validator) closestAnchor(name string, parentSide bool) string {
	off, end := 0, false
	if parentSide {
		off, end = dns.NextLabel(name, 0)
	}
	for ; !end; off, end = dns.NextLabel(name, off) {
		if zone := name[off:]; len(v.anchors[zone]) > 0 {
			return zone
		}
	}
	return "."
}

// buildChainOfTrust builds a DNSSEC chain of trust from the trust anchor down to
// the specified zone. It returns the validated DNSKEY RRset of the zone.
func (v *validation) buildChainOfTrust(zone string) ([]*dns.DNSKEY, error) {
	found, keys, err := v.findZone(zone)
	if err != nil {
		return nil, err
	}
	if found != dns.CanonicalName(zone) {
		return nil, fmt.Errorf("%w: %s is not a zone", ErrNoKey, zone)
	}
	return keys, nil
}

// findZone follows the chain of trust from the closest trust anchor toward name.
// It returns the zone that name is in and its validated DNSKEY RRset, or
// ErrInsecureDelegation at the first cut where the parent authentically proves
// (via signed NSEC/NSEC3) that no DS record exists. An empty DS response without
// such proof is bogus, not insecure (RFC 4035 §5.2, RFC 6840 §5.2).
func (v *validation) findZone(name string) (zone string, keys []*dns.DNSKEY, err error) {
	name = dns.CanonicalName(name)

	// Start at the closest zone with cached keys or a trust anchor
	n := dns.CountLabel(name)
	for ; n >= 0; n-- {
		zone = lastNLabels(name, n)
		if keys = v.knownKeys(zone); keys != nil {
			break
		}
		if anchors := v.anchors[zone]; len(anchors) > 0 {
			if keys, err = v.zoneKeys(zone, anchors, ""); err != nil {
				return "", nil, err
			}
			break
		}
	}
	if n < 0 {
		return "", nil, ErrNoTrustAnchor
	}

	for n++; n <= dns.CountLabel(name); n++ {
		child := lastNLabels(name, n)
		ds, insecure, err := v.lookupDS(child, keys)
		if err != nil {
			return "", nil, err
		}
		if insecure {
			return "", nil, fmt.Errorf("%w: %s", ErrInsecureDelegation, child)
		}
		if len(ds) == 0 {
			continue // Not a zone cut
		}
		if keys, err = v.zoneKeys(child, ds, zone); err != nil {
			return "", nil, err
		}
		zone = child
	}
	return zone, keys, nil
}

// lookupDS returns the authenticated DS records for name, given the keys of the
// zone above it. If there are none, it returns whether name is an insecure
// delegation as opposed to not being a delegation at all.
func (v *validation) lookupDS(name string, keys []*dns.DNSKEY) (ds []*dns.DS, insecure bool, err error) {
	if insecure, ok := v.noDS[name]; ok {
		return nil, insecure, nil
	}
	rrset, sigs, ns, err := v.lookup(name, dns.TypeDS)
	if err != nil {
		return nil, false, err
	}
	if len(rrset) == 0 {
		insecure, err := v.verifyDSDenial(ns, name, keys)
		if err == nil {
			v.noDS[name] = insecure
		}
		return nil, insecure, err
	}
	if len(sigs) == 0 {
		return nil, false, fmt.Errorf("%w: DS for %s", ErrNoSignature, name)
	}
	if !v.verifyAnyRRSIG(sigs, keys, rrset) {
		return nil, false, fmt.Errorf("%w: DS RRSIG for %s", ErrSignatureInvalid, name)
	}
	for _, rr := range rrset {
		if d, ok := rr.(*dns.DS); ok && isSupported(d) {
			ds = append(ds, d)
		}
	}
	// RFC 4035 §5.2: a zone that only uses unsupported algorithms is treated
	// as if it was unsigned.
	return ds, len(ds) == 0, nil
}

// isSupported reports whether the DNSKEY that ds refers to can be used.
func isSupported(ds *dns.DS) bool {
	switch ds.DigestType {
	case dns.SHA1, dns.SHA256, dns.SHA384:
	default:
		return false
	}
	switch ds.Algorithm {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512,
		dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return true
	}
	return false
}

// knownKeys returns the validated keys of a zone if they were looked up already, for
// this response or an earlier one.
func (v *validation) knownKeys(zone string) []*dns.DNSKEY {
	if keys := v.keys[zone]; keys != nil || v.skipCache {
		return keys
	}
	keys := v.ks.getDNSKEY(zone)
	if keys != nil {
		v.usedCache = true
	}
	return keys
}

// zoneKeys returns the DNSKEY RRset of a zone, validated with its authenticated
// DS records. RFC 4035 §5.2 forbids using the SEP flag during validation, so any
// key in the set may sign any RRset in the zone, which is what lets a single
// combined signing key (CSK) work. The parent is the zone the DS records are from,
// or empty if they're trust anchors.
func (v *validation) zoneKeys(zone string, ds []*dns.DS, parent string) ([]*dns.DNSKEY, error) {
	// Check cache first
	if keys := v.knownKeys(zone); keys != nil {
		return keys, nil
	}

	// Fetch DNSKEY records for this zone. The self-signature covers the
	// whole RRset, but keys without the Zone flag or with the Revoke flag
	// (RFC 5011) can't authenticate data.
	rrset, sigs, _, err := v.lookup(zone, dns.TypeDNSKEY)
	if err != nil {
		return nil, err
	}
	var keys []*dns.DNSKEY
	var size int
	for _, rr := range rrset {
		if k, ok := rr.(*dns.DNSKEY); ok && k.Flags&dns.ZONE != 0 && k.Flags&dns.REVOKE == 0 {
			keys = append(keys, k)
			size += len(k.Hdr.Name) + len(k.PublicKey)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no DNSKEY for %s", ErrNoKey, zone)
	}
	if len(keys) > maxZoneKeys || size > maxZoneKeysSize {
		return nil, fmt.Errorf("%w: too many keys for %s", ErrLimitExceeded, zone)
	}

	// RFC 4035 §5.2: the DNSKEY RRset must be signed by a key that itself
	// chains to an authenticated DS. Restrict candidate signing keys to
	// those matching a DS before accepting the self-signature.
	trustedKeys := v.filterKeysByDS(keys, ds)
	if len(trustedKeys) == 0 {
		return nil, fmt.Errorf("no DNSKEY matches DS for %s: %w", zone, ErrDSMismatch)
	}
	if len(sigs) == 0 {
		return nil, fmt.Errorf("%w: no RRSIG covering DNSKEY for %s", ErrNoSignature, zone)
	}
	if !v.verifyAnyRRSIG(sigs, trustedKeys, rrset) {
		return nil, fmt.Errorf("DNSKEY self-signature verification failed for %s: %w", zone, ErrSignatureInvalid)
	}

	// Cache the validated keys, but not past the DS that makes them trusted, or the
	// keys of the parent since it could have a different owner then
	var ttl uint32 = math.MaxUint32
	for _, k := range keys {
		ttl = min(ttl, k.Hdr.Ttl)
	}
	for _, d := range ds {
		ttl = min(ttl, d.Hdr.Ttl)
	}
	if parent != "" {
		ttl = min(ttl, v.ks.ttl(parent))
	}
	v.ks.addDNSKEY(zone, keys, ttl)
	v.keys[zone] = keys

	return keys, nil
}

// lookup queries for an RRset and returns it with its RRSIGs, as well as the
// authority section of the response. Records for other names are ignored.
func (v *validation) lookup(name string, rrtype uint16) (rrset []dns.RR, sigs []*dns.RRSIG, ns []dns.RR, err error) {
	if v.lookups <= 0 || v.now().After(v.deadline) {
		return nil, nil, nil, ErrLimitExceeded
	}
	v.lookups--

	q := new(dns.Msg)
	q.SetQuestion(name, rrtype)
	q.SetEdns0(4096, true)
	q.MsgHdr.CheckingDisabled = true
	a, err := v.resolver(q)
	if err != nil {
		v.lookupFailed = true
		return nil, nil, nil, fmt.Errorf("failed to lookup %s for %s: %w", dns.TypeToString[rrtype], name, err)
	}
	if a.Rcode != dns.RcodeSuccess && a.Rcode != dns.RcodeNameError {
		return nil, nil, nil, fmt.Errorf("failed to lookup %s for %s: rcode %s", dns.TypeToString[rrtype], name, dns.RcodeToString[a.Rcode])
	}
	rrsets, allSigs := groupRRsByTypeAndName(a.Answer)
	key := rrsetKey{name: name, rrtype: rrtype}
	return rrsets[key], allSigs[key], a.Ns, nil
}

// findKeysByTag returns DNSKEY records matching the given key tag and algorithm.
func findKeysByTag(keys []*dns.DNSKEY, tag uint16, alg uint8) []*dns.DNSKEY {
	var result []*dns.DNSKEY
	for _, key := range keys {
		if key.KeyTag() == tag && key.Algorithm == alg {
			result = append(result, key)
		}
	}
	return result
}

// verifyRRSIG attempts to verify an RRSIG against a set of keys and an RRset.
// It returns nil on the first successful verification, after limiting the TTL of
// the RRset to what the RRSIG allows.
//
// miekg/dns RRSIG.Verify() performs only the cryptographic check and
// deliberately ignores the signature's validity period (RFC 4035 §5.3.1
// step 3 is the caller's responsibility), so the Inception/Expiration window
// is enforced separately here. Without this, an attacker could replay a
// previously legitimate but expired signature.
func (v *validation) verifyRRSIG(sig *dns.RRSIG, keys []*dns.DNSKEY, rrset []dns.RR) error {
	now := v.now()
	if !sig.ValidityPeriod(now) {
		return fmt.Errorf("%w: inception=%d expiration=%d", ErrSignatureExpired, sig.Inception, sig.Expiration)
	}
	// Finding the keys isn't free either
	if err := v.spendCryptoOp(); err != nil {
		return err
	}
	matching := findKeysByTag(keys, sig.KeyTag, sig.Algorithm)
	if len(matching) == 0 {
		return fmt.Errorf("%w: tag=%d alg=%d", ErrNoKey, sig.KeyTag, sig.Algorithm)
	}
	var lastErr error
	for _, key := range matching {
		if err := v.spendCryptoOp(); err != nil {
			return err
		}
		if lastErr = sig.Verify(key, rrset); lastErr == nil {
			limitTTL(sig, rrset, now)
			return nil
		}
	}
	return fmt.Errorf("%w: %v", ErrSignatureInvalid, lastErr)
}

// limitTTL lowers the TTL of an RRset and its RRSIG to the one that was signed
// and the time left until the signature expires. The TTL in the header isn't
// signed. RFC 4035 §5.3.3.
func limitTTL(sig *dns.RRSIG, rrset []dns.RR, now time.Time) {
	ttl := min(sig.OrigTtl, sig.Expiration-uint32(now.Unix()))
	sig.Hdr.Ttl = min(sig.Hdr.Ttl, ttl)
	for _, rr := range rrset {
		rr.Header().Ttl = min(rr.Header().Ttl, ttl)
	}
}

// verifyAnyRRSIG reports whether any of the given RRSIGs verifies against the
// supplied keys and RRset. It is used where the signer's keys are already known
// (e.g. NSEC/NSEC3 denial), so the RRset is authenticated as soon as one
// signature checks out, tolerating multiple RRSIGs from a key rollover. Wildcard
// expansions are not accepted, see isWildcardExpansion.
func (v *validation) verifyAnyRRSIG(sigs []*dns.RRSIG, keys []*dns.DNSKEY, rrset []dns.RR) bool {
	for _, sig := range sigs {
		if isWildcardExpansion(sig) {
			continue
		}
		if v.verifyRRSIG(sig, keys, rrset) == nil {
			return true
		}
	}
	return false
}

// filterKeysByDS returns the subset of keys that match one of the provided DS
// records.
func (v *validation) filterKeysByDS(keys []*dns.DNSKEY, ds []*dns.DS) []*dns.DNSKEY {
	var result []*dns.DNSKEY
	for _, key := range keys {
		tag := key.KeyTag()
		for _, d := range ds {
			if d.KeyTag != tag || d.Algorithm != key.Algorithm {
				continue
			}
			if v.spendCryptoOp() != nil {
				return nil
			}
			computed := key.ToDS(d.DigestType)
			if computed == nil {
				continue
			}
			if strings.EqualFold(computed.Digest, d.Digest) {
				result = append(result, key)
				break
			}
		}
	}
	return result
}

// rrsetKey identifies an RRset by name and type.
type rrsetKey struct {
	name   string
	rrtype uint16
}

// keyOf returns the RRset that rr is in or, if it's an RRSIG, that it covers.
func keyOf(rr dns.RR) rrsetKey {
	key := rrsetKey{
		name:   dns.CanonicalName(rr.Header().Name),
		rrtype: rr.Header().Rrtype,
	}
	if sig, ok := rr.(*dns.RRSIG); ok {
		key.rrtype = sig.TypeCovered
	}
	return key
}

// groupRRsByTypeAndName groups the RRs in a section into RRsets keyed by
// (canonical name, type) and extracts all covering RRSIGs. An RRset can carry
// more than one RRSIG (e.g. during a ZSK rollover, where it is signed by both
// the outgoing and incoming key); all are kept so callers can accept the RRset
// if any signature verifies.
func groupRRsByTypeAndName(section []dns.RR) (map[rrsetKey][]dns.RR, map[rrsetKey][]*dns.RRSIG) {
	rrsets := make(map[rrsetKey][]dns.RR)
	sigs := make(map[rrsetKey][]*dns.RRSIG)

	for _, rr := range section {
		key := keyOf(rr)
		if sig, ok := rr.(*dns.RRSIG); ok {
			sigs[key] = append(sigs[key], sig)
		} else {
			rrsets[key] = append(rrsets[key], rr)
		}
	}

	return rrsets, sigs
}
