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
)

type Validator struct {
	ks *keystore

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
		now: time.Now,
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
// but other anchors on sub-domains can be set as well. Inserts a permanent (max TTL) DS record for
// the given owner.
func (v *Validator) SetAnchor(owner string, tag uint16, alg, digestType uint8, digest string) {
	ds := &dns.DS{
		Hdr: dns.RR_Header{
			Name:   dns.CanonicalName(owner),
			Rrtype: dns.TypeDS,
			Class:  dns.ClassINET,
			Ttl:    math.MaxUint32,
		},
		KeyTag:     tag,
		Algorithm:  alg,
		DigestType: digestType,
		Digest:     strings.ToUpper(digest),
	}
	v.ks.addDS(owner, ds)
}

// Validate checks the DNSSEC signatures in a DNS response message.
// It groups the answer section into RRsets and validates each of them against
// a chain of trust. If they don't answer the question, the response must also
// prove that there is no answer. Returns ErrInsecureDelegation if any part of
// the response is from a provably unsigned zone and the rest is valid.
func (v *Validator) Validate(answer *dns.Msg) error {
	if len(answer.Question) == 0 {
		return fmt.Errorf("%w: response has no question", ErrDenialOfExistence)
	}
	qtype := answer.Question[0].Qtype
	rrsets, sigs := groupRRsByTypeAndName(answer.Answer)
	name, answered, synthesized := followAliases(rrsets, answer.Question[0].Name, qtype)

	// An insecure RRset must not hide a bogus one, so look at all of them
	// before reporting it.
	var insecure error
	for key, rrset := range rrsets {
		if synthesized[key] {
			continue
		}
		err := v.validateAnswerRRset(key, rrset, sigs[key], answer.Ns)
		if errors.Is(err, ErrInsecureDelegation) {
			insecure = err
		} else if err != nil {
			return err
		}
	}

	if !answered || answer.Rcode == dns.RcodeNameError {
		if err := v.validateDenial(answer, name, qtype); err != nil {
			return err
		}
	}
	return insecure
}

// followAliases follows the CNAME and DNAME records in an answer, starting at
// qname. It returns the name at the end of the chain and whether there are
// records of type qtype for it, as well as the CNAMEs that were synthesized
// from a DNAME. Those aren't signed (RFC 6672 §5.3.1), the DNAME is.
func followAliases(rrsets map[rrsetKey][]dns.RR, qname string, qtype uint16) (name string, answered bool, synthesized map[rrsetKey]bool) {
	name = dns.CanonicalName(qname)
	synthesized = make(map[rrsetKey]bool)

	// Bounded by the number of RRsets in case the aliases form a loop
	for range len(rrsets) + 1 {
		var target string
		cnameKey := rrsetKey{name: name, rrtype: dns.TypeCNAME}
		cname := rrsets[cnameKey]
		if len(cname) > 0 {
			target = dns.CanonicalName(cname[0].(*dns.CNAME).Target)
		}
		if t, ok := dnameTarget(rrsets, name); ok {
			if len(cname) == 1 && target == t {
				synthesized[cnameKey] = true
			}
			target = t
		}
		if hasRRset(rrsets, name, qtype) {
			return name, true, synthesized
		}
		if target == "" {
			break
		}
		name = target
	}
	return name, false, synthesized
}

// dnameTarget returns the name that a DNAME above name, if there is one in
// rrsets, redirects it to.
func dnameTarget(rrsets map[rrsetKey][]dns.RR, name string) (string, bool) {
	for n := dns.CountLabel(name) - 1; n > 0; n-- {
		owner := lastNLabels(name, n)
		if dname := rrsets[rrsetKey{name: owner, rrtype: dns.TypeDNAME}]; len(dname) > 0 {
			target := strings.TrimSuffix(name, owner) + dname[0].(*dns.DNAME).Target
			return dns.CanonicalName(target), true
		}
	}
	return "", false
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
func (v *Validator) validateAnswerRRset(key rrsetKey, rrset []dns.RR, sigs []*dns.RRSIG, ns []dns.RR) error {
	if len(sigs) > 0 {
		return v.validateRRset(rrset, sigs, ns)
	}
	if err := v.checkInsecureDelegation(key.name); err != nil {
		return err
	}
	return fmt.Errorf("%w: %s/%s", ErrNoSignature, key.name, dns.TypeToString[key.rrtype])
}

// checkInsecureDelegation walks the delegation chain from the root toward
// name, returning ErrInsecureDelegation at the first cut where the parent
// authentically proves (via signed NSEC/NSEC3) that no DS record exists.
// An empty DS response without such proof is bogus, not insecure
// (RFC 4035 §5.2, RFC 6840 §5.2).
func (v *Validator) checkInsecureDelegation(name string) error {
	name = dns.CanonicalName(name)
	if name == "." {
		return nil
	}
	labels := dns.SplitDomainName(name)
	for i := len(labels) - 1; i >= 0; i-- {
		zone := dns.Fqdn(strings.Join(labels[i:], "."))
		insecure, err := v.proveNoDS(zone)
		if err != nil {
			return err
		}
		if insecure {
			return fmt.Errorf("%w: %s", ErrInsecureDelegation, zone)
		}
	}
	return nil
}

// proveNoDS returns true when zone has no DS RRset and that absence is
// authenticated by the parent zone's signed NSEC/NSEC3. It returns false when
// DS records are present, and an error when the absence cannot be
// authenticated.
func (v *Validator) proveNoDS(zone string) (bool, error) {
	ds, _, resp, err := v.lookupDS(zone)
	if err != nil {
		return false, err
	}
	if len(ds) > 0 {
		return false, nil
	}
	parent := parentZone(zone)
	parentKeys, err := v.buildChainOfTrust(parent)
	if err != nil {
		if errors.Is(err, ErrInsecureDelegation) {
			return true, nil
		}
		return false, err
	}
	if err := verifyDSDenial(resp, zone, parentKeys, v.now()); err != nil {
		return false, err
	}
	return true, nil
}

// validateRRset validates a set of RRs against the provided RRSIGs by building
// a chain of trust to each signer's DNSKEY. An RRset is accepted as soon as one
// of its RRSIGs verifies; this tolerates ZSK rollovers, where the set carries
// signatures from both the outgoing and incoming keys and only one is valid
// against the currently-published DNSKEY RRset. An RRset that was expanded from
// a wildcard also needs proof, in the authority section ns, that the wildcard
// applies to its owner name.
func (v *Validator) validateRRset(rrset []dns.RR, sigs []*dns.RRSIG, ns []dns.RR) error {
	owner := dns.CanonicalName(rrset[0].Header().Name)
	var lastErr error
	for _, sig := range sigs {
		// RFC 4035 §5.3.1: the RRSIG Signer's Name MUST be the zone that
		// contains the RRset, i.e. equal to or an ancestor of the owner name.
		// Verify() checks this as well, but checking it here first avoids
		// building a chain of trust for a signer that can't be valid.
		signer := dns.CanonicalName(sig.SignerName)
		// dns.IsSubDomain(parent, child): true when child is at or below parent.
		if !dns.IsSubDomain(signer, owner) {
			lastErr = fmt.Errorf("%w: %s cannot sign %s", ErrSignerOutOfBailiwick, signer, owner)
			continue
		}
		keys, err := v.buildChainOfTrust(signer)
		if err != nil {
			lastErr = err
			continue
		}
		if err := verifyRRSIG(sig, keys, rrset, v.now()); err != nil {
			lastErr = err
			continue
		}
		if isWildcardExpansion(sig) && !v.wildcardApplies(sig, ns) {
			lastErr = fmt.Errorf("%w: wildcard expansion to %s", ErrDenialOfExistence, owner)
			continue
		}
		return nil
	}
	return lastErr
}

// buildChainOfTrust recursively builds a DNSSEC chain of trust from
// the root trust anchor down to the specified zone. It returns the
// validated DNSKEY RRset of the zone. RFC 4035 §5.2 forbids using the SEP
// flag during validation, so any key in the set may sign any RRset in the
// zone, which is what lets a single combined signing key (CSK) work.
func (v *Validator) buildChainOfTrust(zone string) ([]*dns.DNSKEY, error) {
	zone = dns.CanonicalName(zone)

	// Check cache first
	if keys := v.ks.getDNSKEY(zone); keys != nil {
		return keys, nil
	}

	// Fetch DNSKEY records for this zone. The self-signature covers the
	// whole RRset, but keys without the Zone flag or with the Revoke flag
	// (RFC 5011) can't authenticate data.
	dnskeys, dnsSigs, err := v.lookupDNSKEY(zone)
	if err != nil {
		return nil, fmt.Errorf("failed to lookup DNSKEY for %s: %w", zone, err)
	}
	allKeys := make([]dns.RR, len(dnskeys))
	var keys []*dns.DNSKEY
	for i, k := range dnskeys {
		allKeys[i] = k
		if k.Flags&dns.ZONE != 0 && k.Flags&dns.REVOKE == 0 {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no DNSKEY for %s", ErrNoKey, zone)
	}

	// Obtain authenticated DS records for this zone — from the configured
	// trust anchor for the root, or by recursing into the parent otherwise.
	var dsRecords []*dns.DS
	if zone == "." {
		dsRecords = v.ks.getDS(".")
		if len(dsRecords) == 0 {
			return nil, ErrNoTrustAnchor
		}
	} else {
		var (
			dsSigs []*dns.RRSIG
			dsResp *dns.Msg
		)
		dsRecords, dsSigs, dsResp, err = v.lookupDS(zone)
		if err != nil {
			return nil, fmt.Errorf("failed to lookup DS for %s: %w", zone, err)
		}

		parent := parentZone(zone)
		parentKeys, err := v.buildChainOfTrust(parent)
		if err != nil {
			return nil, fmt.Errorf("failed to build chain of trust for parent %s: %w", parent, err)
		}

		if len(dsRecords) == 0 {
			if err := verifyDSDenial(dsResp, zone, parentKeys, v.now()); err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %s", ErrInsecureDelegation, zone)
		}
		if len(dsSigs) == 0 {
			return nil, fmt.Errorf("%w: DS for %s", ErrNoSignature, zone)
		}

		dsRRset := make([]dns.RR, len(dsRecords))
		for i, d := range dsRecords {
			dsRRset[i] = d
		}
		var verified bool
		for _, dsSig := range dsSigs {
			if err := verifyRRSIG(dsSig, parentKeys, dsRRset, v.now()); err == nil {
				verified = true
				break
			}
		}
		if !verified {
			return nil, fmt.Errorf("%w: DS RRSIG for %s", ErrSignatureInvalid, zone)
		}
	}

	// RFC 4035 §5.2: the DNSKEY RRset must be signed by a key that itself
	// chains to an authenticated DS. Restrict candidate signing keys to
	// those matching a DS before accepting the self-signature.
	trustedKeys := filterKeysByDS(keys, dsRecords)
	if len(trustedKeys) == 0 {
		return nil, fmt.Errorf("no DNSKEY matches DS for %s: %w", zone, ErrDSMismatch)
	}

	var sigSeen, sigVerified bool
	for _, sig := range dnsSigs {
		if dns.CanonicalName(sig.SignerName) != zone || sig.TypeCovered != dns.TypeDNSKEY {
			continue
		}
		sigSeen = true
		if err := verifyRRSIG(sig, trustedKeys, allKeys, v.now()); err == nil {
			sigVerified = true
			break
		}
	}
	if !sigSeen {
		return nil, fmt.Errorf("%w: no RRSIG covering DNSKEY for %s", ErrNoSignature, zone)
	}
	if !sigVerified {
		return nil, fmt.Errorf("DNSKEY self-signature verification failed for %s: %w", zone, ErrSignatureInvalid)
	}

	// Cache the validated keys
	v.ks.addDNSKEY(zone, keys)

	return keys, nil
}

// lookupDNSKEY queries for DNSKEY records for the given zone and returns
// the DNSKEYs and RRSIGs from the response.
func (v *Validator) lookupDNSKEY(name string) (keys []*dns.DNSKEY, sigs []*dns.RRSIG, err error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.CanonicalName(name), dns.TypeDNSKEY)
	q.SetEdns0(4096, true)
	q.MsgHdr.CheckingDisabled = true
	a, err := v.resolver(q)
	if err != nil {
		return nil, nil, err
	}
	if a.Rcode != dns.RcodeSuccess {
		return nil, nil, fmt.Errorf("DNSKEY lookup for %q failed: rcode %s", name, dns.RcodeToString[a.Rcode])
	}
	for _, rr := range a.Answer {
		switch r := rr.(type) {
		case *dns.DNSKEY:
			keys = append(keys, r)
		case *dns.RRSIG:
			sigs = append(sigs, r)
		}
	}
	return
}

// lookupDS queries for DS records for the given zone and returns the DS
// records, their covering RRSIGs, and the full response so callers can
// inspect the authority section for NSEC/NSEC3 denial.
func (v *Validator) lookupDS(name string) ([]*dns.DS, []*dns.RRSIG, *dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.CanonicalName(name), dns.TypeDS)
	q.SetEdns0(4096, true)
	q.MsgHdr.CheckingDisabled = true
	a, err := v.resolver(q)
	if err != nil {
		return nil, nil, nil, err
	}
	var (
		ds   []*dns.DS
		sigs []*dns.RRSIG
	)
	if a.Rcode == dns.RcodeSuccess {
		for _, rr := range a.Answer {
			switch r := rr.(type) {
			case *dns.DS:
				ds = append(ds, r)
			case *dns.RRSIG:
				if r.TypeCovered == dns.TypeDS {
					sigs = append(sigs, r)
				}
			}
		}
	}
	return ds, sigs, a, nil
}

// parentZone returns the parent zone of the given zone name.
// "example.com." → "com.", "com." → "."
func parentZone(name string) string {
	name = dns.CanonicalName(name)
	if name == "." {
		return "."
	}
	_, parent, found := strings.Cut(name, ".")
	if !found || parent == "" {
		return "."
	}
	return parent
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
// It returns nil on the first successful verification.
//
// miekg/dns RRSIG.Verify() performs only the cryptographic check and
// deliberately ignores the signature's validity period (RFC 4035 §5.3.1
// step 3 is the caller's responsibility), so the Inception/Expiration window
// is enforced separately here against now. Without this, an attacker could
// replay a previously legitimate but expired signature.
func verifyRRSIG(sig *dns.RRSIG, keys []*dns.DNSKEY, rrset []dns.RR, now time.Time) error {
	if !sig.ValidityPeriod(now) {
		return fmt.Errorf("%w: inception=%d expiration=%d", ErrSignatureExpired, sig.Inception, sig.Expiration)
	}
	matching := findKeysByTag(keys, sig.KeyTag, sig.Algorithm)
	if len(matching) == 0 {
		return fmt.Errorf("%w: tag=%d alg=%d", ErrNoKey, sig.KeyTag, sig.Algorithm)
	}
	var lastErr error
	for _, key := range matching {
		if err := sig.Verify(key, rrset); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	return fmt.Errorf("%w: %v", ErrSignatureInvalid, lastErr)
}

// verifyAnyRRSIG reports whether any of the given RRSIGs verifies against the
// supplied keys and RRset. It is used where the signer's keys are already known
// (e.g. NSEC/NSEC3 denial), so the RRset is authenticated as soon as one
// signature checks out, tolerating multiple RRSIGs from a key rollover. Wildcard
// expansions are not accepted, see isWildcardExpansion.
func verifyAnyRRSIG(sigs []*dns.RRSIG, keys []*dns.DNSKEY, rrset []dns.RR, now time.Time) bool {
	for _, sig := range sigs {
		if isWildcardExpansion(sig) {
			continue
		}
		if verifyRRSIG(sig, keys, rrset, now) == nil {
			return true
		}
	}
	return false
}

// filterKeysByDS returns the subset of keys whose computed DS digest matches
// one of the provided DS records.
func filterKeysByDS(keys []*dns.DNSKEY, ds []*dns.DS) []*dns.DNSKEY {
	var result []*dns.DNSKEY
	for _, key := range keys {
		for _, d := range ds {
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

// groupRRsByTypeAndName groups the RRs in a section into RRsets keyed by
// (canonical name, type) and extracts all covering RRSIGs. An RRset can carry
// more than one RRSIG (e.g. during a ZSK rollover, where it is signed by both
// the outgoing and incoming key); all are kept so callers can accept the RRset
// if any signature verifies.
func groupRRsByTypeAndName(section []dns.RR) (map[rrsetKey][]dns.RR, map[rrsetKey][]*dns.RRSIG) {
	rrsets := make(map[rrsetKey][]dns.RR)
	sigs := make(map[rrsetKey][]*dns.RRSIG)

	for _, rr := range section {
		if sig, ok := rr.(*dns.RRSIG); ok {
			key := rrsetKey{
				name:   dns.CanonicalName(sig.Hdr.Name),
				rrtype: sig.TypeCovered,
			}
			sigs[key] = append(sigs[key], sig)
			continue
		}
		hdr := rr.Header()
		key := rrsetKey{
			name:   dns.CanonicalName(hdr.Name),
			rrtype: hdr.Rrtype,
		}
		rrsets[key] = append(rrsets[key], rr)
	}

	return rrsets, sigs
}
