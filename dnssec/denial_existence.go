package dnssec

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// validateDenial authenticates a negative response (NXDOMAIN or NODATA). It
// verifies that the authority section carries signed NSEC/NSEC3 records that
// chain to the trust anchor and that actually prove the absence of qname/qtype,
// which is the question or, if that is an alias, what it leads to. It returns nil when the denial is proven, ErrInsecureDelegation
// when the queried name falls under a provably unsigned zone (so the unsigned
// answer may be passed through), and an error otherwise (bogus).
//
// Without this, an attacker could forge an NXDOMAIN/NODATA to suppress a record (e.g. a DANE/CAA downgrade) and have it
// accepted as authentic.
func (v *Validator) validateDenial(answer *dns.Msg, qname string, qtype uint16) error {
	for _, records := range v.collectVerifiedDenialRecords(answer.Ns, qname, qtype) {
		if nsecProvesDenial(records.nsecs, qname, qtype, answer.Rcode) {
			return nil
		}
		if nsec3ProvesDenial(records.nsec3s, qname, qtype, answer.Rcode) {
			return nil
		}
	}

	// No authenticated proof of denial. Determine whether the name is in a
	// signed zone at all: if a parent provably has no DS this is an insecure
	// delegation and the unsigned negative answer may be passed through.
	// Otherwise the unproven denial is bogus.
	if err := v.checkInsecureDelegation(qname); err != nil {
		return err
	}
	return fmt.Errorf("%w: %s/%s", ErrDenialOfExistence, qname, dns.TypeToString[qtype])
}

// denialRecords holds the authenticated NSEC and NSEC3 records of one zone.
type denialRecords struct {
	nsecs  []*dns.NSEC
	nsec3s []*dns.NSEC3
}

// collectVerifiedDenialRecords returns the NSEC and NSEC3 records from the
// authority section whose covering RRSIG is signed by a zone at or above qname
// and chains to the trust anchor. Unsigned or unauthenticated records are
// discarded so a forged proof cannot be used, and so are those that can't be
// used to deny qname/qtype. The records are grouped by the zone that signed
// them since a proof can't combine records from different zones. For example,
// the NSEC3 records of a parent cover the hashes of names that exist in a child.
func (v *Validator) collectVerifiedDenialRecords(ns []dns.RR, qname string, qtype uint16) map[string]denialRecords {
	zones := make(map[string]denialRecords)
	rrsets, sigs := groupRRsByTypeAndName(ns)
	for key, rrset := range rrsets {
		if key.rrtype != dns.TypeNSEC && key.rrtype != dns.TypeNSEC3 {
			continue
		}
		zone, ok := v.rrsetSignedFromAncestor(rrset, sigs[key], qname)
		if !ok {
			continue
		}
		records := zones[zone]
		for _, rr := range rrset {
			switch r := rr.(type) {
			case *dns.NSEC:
				if nsecCanDeny(r, qname, qtype) {
					records.nsecs = append(records.nsecs, r)
				}
			case *dns.NSEC3:
				if nsec3CanDeny(r, qname, qtype) {
					records.nsec3s = append(records.nsec3s, r)
				}
			}
		}
		zones[zone] = records
	}
	return zones
}

// nsecCanDeny reports whether the NSEC record is allowed in a proof that
// qname/qtype doesn't exist.
func nsecCanDeny(n *dns.NSEC, qname string, qtype uint16) bool {
	owner := dns.CanonicalName(n.Hdr.Name)
	return !dns.IsSubDomain(owner, qname) || bitmapCanDeny(n.TypeBitMap, owner, qname, qtype)
}

// nsec3CanDeny is the equivalent of nsecCanDeny for NSEC3. The owner name is
// hashed, so find out if it is qname or one of its ancestors by trying them.
func nsec3CanDeny(r *dns.NSEC3, qname string, qtype uint16) bool {
	for n := dns.CountLabel(qname); n >= 0; n-- {
		if owner := lastNLabels(qname, n); r.Match(owner) {
			return bitmapCanDeny(r.TypeBitMap, owner, qname, qtype)
		}
	}
	return true
}

// bitmapCanDeny reports whether an NSEC/NSEC3 record for owner, which is qname
// or one of its ancestors, comes from the right side of a zone cut. A record
// from the parent side of a delegation says nothing about the content of the
// child zone, and one from the child side nothing about the DS in the parent.
// Likewise, names below a DNAME are redirected rather than absent.
// RFC 6840 §4.1, RFC 4035 §5.2.
func bitmapCanDeny(bitmap []uint16, owner, qname string, qtype uint16) bool {
	apex := slices.Contains(bitmap, dns.TypeSOA)
	delegation := slices.Contains(bitmap, dns.TypeNS) && !apex
	if owner != qname {
		return !delegation && !slices.Contains(bitmap, dns.TypeDNAME)
	}
	if qtype == dns.TypeDS {
		return !apex || qname == "."
	}
	return !delegation
}

// isWildcardExpansion reports whether the RRset covered by sig was expanded from
// a wildcard, i.e. its owner has more labels than the name that was signed
// (RFC 4035 §5.3.4). NSEC and NSEC3 records are never expanded, the one of a
// wildcard would otherwise deny types for any name the wildcard could match.
func isWildcardExpansion(sig *dns.RRSIG) bool {
	labels := dns.CountLabel(sig.Hdr.Name)
	if strings.HasPrefix(sig.Hdr.Name, "*.") {
		labels--
	}
	return int(sig.Labels) < labels
}

// wildcardApplies reports whether the authority section ns proves that there is
// no closer match for the owner name of sig than the wildcard it was expanded
// from. RFC 4035 §5.3.4, RFC 5155 §8.8.
func (v *Validator) wildcardApplies(sig *dns.RRSIG, ns []dns.RR) bool {
	owner := dns.CanonicalName(sig.Hdr.Name)
	ce := lastNLabels(owner, int(sig.Labels))
	nextCloser := lastNLabels(owner, int(sig.Labels)+1)

	records := v.collectVerifiedDenialRecords(ns, owner, sig.TypeCovered)[dns.CanonicalName(sig.SignerName)]
	for _, n := range records.nsecs {
		if nsecCovers(n, owner) && nsecClosestEncloser(owner, n) == ce {
			return true
		}
	}
	return nsec3CoverAny(records.nsec3s, nextCloser)
}

// rrsetSignedFromAncestor returns the signer of the first of the supplied RRSIGs
// that authenticates rrset under a signer at or above qname that chains to the
// trust anchor. An NSEC/NSEC3 from an unrelated zone proves nothing about qname, so
// the signer-bailiwick check is applied per signature; trying every RRSIG
// tolerates a key rollover where the set carries more than one.
func (v *Validator) rrsetSignedFromAncestor(rrset []dns.RR, sigs []*dns.RRSIG, qname string) (string, bool) {
	for _, sig := range sigs {
		signer := dns.CanonicalName(sig.SignerName)
		if !dns.IsSubDomain(signer, qname) || isWildcardExpansion(sig) {
			continue
		}
		keys, err := v.buildChainOfTrust(signer)
		if err != nil {
			continue
		}
		if verifyRRSIG(sig, keys, rrset, v.now()) == nil {
			return signer, true
		}
	}
	return "", false
}

// nsecProvesDenial reports whether the authenticated NSEC records prove the
// denial for the given response code.
func nsecProvesDenial(nsecs []*dns.NSEC, qname string, qtype uint16, rcode int) bool {
	if len(nsecs) == 0 {
		return false
	}
	switch rcode {
	case dns.RcodeNameError:
		return nsecProvesNXDOMAIN(nsecs, qname)
	case dns.RcodeSuccess:
		return nsecProvesNODATA(nsecs, qname, qtype)
	}
	return false
}

// nsecProvesNODATA proves that qname exists but the queried type does not, via
// an NSEC matching qname whose bitmap lacks qtype, or via a wildcard NODATA.
func nsecProvesNODATA(nsecs []*dns.NSEC, qname string, qtype uint16) bool {
	qname = dns.CanonicalName(qname)

	// Direct NODATA: an NSEC owning qname with the type (and CNAME) absent.
	for _, n := range nsecs {
		if dns.CanonicalName(n.Hdr.Name) != qname {
			continue
		}
		return !slices.Contains(n.TypeBitMap, qtype) && !slices.Contains(n.TypeBitMap, dns.TypeCNAME)
	}

	// Wildcard NODATA: qname has no exact match (an NSEC covers it) but the
	// wildcard at the closest encloser matches with the type absent.
	for _, cover := range nsecs {
		if !nsecCovers(cover, qname) {
			continue
		}
		wildcard := dns.CanonicalName("*." + nsecClosestEncloser(qname, cover))
		for _, w := range nsecs {
			if dns.CanonicalName(w.Hdr.Name) != wildcard {
				continue
			}
			return !slices.Contains(w.TypeBitMap, qtype) && !slices.Contains(w.TypeBitMap, dns.TypeCNAME)
		}
	}
	return false
}

// nsecProvesNXDOMAIN proves that qname does not exist: an NSEC must cover it,
// and an NSEC must cover the wildcard at the closest encloser (so no wildcard
// could have synthesized an answer). RFC 4035 §5.4.
func nsecProvesNXDOMAIN(nsecs []*dns.NSEC, qname string) bool {
	qname = dns.CanonicalName(qname)

	var ce string
	covered := false
	for _, n := range nsecs {
		if nsecCovers(n, qname) {
			ce = nsecClosestEncloser(qname, n)
			covered = true
			break
		}
	}
	if !covered {
		return false
	}

	wildcard := dns.CanonicalName("*." + ce)
	for _, n := range nsecs {
		// An exact wildcard match contradicts NXDOMAIN; only a covering NSEC
		// (proving the wildcard does not exist) completes the proof.
		if dns.CanonicalName(n.Hdr.Name) == wildcard {
			return false
		}
		if nsecCovers(n, wildcard) {
			return true
		}
	}
	return false
}

// nsecClosestEncloser returns the closest encloser of qname implied by a
// covering NSEC: the longest ancestor of qname known to exist (the longer of
// the suffixes shared with the NSEC's owner and next-domain names).
func nsecClosestEncloser(qname string, n *dns.NSEC) string {
	owner := dns.CanonicalName(n.Hdr.Name)
	next := dns.CanonicalName(n.NextDomain)
	labels := max(dns.CompareDomainName(qname, owner), dns.CompareDomainName(qname, next))
	return lastNLabels(qname, labels)
}

// nsecCovers reports whether the NSEC record spans qname in canonical order,
// i.e. owner < qname < next, accounting for the wrap-around at the zone apex
// where next <= owner. An exact owner match is not "covered".
func nsecCovers(n *dns.NSEC, qname string) bool {
	owner := dns.CanonicalName(n.Hdr.Name)
	next := dns.CanonicalName(n.NextDomain)
	qname = dns.CanonicalName(qname)
	if qname == owner {
		return false
	}
	if canonicalNameCmp(owner, next) < 0 {
		return canonicalNameCmp(owner, qname) < 0 && canonicalNameCmp(qname, next) < 0
	}
	// Wrap-around: this is the last NSEC and next points back at the apex.
	return canonicalNameCmp(owner, qname) < 0 || canonicalNameCmp(qname, next) < 0
}

// nsec3ProvesDenial reports whether the authenticated NSEC3 records prove the
// denial for the given response code.
func nsec3ProvesDenial(nsec3s []*dns.NSEC3, qname string, qtype uint16, rcode int) bool {
	if len(nsec3s) == 0 {
		return false
	}
	switch rcode {
	case dns.RcodeNameError:
		return nsec3ProvesNXDOMAIN(nsec3s, qname)
	case dns.RcodeSuccess:
		return nsec3ProvesNODATA(nsec3s, qname, qtype)
	}
	return false
}

// nsec3ProvesNODATA proves that qname exists but the queried type does not.
func nsec3ProvesNODATA(nsec3s []*dns.NSEC3, qname string, qtype uint16) bool {
	qname = dns.CanonicalName(qname)

	// Direct match with the type (and CNAME) absent.
	for _, r := range nsec3s {
		if r.Match(qname) {
			return !slices.Contains(r.TypeBitMap, qtype) && !slices.Contains(r.TypeBitMap, dns.TypeCNAME)
		}
	}

	// DS NODATA via opt-out: the name is covered by an opt-out NSEC3, proving
	// no signed DS exists (RFC 5155 §6).
	if qtype == dns.TypeDS && nsec3OptOutCovers(nsec3s, qname) {
		return true
	}

	// Wildcard NODATA: closest encloser exists, next closer is covered, and the
	// wildcard matches with the type absent.
	ce, nextCloser, ok := nsec3ClosestEncloser(nsec3s, qname)
	if ok && nsec3CoverAny(nsec3s, nextCloser) {
		wildcard := "*." + ce
		for _, r := range nsec3s {
			if r.Match(wildcard) {
				return !slices.Contains(r.TypeBitMap, qtype) && !slices.Contains(r.TypeBitMap, dns.TypeCNAME)
			}
		}
	}
	return false
}

// nsec3ProvesNXDOMAIN proves qname does not exist via the closest encloser
// proof: a matching NSEC3 for the closest encloser, a covering NSEC3 for the
// next closer name, and a covering NSEC3 for the wildcard at the closest
// encloser. Opt-out on the next closer admits an (insecure) delegation.
// RFC 5155 §8.4, §8.7.
func nsec3ProvesNXDOMAIN(nsec3s []*dns.NSEC3, qname string) bool {
	ce, nextCloser, ok := nsec3ClosestEncloser(nsec3s, qname)
	if !ok {
		return false
	}
	if !nsec3CoverAny(nsec3s, nextCloser) {
		return false
	}
	if nsec3CoverAny(nsec3s, "*."+ce) {
		return true
	}
	// Opt-out: the next closer is covered by an opt-out NSEC3, so the name may
	// be an unsigned delegation; the negative answer is acceptable.
	return nsec3OptOutCovers(nsec3s, nextCloser)
}

// nsec3ClosestEncloser finds the longest ancestor of qname matched by an NSEC3
// record and returns it together with the next closer name (that ancestor with
// one more label from qname). The closest encloser is always a proper ancestor
// of qname.
func nsec3ClosestEncloser(nsec3s []*dns.NSEC3, qname string) (ce, nextCloser string, ok bool) {
	qname = dns.CanonicalName(qname)
	n := dns.CountLabel(qname)
	for k := n - 1; k >= 0; k-- {
		candidate := lastNLabels(qname, k)
		if nsec3MatchAny(nsec3s, candidate) {
			return candidate, lastNLabels(qname, k+1), true
		}
	}
	return "", "", false
}

func nsec3MatchAny(nsec3s []*dns.NSEC3, name string) bool {
	for _, r := range nsec3s {
		if r.Match(name) {
			return true
		}
	}
	return false
}

// nsec3Covers reports whether the hash of name falls between the owner and next
// hash of the NSEC3 record. NSEC3.Cover() is also true for the owner itself,
// which exists.
func nsec3Covers(r *dns.NSEC3, name string) bool {
	return r.Cover(name) && !r.Match(name)
}

func nsec3CoverAny(nsec3s []*dns.NSEC3, name string) bool {
	for _, r := range nsec3s {
		if nsec3Covers(r, name) {
			return true
		}
	}
	return false
}

func nsec3OptOutCovers(nsec3s []*dns.NSEC3, name string) bool {
	for _, r := range nsec3s {
		if r.Flags&1 == 1 && nsec3Covers(r, name) {
			return true
		}
	}
	return false
}

// lastNLabels returns the rightmost n labels of name as a fully-qualified
// name, or the root when n <= 0.
func lastNLabels(name string, n int) string {
	if n <= 0 {
		return "."
	}
	labels := dns.SplitDomainName(name)
	if n >= len(labels) {
		return dns.CanonicalName(name)
	}
	return dns.Fqdn(strings.Join(labels[len(labels)-n:], "."))
}

// canonicalNameCmp compares two domain names in DNSSEC canonical order
// (RFC 4034 §6.1): label by label from the rightmost, comparing the raw
// (unescaped, lowercased) octets of each label. A name that is a proper suffix
// of the other sorts first. Returns -1, 0, or 1.
func canonicalNameCmp(a, b string) int {
	al := canonicalLabels(a)
	bl := canonicalLabels(b)
	i, j := len(al)-1, len(bl)-1
	for i >= 0 && j >= 0 {
		if c := bytes.Compare(al[i], bl[j]); c != 0 {
			return c
		}
		i--
		j--
	}
	switch {
	case i < 0 && j < 0:
		return 0
	case i < 0:
		return -1
	default:
		return 1
	}
}

// canonicalLabels splits a name into its raw (unescaped) lowercased labels,
// excluding the root label.
func canonicalLabels(name string) [][]byte {
	name = dns.CanonicalName(name)
	if name == "." {
		return nil
	}
	var labels [][]byte
	cur := []byte{}
	for i := 0; i < len(name); {
		switch c := name[i]; {
		case c == '\\':
			switch {
			case i+3 < len(name) && isDigit(name[i+1]) && isDigit(name[i+2]) && isDigit(name[i+3]):
				cur = append(cur, (name[i+1]-'0')*100+(name[i+2]-'0')*10+(name[i+3]-'0'))
				i += 4
			case i+1 < len(name):
				cur = append(cur, name[i+1])
				i += 2
			default:
				i++
			}
		case c == '.':
			labels = append(labels, cur)
			cur = []byte{}
			i++
		default:
			cur = append(cur, c)
			i++
		}
	}
	return labels
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
