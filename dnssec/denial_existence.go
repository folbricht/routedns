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
// which is the question or, if that is an alias, what it leads to. It returns nil
// when the denial is proven, ErrInsecureDelegation when the queried name falls
// under a provably unsigned zone, or could do so because of opt-out (so the
// answer may be passed through), and an error otherwise (bogus).
//
// Without this, an attacker could forge an NXDOMAIN/NODATA to suppress a record
// (e.g. a DANE/CAA downgrade) and have it accepted as authentic.
func (v *validation) validateDenial(qname string, qtype uint16, rcode int) error {
	var insecure error
	for zone, records := range v.denialRecords(qname, qtype) {
		if nsecProvesDenial(records.nsecs, qname, qtype, rcode) {
			return nil
		}
		if proven, optOut := v.nsec3ProvesDenial(records.nsec3s, qname, qtype, rcode); proven {
			if !optOut {
				return nil
			}
			insecure = fmt.Errorf("%w: opt-out in %s", ErrInsecureDelegation, zone)
		}
	}
	if insecure != nil {
		return insecure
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

// denialRecords returns the NSEC and NSEC3 records from the authority section
// that are signed by a zone at or above qname, since others prove nothing about
// it. Unauthenticated records are discarded so a forged proof cannot be used, and
// so are those that can't be used to deny qname/qtype. The records are grouped by
// the zone that signed them since a proof can't combine records from different
// zones. For example, the NSEC3 records of a parent cover the hashes of names that
// exist in a child. Zones above the closest trust anchor can only deny its DS.
func (v *validation) denialRecords(qname string, qtype uint16) map[string]denialRecords {
	anchor := v.closestAnchor(qname, qtype == dns.TypeDS)
	zones := make(map[string]denialRecords)
	for key, zone := range v.nsSigners() {
		if !dns.IsSubDomain(zone, qname) || !dns.IsSubDomain(anchor, zone) {
			continue
		}
		records := zones[zone]
		for _, rr := range v.nsRRsets[key] {
			switch r := rr.(type) {
			case *dns.NSEC:
				if nsecCanDeny(r, qname, qtype) {
					records.nsecs = append(records.nsecs, r)
				}
			case *dns.NSEC3:
				if nsec3IsUsable(r, zone) && v.nsec3CanDeny(r, qname, qtype) {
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
func (v *validation) nsec3CanDeny(r *dns.NSEC3, qname string, qtype uint16) bool {
	for n := dns.CountLabel(qname); n >= 0; n-- {
		if owner := lastNLabels(qname, n); v.nsec3Matches(r, owner) {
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

// bitmapHasType reports whether a name with the given NSEC/NSEC3 type bitmap has
// records to answer a query for qtype with.
func bitmapHasType(bitmap []uint16, qtype uint16) bool {
	if qtype == dns.TypeANY {
		return slices.ContainsFunc(bitmap, func(t uint16) bool {
			return t != dns.TypeRRSIG && t != dns.TypeNSEC && t != dns.TypeNXNAME
		})
	}
	return slices.Contains(bitmap, qtype) || slices.Contains(bitmap, dns.TypeCNAME)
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

// validateWildcard checks that the authority section proves that there is no
// closer match for the owner name of sig than the wildcard it was expanded from.
// RFC 4035 §5.3.4, RFC 5155 §8.8.
func (v *validation) validateWildcard(sig *dns.RRSIG) error {
	owner := dns.CanonicalName(sig.Hdr.Name)
	ce := lastNLabels(owner, int(sig.Labels))
	nextCloser := lastNLabels(owner, int(sig.Labels)+1)

	records := v.denialRecords(owner, sig.TypeCovered)[dns.CanonicalName(sig.SignerName)]
	for _, n := range records.nsecs {
		if nsecCovers(n, owner) && nsecClosestEncloser(owner, n) == ce {
			return nil
		}
	}
	cover := v.nsec3Covering(records.nsec3s, nextCloser)
	if cover == nil {
		return fmt.Errorf("%w: wildcard expansion to %s", ErrDenialOfExistence, owner)
	}
	if isOptOut(cover) {
		return fmt.Errorf("%w: opt-out for %s", ErrInsecureDelegation, owner)
	}
	return nil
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
// an NSEC matching qname whose bitmap lacks qtype, via a wildcard NODATA, or
// because qname is an empty non-terminal.
func nsecProvesNODATA(nsecs []*dns.NSEC, qname string, qtype uint16) bool {
	qname = dns.CanonicalName(qname)

	// Direct NODATA: an NSEC owning qname with the type (and CNAME) absent.
	for _, n := range nsecs {
		if dns.CanonicalName(n.Hdr.Name) == qname {
			return !bitmapHasType(n.TypeBitMap, qtype)
		}
		if nsecProvesEmptyNonTerminal(n, qname) {
			return true
		}
	}

	// Wildcard NODATA: qname has no exact match (an NSEC covers it) but the
	// wildcard at the closest encloser matches with the type absent.
	for _, cover := range nsecs {
		if !nsecCovers(cover, qname) {
			continue
		}
		wildcard := wildcardAt(nsecClosestEncloser(qname, cover))
		for _, w := range nsecs {
			if dns.CanonicalName(w.Hdr.Name) == wildcard {
				return !bitmapHasType(w.TypeBitMap, qtype)
			}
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
		if nsecProvesEmptyNonTerminal(n, qname) {
			return false
		}
		if nsecCovers(n, qname) {
			ce = nsecClosestEncloser(qname, n)
			covered = true
			break
		}
	}
	if !covered {
		return false
	}

	wildcard := wildcardAt(ce)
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

// nsecProvesEmptyNonTerminal reports whether the NSEC record proves that name
// exists without any records, because there are names below it.
func nsecProvesEmptyNonTerminal(n *dns.NSEC, name string) bool {
	return nsecCovers(n, name) && dns.IsSubDomain(name, dns.CanonicalName(n.NextDomain))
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
// denial for the given response code. If the proof involves an opt-out record,
// there could still be an unsigned delegation (RFC 5155 §9.2).
func (v *validation) nsec3ProvesDenial(nsec3s []*dns.NSEC3, qname string, qtype uint16, rcode int) (proven, optOut bool) {
	if len(nsec3s) == 0 {
		return false, false
	}
	switch rcode {
	case dns.RcodeNameError:
		return v.nsec3ProvesNXDOMAIN(nsec3s, qname)
	case dns.RcodeSuccess:
		return v.nsec3ProvesNODATA(nsec3s, qname, qtype)
	}
	return false, false
}

// nsec3ProvesNODATA proves that qname exists but the queried type does not.
func (v *validation) nsec3ProvesNODATA(nsec3s []*dns.NSEC3, qname string, qtype uint16) (proven, optOut bool) {
	// Direct match with the type (and CNAME) absent.
	if r := v.nsec3Matching(nsec3s, qname); r != nil {
		return !bitmapHasType(r.TypeBitMap, qtype), false
	}

	ce, cover := v.nsec3ClosestEncloser(nsec3s, qname)
	if cover == nil {
		return false, false
	}

	// DS NODATA via opt-out: an unsigned delegation doesn't need to have an
	// NSEC3 (RFC 5155 §8.6).
	if qtype == dns.TypeDS && isOptOut(cover) {
		return true, true
	}

	// Wildcard NODATA: the wildcard at the closest encloser matches with the
	// type absent.
	if r := v.nsec3Matching(nsec3s, wildcardAt(ce)); r != nil {
		return !bitmapHasType(r.TypeBitMap, qtype), isOptOut(cover)
	}
	return false, false
}

// nsec3ProvesNXDOMAIN proves qname does not exist via the closest encloser
// proof and a covering NSEC3 for the wildcard at the closest encloser. With
// opt-out, there could be an (insecure) delegation instead of the wildcard.
// RFC 5155 §8.4, §8.7.
func (v *validation) nsec3ProvesNXDOMAIN(nsec3s []*dns.NSEC3, qname string) (proven, optOut bool) {
	ce, cover := v.nsec3ClosestEncloser(nsec3s, qname)
	if cover == nil {
		return false, false
	}
	if isOptOut(cover) {
		return true, true
	}
	return v.nsec3Covering(nsec3s, wildcardAt(ce)) != nil, false
}

// nsec3ClosestEncloser finds the longest ancestor of qname matched by an NSEC3
// record and returns it together with the record that covers the next closer name
// (that ancestor with one more label from qname), or nil if there isn't one. The
// closest encloser is always a proper ancestor of qname.
func (v *validation) nsec3ClosestEncloser(nsec3s []*dns.NSEC3, qname string) (ce string, cover *dns.NSEC3) {
	for n := dns.CountLabel(qname) - 1; n >= 0; n-- {
		if ce := lastNLabels(qname, n); v.nsec3Matching(nsec3s, ce) != nil {
			return ce, v.nsec3Covering(nsec3s, lastNLabels(qname, n+1))
		}
	}
	return "", nil
}

// nsec3Matching returns the record for name, or nil if there is none.
func (v *validation) nsec3Matching(nsec3s []*dns.NSEC3, name string) *dns.NSEC3 {
	for _, r := range nsec3s {
		if v.nsec3Matches(r, name) {
			return r
		}
	}
	return nil
}

// nsec3Covering returns a record that covers name, or nil if there is none.
func (v *validation) nsec3Covering(nsec3s []*dns.NSEC3, name string) *dns.NSEC3 {
	for _, r := range nsec3s {
		if v.nsec3Covers(r, name) {
			return r
		}
	}
	return nil
}

// nsec3Matches reports whether the NSEC3 record is the one for name.
func (v *validation) nsec3Matches(r *dns.NSEC3, name string) bool {
	owner, zone := splitNSEC3Owner(r)
	return dns.IsSubDomain(zone, name) && v.nsec3Hash(r, name) == owner
}

// nsec3Covers reports whether the hash of name falls between the owner and next
// hash of the NSEC3 record.
func (v *validation) nsec3Covers(r *dns.NSEC3, name string) bool {
	owner, zone := splitNSEC3Owner(r)
	if !dns.IsSubDomain(zone, name) {
		return false
	}
	hash := v.nsec3Hash(r, name)
	if hash == "" {
		return false
	}
	next := strings.ToUpper(r.NextDomain)
	if owner < next {
		return owner < hash && hash < next
	}
	return owner < hash || hash < next // Last one in the zone
}

// nsec3Hash identifies the hash of a name.
type nsec3Hash struct {
	name, salt string
	iterations uint16
}

// nsec3Hash returns the hash of name with the parameters in the NSEC3 record, or
// an empty string if the limit for the response is reached.
func (v *validation) nsec3Hash(r *dns.NSEC3, name string) string {
	key := nsec3Hash{name: name, salt: r.Salt, iterations: r.Iterations}
	hash, ok := v.hashes[key]
	if !ok && v.spendCryptoOp() == nil {
		hash = dns.HashName(name, r.Hash, r.Iterations, r.Salt)
		v.hashes[key] = hash
	}
	return hash
}

// splitNSEC3Owner returns the hash and the zone from the owner name of an NSEC3.
func splitNSEC3Owner(r *dns.NSEC3) (hash, zone string) {
	hash, zone, _ = strings.Cut(dns.CanonicalName(r.Hdr.Name), ".")
	return strings.ToUpper(hash), dns.Fqdn(zone)
}

// Highest number of NSEC3 iterations to accept, see RFC 9276 §3.2
const maxNSEC3Iterations = 150

// nsec3IsUsable reports whether an NSEC3 record signed by zone can be used in a
// proof. RFC 5155 §8.1, §8.2.
func nsec3IsUsable(r *dns.NSEC3, zone string) bool {
	_, ownerZone := splitNSEC3Owner(r)
	return ownerZone == zone && r.Hash == dns.SHA1 && r.Flags <= 1 && r.Iterations <= maxNSEC3Iterations
}

func isOptOut(r *dns.NSEC3) bool {
	return r.Flags&1 == 1
}

// wildcardAt returns the name of the wildcard directly below name.
func wildcardAt(name string) string {
	if name == "." {
		return "*."
	}
	return "*." + name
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
