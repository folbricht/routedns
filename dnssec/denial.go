package dnssec

import (
	"errors"
	"fmt"
	"slices"

	"github.com/miekg/dns"
)

// ErrBogusDenial is returned when an empty DS response lacks an
// authenticated NSEC/NSEC3 proof that the DS RRset does not exist.
// Callers must treat this as a validation failure (bogus), never as an
// insecure delegation.
var ErrBogusDenial = errors.New("dnssec: unauthenticated denial of DS")

// verifyDSDenial checks that the authority section ns carries NSEC or NSEC3
// records, signed by one of the supplied parent-zone keys, that prove no DS
// RRset exists at name. RFC 4035 §5.2 / RFC 5155 §8. It returns true if name is
// an insecure delegation and false if it is not a delegation, but a name in the
// parent zone.
func (v *validation) verifyDSDenial(ns []dns.RR, name string, parentKeys []*dns.DNSKEY) (insecure bool, err error) {
	zone := dns.CanonicalName(parentKeys[0].Hdr.Name)
	rrsets, sigs := groupRRsByTypeAndName(ns)

	var nsec3s []*dns.NSEC3
	for key, rrset := range rrsets {
		if key.rrtype != dns.TypeNSEC && key.rrtype != dns.TypeNSEC3 {
			continue
		}
		if !v.verifyAnyRRSIG(sigs[key], parentKeys, rrset) {
			continue
		}
		for _, rr := range rrset {
			switch r := rr.(type) {
			case *dns.NSEC:
				if nsecDeniesDS(r, name) {
					return true, nil
				}
				if nsecDeniesDelegation(r, name) {
					return false, nil
				}
			case *dns.NSEC3:
				// With opt-out, it can take more than one record
				if nsec3IsUsable(r, zone) && v.nsec3CanDeny(r, name, dns.TypeDS) {
					nsec3s = append(nsec3s, r)
				}
			}
		}
	}
	if v.nsec3DeniesDS(nsec3s, name) {
		return true, nil
	}
	if r := v.nsec3Matching(nsec3s, name); r != nil && bitmapProvesNoDelegation(r.TypeBitMap) {
		return false, nil
	}
	return false, fmt.Errorf("%w for %s", ErrBogusDenial, name)
}

// nsecDeniesDS reports whether the NSEC record proves an insecure delegation
// at name: the name exists as a delegation (NS bit set) in the parent zone
// but carries no DS. RFC 6840 §4.4.
func nsecDeniesDS(r *dns.NSEC, name string) bool {
	if dns.CanonicalName(r.Hdr.Name) != name {
		return false
	}
	return bitmapProvesInsecureDelegation(r.TypeBitMap)
}

// nsecDeniesDelegation reports whether the NSEC record proves that name exists
// without being a delegation. It either has no NS, or no records at all.
func nsecDeniesDelegation(r *dns.NSEC, name string) bool {
	if dns.CanonicalName(r.Hdr.Name) == name {
		return bitmapProvesNoDelegation(r.TypeBitMap)
	}
	return nsecProvesEmptyNonTerminal(r, name)
}

// nsec3DeniesDS reports whether the NSEC3 records prove an insecure delegation
// at name, either by an exact hash match with NS-but-no-DS, or by a closest
// encloser proof with an opt-out span (RFC 5155 §6, §8.6). The span alone isn't
// enough. Names below a DNAME are always covered by one, but can't be delegations.
// The records must be allowed by nsec3CanDeny.
func (v *validation) nsec3DeniesDS(nsec3s []*dns.NSEC3, name string) bool {
	if r := v.nsec3Matching(nsec3s, name); r != nil {
		return bitmapProvesInsecureDelegation(r.TypeBitMap)
	}
	_, cover := v.nsec3ClosestEncloser(nsec3s, name)
	return cover != nil && isOptOut(cover)
}

// bitmapProvesInsecureDelegation reports whether an NSEC/NSEC3 type bitmap at
// a delegation point indicates an unsigned child: NS present, DS and SOA
// absent. SOA present would mean we are at the child apex, not the parent
// side of the cut.
func bitmapProvesInsecureDelegation(bitmap []uint16) bool {
	return slices.Contains(bitmap, dns.TypeNS) &&
		!slices.Contains(bitmap, dns.TypeDS) &&
		!slices.Contains(bitmap, dns.TypeSOA)
}

// bitmapProvesNoDelegation reports whether the type bitmap of a name in the
// parent zone indicates that there is no zone cut.
func bitmapProvesNoDelegation(bitmap []uint16) bool {
	return !slices.Contains(bitmap, dns.TypeNS) && !slices.Contains(bitmap, dns.TypeDS)
}
