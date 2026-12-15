package dnssec

import (
	"crypto"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// TestBuildChainOfTrustRejectsUnsignedDS exercises the on-path attacker
// scenario where the RRSIG covering a DS RRset is stripped (or never
// supplied). The attacker serves a forged DS that hashes their own KSK,
// signs their own DNSKEY set, and signs a forged answer. Without a
// covering RRSIG on the DS RRset the chain of trust is broken and
// validation must fail.
func TestBuildChainOfTrustRejectsUnsignedDS(t *testing.T) {
	now := time.Now()

	// Legitimate root keys — the trust anchor.
	rootKSK, rootKSKpriv := genKey(t, ".", 257)
	rootZSK, _ := genKey(t, ".", 256)
	rootDNSKEYSig := signRRset(t, rootKSK, rootKSKpriv, now, []dns.RR{rootZSK, rootKSK})

	// Attacker-controlled keys for the victim zone.
	attackerKSK, attackerKSKpriv := genKey(t, "victim.", 257)
	attackerZSK, attackerZSKpriv := genKey(t, "victim.", 256)
	attackerDNSKEYSig := signRRset(t, attackerKSK, attackerKSKpriv, now, []dns.RR{attackerZSK, attackerKSK})

	// Forged DS for victim. that hashes the attacker KSK. This is what an
	// honest root would refuse to sign — and the attacker cannot sign it
	// with the root ZSK — so it is served WITHOUT an RRSIG.
	attackerDS := attackerKSK.ToDS(dns.SHA256)
	require.NotNil(t, attackerDS)

	// Forged answer signed by the attacker's ZSK.
	forgedA, _ := dns.NewRR("victim. 300 IN A 6.6.6.6")
	forgedASig := signRRset(t, attackerZSK, attackerZSKpriv, now, []dns.RR{forgedA})

	resolver := func(q *dns.Msg) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		name := dns.CanonicalName(q.Question[0].Name)
		switch q.Question[0].Qtype {
		case dns.TypeDNSKEY:
			switch name {
			case ".":
				a.Answer = []dns.RR{rootZSK, rootKSK, rootDNSKEYSig}
			case "victim.":
				a.Answer = []dns.RR{attackerZSK, attackerKSK, attackerDNSKEYSig}
			}
		case dns.TypeDS:
			if name == "victim." {
				a.Answer = []dns.RR{attackerDS} // no RRSIG
			}
		}
		return a, nil
	}

	v := NewValidator(WithResolver(resolver), WithTime(func() time.Time { return now }))
	rootAnchor := rootKSK.ToDS(dns.SHA256)
	v.SetAnchor(".", rootAnchor.KeyTag, rootAnchor.Algorithm, rootAnchor.DigestType, rootAnchor.Digest)

	answer := new(dns.Msg)
	answer.SetQuestion("victim.", dns.TypeA)
	answer.Answer = []dns.RR{forgedA, forgedASig}

	err := v.Validate(answer)
	require.ErrorIs(t, err, ErrNoSignature, "unsigned DS RRset must be rejected as bogus")
}

// TestBuildChainOfTrustAcceptsSignedDS is the positive counterpart: when
// the parent zone properly signs the child DS RRset, validation succeeds.
func TestBuildChainOfTrustAcceptsSignedDS(t *testing.T) {
	now := time.Now()

	rootKSK, rootKSKpriv := genKey(t, ".", 257)
	rootZSK, rootZSKpriv := genKey(t, ".", 256)
	rootDNSKEYSig := signRRset(t, rootKSK, rootKSKpriv, now, []dns.RR{rootZSK, rootKSK})

	childKSK, childKSKpriv := genKey(t, "child.", 257)
	childZSK, childZSKpriv := genKey(t, "child.", 256)
	childDNSKEYSig := signRRset(t, childKSK, childKSKpriv, now, []dns.RR{childZSK, childKSK})

	childDS := childKSK.ToDS(dns.SHA256)
	require.NotNil(t, childDS)
	childDSSig := signRRset(t, rootZSK, rootZSKpriv, now, []dns.RR{childDS})

	childA, _ := dns.NewRR("child. 300 IN A 1.2.3.4")
	childASig := signRRset(t, childZSK, childZSKpriv, now, []dns.RR{childA})

	resolver := func(q *dns.Msg) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		name := dns.CanonicalName(q.Question[0].Name)
		switch q.Question[0].Qtype {
		case dns.TypeDNSKEY:
			switch name {
			case ".":
				a.Answer = []dns.RR{rootZSK, rootKSK, rootDNSKEYSig}
			case "child.":
				a.Answer = []dns.RR{childZSK, childKSK, childDNSKEYSig}
			}
		case dns.TypeDS:
			if name == "child." {
				a.Answer = []dns.RR{childDS, childDSSig}
			}
		}
		return a, nil
	}

	v := NewValidator(WithResolver(resolver), WithTime(func() time.Time { return now }))
	rootAnchor := rootKSK.ToDS(dns.SHA256)
	v.SetAnchor(".", rootAnchor.KeyTag, rootAnchor.Algorithm, rootAnchor.DigestType, rootAnchor.Digest)

	answer := new(dns.Msg)
	answer.SetQuestion("child.", dns.TypeA)
	answer.Answer = []dns.RR{childA, childASig}

	require.NoError(t, v.Validate(answer))
}

// TestValidateAcceptsCSKZone covers a zone signed by a single combined signing
// key (CSK, flags 257) that signs every RRset, including its own answers and
// the DS RRset of a delegated child.
func TestValidateAcceptsCSKZone(t *testing.T) {
	now := time.Now()

	rootKSK, rootKSKpriv := genKey(t, ".", 257)
	rootZSK, rootZSKpriv := genKey(t, ".", 256)
	rootDNSKEYSig := signRRset(t, rootKSK, rootKSKpriv, now, []dns.RR{rootZSK, rootKSK})

	csk, cskPriv := genKey(t, "csk.", 257)
	cskDNSKEYSig := signRRset(t, csk, cskPriv, now, []dns.RR{csk})
	cskDS := csk.ToDS(dns.SHA256)
	cskDSSig := signRRset(t, rootZSK, rootZSKpriv, now, []dns.RR{cskDS})

	childKSK, childKSKpriv := genKey(t, "child.csk.", 257)
	childZSK, childZSKpriv := genKey(t, "child.csk.", 256)
	childDNSKEYSig := signRRset(t, childKSK, childKSKpriv, now, []dns.RR{childZSK, childKSK})
	childDS := childKSK.ToDS(dns.SHA256)
	childDSSig := signRRset(t, csk, cskPriv, now, []dns.RR{childDS})

	cskA, _ := dns.NewRR("csk. 300 IN A 1.2.3.4")
	cskASig := signRRset(t, csk, cskPriv, now, []dns.RR{cskA})
	childA, _ := dns.NewRR("child.csk. 300 IN A 5.6.7.8")
	childASig := signRRset(t, childZSK, childZSKpriv, now, []dns.RR{childA})

	resolver := func(q *dns.Msg) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		name := dns.CanonicalName(q.Question[0].Name)
		switch q.Question[0].Qtype {
		case dns.TypeDNSKEY:
			switch name {
			case ".":
				a.Answer = []dns.RR{rootZSK, rootKSK, rootDNSKEYSig}
			case "csk.":
				a.Answer = []dns.RR{csk, cskDNSKEYSig}
			case "child.csk.":
				a.Answer = []dns.RR{childZSK, childKSK, childDNSKEYSig}
			}
		case dns.TypeDS:
			switch name {
			case "csk.":
				a.Answer = []dns.RR{cskDS, cskDSSig}
			case "child.csk.":
				a.Answer = []dns.RR{childDS, childDSSig}
			}
		}
		return a, nil
	}

	v := NewValidator(WithResolver(resolver), WithTime(func() time.Time { return now }))
	rootAnchor := rootKSK.ToDS(dns.SHA256)
	v.SetAnchor(".", rootAnchor.KeyTag, rootAnchor.Algorithm, rootAnchor.DigestType, rootAnchor.Digest)

	answer := new(dns.Msg)
	answer.SetQuestion("csk.", dns.TypeA)
	answer.Answer = []dns.RR{cskA, cskASig}
	require.NoError(t, v.Validate(answer))

	answer = new(dns.Msg)
	answer.SetQuestion("child.csk.", dns.TypeA)
	answer.Answer = []dns.RR{childA, childASig}
	require.NoError(t, v.Validate(answer))
}

// TestValidateAcceptsRRsetDuringZSKRollover covers a ZSK rollover where the
// answer RRset carries two RRSIGs: one from a retired ZSK that is no longer in
// the published DNSKEY set, and one from the current ZSK. The retired
// signature appears first. The validator must try every RRSIG and accept the
// RRset on the current one, rather than failing on the first.
func TestValidateAcceptsRRsetDuringZSKRollover(t *testing.T) {
	now := time.Now()

	rootKSK, rootKSKpriv := genKey(t, ".", 257)
	rootZSK, rootZSKpriv := genKey(t, ".", 256)
	rootDNSKEYSig := signRRset(t, rootKSK, rootKSKpriv, now, []dns.RR{rootZSK, rootKSK})

	childKSK, childKSKpriv := genKey(t, "child.", 257)
	childZSK, childZSKpriv := genKey(t, "child.", 256)
	// Retired ZSK: still signs the answer, but is no longer published in the
	// child's DNSKEY RRset, so its RRSIG cannot be verified.
	retiredZSK, retiredZSKpriv := genKey(t, "child.", 256)
	childDNSKEYSig := signRRset(t, childKSK, childKSKpriv, now, []dns.RR{childZSK, childKSK})

	childDS := childKSK.ToDS(dns.SHA256)
	require.NotNil(t, childDS)
	childDSSig := signRRset(t, rootZSK, rootZSKpriv, now, []dns.RR{childDS})

	childA, _ := dns.NewRR("child. 300 IN A 1.2.3.4")
	retiredASig := signRRset(t, retiredZSK, retiredZSKpriv, now, []dns.RR{childA})
	currentASig := signRRset(t, childZSK, childZSKpriv, now, []dns.RR{childA})

	resolver := func(q *dns.Msg) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		name := dns.CanonicalName(q.Question[0].Name)
		switch q.Question[0].Qtype {
		case dns.TypeDNSKEY:
			switch name {
			case ".":
				a.Answer = []dns.RR{rootZSK, rootKSK, rootDNSKEYSig}
			case "child.":
				a.Answer = []dns.RR{childZSK, childKSK, childDNSKEYSig}
			}
		case dns.TypeDS:
			if name == "child." {
				a.Answer = []dns.RR{childDS, childDSSig}
			}
		}
		return a, nil
	}

	v := NewValidator(WithResolver(resolver), WithTime(func() time.Time { return now }))
	rootAnchor := rootKSK.ToDS(dns.SHA256)
	v.SetAnchor(".", rootAnchor.KeyTag, rootAnchor.Algorithm, rootAnchor.DigestType, rootAnchor.Digest)

	answer := new(dns.Msg)
	answer.SetQuestion("child.", dns.TypeA)
	// Retired signature first to ensure the first-RRSIG-only path would fail.
	answer.Answer = []dns.RR{childA, retiredASig, currentASig}

	require.NoError(t, v.Validate(answer))
}

// TestValidateRejectsStrippedRRSIGWithEmptyDS reproduces the downgrade attack
// where an on-path attacker strips the RRSIG from a signed zone's answer and
// then replies NODATA to the validator's follow-up DS query. Without an
// authenticated NSEC/NSEC3 denial, the empty DS response must be treated as
// bogus, not as proof of an insecure delegation.
func TestValidateRejectsStrippedRRSIGWithEmptyDS(t *testing.T) {
	now := time.Now()

	rootKSK, rootKSKpriv := genKey(t, ".", 257)
	rootZSK, _ := genKey(t, ".", 256)
	rootDNSKEYSig := signRRset(t, rootKSK, rootKSKpriv, now, []dns.RR{rootZSK, rootKSK})

	// Forged answer for a zone that is actually signed. Attacker strips the
	// covering RRSIG so the validator falls into checkInsecureDelegation.
	forgedA, _ := dns.NewRR("signed. 300 IN A 6.6.6.6")

	resolver := func(q *dns.Msg) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		name := dns.CanonicalName(q.Question[0].Name)
		switch q.Question[0].Qtype {
		case dns.TypeDNSKEY:
			if name == "." {
				a.Answer = []dns.RR{rootZSK, rootKSK, rootDNSKEYSig}
			}
		case dns.TypeDS:
			// Attacker returns empty NOERROR with no NSEC/NSEC3 in
			// authority — an unauthenticated denial.
		}
		return a, nil
	}

	v := NewValidator(WithResolver(resolver), WithTime(func() time.Time { return now }))
	rootAnchor := rootKSK.ToDS(dns.SHA256)
	v.SetAnchor(".", rootAnchor.KeyTag, rootAnchor.Algorithm, rootAnchor.DigestType, rootAnchor.Digest)

	answer := new(dns.Msg)
	answer.SetQuestion("signed.", dns.TypeA)
	answer.Answer = []dns.RR{forgedA}

	err := v.Validate(answer)
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrInsecureDelegation),
		"unauthenticated empty DS must be bogus, not an insecure delegation; got %v", err)
}

// TestBuildChainOfTrustRejectsEmptyDSWithoutDenial covers the second downgrade
// path: the answer carries an attacker-signed RRSIG, so validation enters
// buildChainOfTrust for the signer zone. The attacker then returns an empty DS
// response for that zone. Without authenticated denial this must be bogus.
func TestBuildChainOfTrustRejectsEmptyDSWithoutDenial(t *testing.T) {
	now := time.Now()

	rootKSK, rootKSKpriv := genKey(t, ".", 257)
	rootZSK, _ := genKey(t, ".", 256)
	rootDNSKEYSig := signRRset(t, rootKSK, rootKSKpriv, now, []dns.RR{rootZSK, rootKSK})

	attackerKSK, attackerKSKpriv := genKey(t, "victim.", 257)
	attackerZSK, attackerZSKpriv := genKey(t, "victim.", 256)
	attackerDNSKEYSig := signRRset(t, attackerKSK, attackerKSKpriv, now, []dns.RR{attackerZSK, attackerKSK})

	forgedA, _ := dns.NewRR("victim. 300 IN A 6.6.6.6")
	forgedASig := signRRset(t, attackerZSK, attackerZSKpriv, now, []dns.RR{forgedA})

	resolver := func(q *dns.Msg) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		name := dns.CanonicalName(q.Question[0].Name)
		switch q.Question[0].Qtype {
		case dns.TypeDNSKEY:
			switch name {
			case ".":
				a.Answer = []dns.RR{rootZSK, rootKSK, rootDNSKEYSig}
			case "victim.":
				a.Answer = []dns.RR{attackerZSK, attackerKSK, attackerDNSKEYSig}
			}
		case dns.TypeDS:
			// Attacker returns empty NOERROR for victim. DS — no NSEC/NSEC3.
		}
		return a, nil
	}

	v := NewValidator(WithResolver(resolver), WithTime(func() time.Time { return now }))
	rootAnchor := rootKSK.ToDS(dns.SHA256)
	v.SetAnchor(".", rootAnchor.KeyTag, rootAnchor.Algorithm, rootAnchor.DigestType, rootAnchor.Digest)

	answer := new(dns.Msg)
	answer.SetQuestion("victim.", dns.TypeA)
	answer.Answer = []dns.RR{forgedA, forgedASig}

	err := v.Validate(answer)
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrInsecureDelegation),
		"unauthenticated empty DS in chain must be bogus, not insecure; got %v", err)
}

// TestValidateAcceptsProvenInsecureDelegation is the positive counterpart:
// the parent zone serves a signed NSEC record proving no DS exists for the
// child. This is a legitimate insecure delegation and must yield
// ErrInsecureDelegation so the caller can pass the unsigned answer through.
func TestValidateAcceptsProvenInsecureDelegation(t *testing.T) {
	now := time.Now()

	rootKSK, rootKSKpriv := genKey(t, ".", 257)
	rootZSK, rootZSKpriv := genKey(t, ".", 256)
	rootDNSKEYSig := signRRset(t, rootKSK, rootKSKpriv, now, []dns.RR{rootZSK, rootKSK})

	// Root-signed NSEC at "unsigned." proving the delegation exists (NS in
	// bitmap) but has no DS.
	nsec := &dns.NSEC{
		Hdr: dns.RR_Header{
			Name:   "unsigned.",
			Rrtype: dns.TypeNSEC,
			Class:  dns.ClassINET,
			Ttl:    300,
		},
		NextDomain: "\x00.unsigned.",
		TypeBitMap: []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC},
	}
	nsecSig := signRRset(t, rootZSK, rootZSKpriv, now, []dns.RR{nsec})

	unsignedA, _ := dns.NewRR("unsigned. 300 IN A 1.2.3.4")

	resolver := func(q *dns.Msg) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		name := dns.CanonicalName(q.Question[0].Name)
		switch q.Question[0].Qtype {
		case dns.TypeDNSKEY:
			if name == "." {
				a.Answer = []dns.RR{rootZSK, rootKSK, rootDNSKEYSig}
			}
		case dns.TypeDS:
			if name == "unsigned." {
				a.Ns = []dns.RR{nsec, nsecSig}
			}
		}
		return a, nil
	}

	v := NewValidator(WithResolver(resolver), WithTime(func() time.Time { return now }))
	rootAnchor := rootKSK.ToDS(dns.SHA256)
	v.SetAnchor(".", rootAnchor.KeyTag, rootAnchor.Algorithm, rootAnchor.DigestType, rootAnchor.Digest)

	answer := new(dns.Msg)
	answer.SetQuestion("unsigned.", dns.TypeA)
	answer.Answer = []dns.RR{unsignedA}

	err := v.Validate(answer)
	require.ErrorIs(t, err, ErrInsecureDelegation,
		"NSEC-proven absence of DS must yield ErrInsecureDelegation; got %v", err)
}

// TestValidateRejectsForgedNSECDenial ensures an attacker cannot fabricate an
// NSEC denial signed with their own key — the NSEC RRSIG must chain to the
// trust anchor via the parent zone.
func TestValidateRejectsForgedNSECDenial(t *testing.T) {
	now := time.Now()

	rootKSK, rootKSKpriv := genKey(t, ".", 257)
	rootZSK, _ := genKey(t, ".", 256)
	rootDNSKEYSig := signRRset(t, rootKSK, rootKSKpriv, now, []dns.RR{rootZSK, rootKSK})

	// Attacker generates their own key claiming to be the root ZSK and signs
	// an NSEC denying DS for "signed.".
	fakeRootZSK, fakeRootZSKpriv := genKey(t, ".", 256)
	nsec := &dns.NSEC{
		Hdr:        dns.RR_Header{Name: "signed.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: "\x00.signed.",
		TypeBitMap: []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC},
	}
	forgedNSECSig := signRRset(t, fakeRootZSK, fakeRootZSKpriv, now, []dns.RR{nsec})

	forgedA, _ := dns.NewRR("signed. 300 IN A 6.6.6.6")

	resolver := func(q *dns.Msg) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		name := dns.CanonicalName(q.Question[0].Name)
		switch q.Question[0].Qtype {
		case dns.TypeDNSKEY:
			if name == "." {
				a.Answer = []dns.RR{rootZSK, rootKSK, rootDNSKEYSig}
			}
		case dns.TypeDS:
			if name == "signed." {
				a.Ns = []dns.RR{nsec, forgedNSECSig}
			}
		}
		return a, nil
	}

	v := NewValidator(WithResolver(resolver), WithTime(func() time.Time { return now }))
	rootAnchor := rootKSK.ToDS(dns.SHA256)
	v.SetAnchor(".", rootAnchor.KeyTag, rootAnchor.Algorithm, rootAnchor.DigestType, rootAnchor.Digest)

	answer := new(dns.Msg)
	answer.SetQuestion("signed.", dns.TypeA)
	answer.Answer = []dns.RR{forgedA}

	err := v.Validate(answer)
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrInsecureDelegation),
		"NSEC signed by an untrusted key must be rejected; got %v", err)
}

// TestValidateRejectsCrossZoneSignerName reproduces the RFC 4035 §5.3.1
// bypass: an attacker who controls a legitimately signed zone returns a
// forged A record for an unrelated owner name covered by an RRSIG whose
// SignerName is the attacker's zone. The attacker zone → root chain is
// valid and the cryptographic signature verifies, but the signer is not at
// or above the owner name in the DNS hierarchy and MUST be rejected.
//
// miekg/dns RRSIG.Verify() has its own guard, but it is a textual
// strings.HasSuffix check rather than a label-aware comparison, so an
// attacker zone "tim." passes the library check for owner "victim." even
// though "tim." is a sibling of "victim.", not an ancestor.
func TestValidateRejectsCrossZoneSignerName(t *testing.T) {
	now := time.Now()

	rootKSK, rootKSKpriv := genKey(t, ".", 257)
	rootZSK, rootZSKpriv := genKey(t, ".", 256)
	rootDNSKEYSig := signRRset(t, rootKSK, rootKSKpriv, now, []dns.RR{rootZSK, rootKSK})

	// "tim." is a real, properly delegated, DNSSEC-signed zone the attacker
	// controls. It is NOT an ancestor of "victim." but is a textual suffix.
	attackerKSK, attackerKSKpriv := genKey(t, "tim.", 257)
	attackerZSK, attackerZSKpriv := genKey(t, "tim.", 256)
	attackerDNSKEYSig := signRRset(t, attackerKSK, attackerKSKpriv, now, []dns.RR{attackerZSK, attackerKSK})
	attackerDS := attackerKSK.ToDS(dns.SHA256)
	require.NotNil(t, attackerDS)
	attackerDSSig := signRRset(t, rootZSK, rootZSKpriv, now, []dns.RR{attackerDS})

	// Forged answer for victim. signed by the attacker's ZSK. signRRset sets
	// SignerName = key owner, so this RRSIG has owner=victim. and
	// SignerName=tim. — out of bailiwick.
	forgedA, _ := dns.NewRR("victim. 300 IN A 6.6.6.6")
	forgedASig := signRRset(t, attackerZSK, attackerZSKpriv, now, []dns.RR{forgedA})
	require.Equal(t, "tim.", forgedASig.SignerName)

	resolver := func(q *dns.Msg) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		name := dns.CanonicalName(q.Question[0].Name)
		switch q.Question[0].Qtype {
		case dns.TypeDNSKEY:
			switch name {
			case ".":
				a.Answer = []dns.RR{rootZSK, rootKSK, rootDNSKEYSig}
			case "tim.":
				a.Answer = []dns.RR{attackerZSK, attackerKSK, attackerDNSKEYSig}
			}
		case dns.TypeDS:
			if name == "tim." {
				a.Answer = []dns.RR{attackerDS, attackerDSSig}
			}
		}
		return a, nil
	}

	v := NewValidator(WithResolver(resolver), WithTime(func() time.Time { return now }))
	rootAnchor := rootKSK.ToDS(dns.SHA256)
	v.SetAnchor(".", rootAnchor.KeyTag, rootAnchor.Algorithm, rootAnchor.DigestType, rootAnchor.Digest)

	answer := new(dns.Msg)
	answer.SetQuestion("victim.", dns.TypeA)
	answer.Answer = []dns.RR{forgedA, forgedASig}

	err := v.Validate(answer)
	require.ErrorIs(t, err, ErrSignerOutOfBailiwick,
		"RRSIG whose SignerName is not at or above the owner name must be rejected; got %v", err)
}

// TestValidateAcceptsAncestorSignerName is the positive counterpart: an RRset
// at www.child. signed by the child. zone's ZSK (SignerName=child., a proper
// ancestor of the owner) must validate.
func TestValidateAcceptsAncestorSignerName(t *testing.T) {
	now := time.Now()

	rootKSK, rootKSKpriv := genKey(t, ".", 257)
	rootZSK, rootZSKpriv := genKey(t, ".", 256)
	rootDNSKEYSig := signRRset(t, rootKSK, rootKSKpriv, now, []dns.RR{rootZSK, rootKSK})

	childKSK, childKSKpriv := genKey(t, "child.", 257)
	childZSK, childZSKpriv := genKey(t, "child.", 256)
	childDNSKEYSig := signRRset(t, childKSK, childKSKpriv, now, []dns.RR{childZSK, childKSK})
	childDS := childKSK.ToDS(dns.SHA256)
	require.NotNil(t, childDS)
	childDSSig := signRRset(t, rootZSK, rootZSKpriv, now, []dns.RR{childDS})

	wwwA, _ := dns.NewRR("www.child. 300 IN A 1.2.3.4")
	wwwASig := signRRset(t, childZSK, childZSKpriv, now, []dns.RR{wwwA})
	require.Equal(t, "child.", wwwASig.SignerName)

	resolver := func(q *dns.Msg) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		name := dns.CanonicalName(q.Question[0].Name)
		switch q.Question[0].Qtype {
		case dns.TypeDNSKEY:
			switch name {
			case ".":
				a.Answer = []dns.RR{rootZSK, rootKSK, rootDNSKEYSig}
			case "child.":
				a.Answer = []dns.RR{childZSK, childKSK, childDNSKEYSig}
			}
		case dns.TypeDS:
			if name == "child." {
				a.Answer = []dns.RR{childDS, childDSSig}
			}
		}
		return a, nil
	}

	v := NewValidator(WithResolver(resolver), WithTime(func() time.Time { return now }))
	rootAnchor := rootKSK.ToDS(dns.SHA256)
	v.SetAnchor(".", rootAnchor.KeyTag, rootAnchor.Algorithm, rootAnchor.DigestType, rootAnchor.Digest)

	answer := new(dns.Msg)
	answer.SetQuestion("www.child.", dns.TypeA)
	answer.Answer = []dns.RR{wwwA, wwwASig}

	require.NoError(t, v.Validate(answer))
}

// TestValidateRejectsExpiredRRSIG reproduces the signature-replay scenario
// where an on-path attacker (or malicious upstream) serves a previously
// legitimate answer whose covering RRSIG has since expired. The cryptographic
// signature still verifies, but its validity period has elapsed, so it MUST be
// rejected. The chain of trust (DNSKEY self-signature, DS) remains current so
// the test isolates the answer RRSIG's expiry.
func TestValidateRejectsExpiredRRSIG(t *testing.T) {
	now := time.Now()

	rootKSK, rootKSKpriv := genKey(t, ".", 257)
	rootZSK, rootZSKpriv := genKey(t, ".", 256)
	rootDNSKEYSig := signRRset(t, rootKSK, rootKSKpriv, now, []dns.RR{rootZSK, rootKSK})

	childKSK, childKSKpriv := genKey(t, "child.", 257)
	childZSK, childZSKpriv := genKey(t, "child.", 256)
	childDNSKEYSig := signRRset(t, childKSK, childKSKpriv, now, []dns.RR{childZSK, childKSK})

	childDS := childKSK.ToDS(dns.SHA256)
	require.NotNil(t, childDS)
	childDSSig := signRRset(t, rootZSK, rootZSKpriv, now, []dns.RR{childDS})

	// The answer is signed with a validity window two hours in the past
	// ([-3h, -1h] relative to now), so it is cryptographically valid but
	// expired from the validator's perspective.
	childA, _ := dns.NewRR("child. 300 IN A 1.2.3.4")
	childASig := signRRset(t, childZSK, childZSKpriv, now.Add(-2*time.Hour), []dns.RR{childA})

	resolver := func(q *dns.Msg) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		name := dns.CanonicalName(q.Question[0].Name)
		switch q.Question[0].Qtype {
		case dns.TypeDNSKEY:
			switch name {
			case ".":
				a.Answer = []dns.RR{rootZSK, rootKSK, rootDNSKEYSig}
			case "child.":
				a.Answer = []dns.RR{childZSK, childKSK, childDNSKEYSig}
			}
		case dns.TypeDS:
			if name == "child." {
				a.Answer = []dns.RR{childDS, childDSSig}
			}
		}
		return a, nil
	}

	v := NewValidator(WithResolver(resolver), WithTime(func() time.Time { return now }))
	rootAnchor := rootKSK.ToDS(dns.SHA256)
	v.SetAnchor(".", rootAnchor.KeyTag, rootAnchor.Algorithm, rootAnchor.DigestType, rootAnchor.Digest)

	answer := new(dns.Msg)
	answer.SetQuestion("child.", dns.TypeA)
	answer.Answer = []dns.RR{childA, childASig}

	err := v.Validate(answer)
	require.ErrorIs(t, err, ErrSignatureExpired,
		"an RRSIG outside its validity period must be rejected; got %v", err)
}

// genKey creates an ECDSAP256SHA256 DNSKEY for the given owner and flags
// (256 = ZSK, 257 = KSK) and returns the public DNSKEY plus its private signer.
func genKey(t testing.TB, owner string, flags uint16) (*dns.DNSKEY, crypto.Signer) {
	t.Helper()
	k := &dns.DNSKEY{
		Hdr: dns.RR_Header{
			Name:   owner,
			Rrtype: dns.TypeDNSKEY,
			Class:  dns.ClassINET,
			Ttl:    3600,
		},
		Flags:     flags,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	priv, err := k.Generate(256)
	require.NoError(t, err)
	if k.KeyTag() == 0 { // The library refuses to sign with it
		return genKey(t, owner, flags)
	}
	signer, ok := priv.(crypto.Signer)
	require.True(t, ok, "generated key must implement crypto.Signer")
	return k, signer
}

// signRRset produces an RRSIG over rrset using the given DNSKEY/private pair.
func signRRset(t testing.TB, key *dns.DNSKEY, priv crypto.Signer, now time.Time, rrset []dns.RR) *dns.RRSIG {
	t.Helper()
	sig := &dns.RRSIG{
		Hdr: dns.RR_Header{
			Name:   rrset[0].Header().Name,
			Rrtype: dns.TypeRRSIG,
			Class:  dns.ClassINET,
			Ttl:    rrset[0].Header().Ttl,
		},
		Algorithm:  key.Algorithm,
		SignerName: key.Hdr.Name,
		KeyTag:     key.KeyTag(),
		Inception:  uint32(now.Add(-time.Hour).Unix()),
		Expiration: uint32(now.Add(time.Hour).Unix()),
	}
	require.NoError(t, sig.Sign(priv, rrset))
	return sig
}

// TestBuildChainOfTrustRevokedKeyInRRset covers an RFC 5011 rollover where the
// DNSKEY RRset still carries a revoked key. The self-signature covers the full
// RRset, so it must verify with the revoked key included, while the revoked
// key itself must not be usable to sign data.
func TestBuildChainOfTrustRevokedKeyInRRset(t *testing.T) {
	now := time.Now()

	rootKSK, rootKSKpriv := genKey(t, ".", 257)
	rootZSK, _ := genKey(t, ".", 256)
	revoked, revokedPriv := genKey(t, ".", 257|dns.REVOKE)
	rootDNSKEYSig := signRRset(t, rootKSK, rootKSKpriv, now, []dns.RR{rootZSK, rootKSK, revoked})

	resolver := func(q *dns.Msg) (*dns.Msg, error) {
		a := new(dns.Msg)
		a.SetReply(q)
		if q.Question[0].Qtype == dns.TypeDNSKEY {
			a.Answer = []dns.RR{rootZSK, rootKSK, revoked, rootDNSKEYSig}
		}
		return a, nil
	}

	v := NewValidator(WithResolver(resolver), WithTime(func() time.Time { return now }))
	rootAnchor := rootKSK.ToDS(dns.SHA256)
	v.SetAnchor(".", rootAnchor.KeyTag, rootAnchor.Algorithm, rootAnchor.DigestType, rootAnchor.Digest)

	keys, err := v.newValidation(nil).buildChainOfTrust(".")
	require.NoError(t, err)
	require.ElementsMatch(t, []*dns.DNSKEY{rootZSK, rootKSK}, keys)

	txt, _ := dns.NewRR(". 300 IN TXT \"forged\"")
	txtSig := signRRset(t, revoked, revokedPriv, now, []dns.RR{txt})
	require.Error(t, v.newValidation(nil).validateRRset([]dns.RR{txt}, []*dns.RRSIG{txtSig}))
}

// TestFindZoneBelowNonCut: not every label is a zone cut. Delegations, signed or
// not, can be any number of labels below the zone they are in.
func TestFindZoneBelowNonCut(t *testing.T) {
	nsec3 := func(t *testing.T, env denialEnv) []dns.RR {
		return signNSEC3Chain(t, env.childZSK, env.childZSKpriv, env.now, "child.",
			[]string{"child.", "ent.child.", "host.ent.child.", "zone.host.ent.child."},
			map[string][]uint16{
				"child.":               {dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY},
				"ent.child.":           {},
				"host.ent.child.":      {dns.TypeA, dns.TypeRRSIG},
				"zone.host.ent.child.": {dns.TypeNS},
			})
	}
	// Returns the proofs for ent.child., host.ent.child. and zone.host.ent.child.
	proofs := map[string]func(*testing.T, denialEnv) [3][]dns.RR{
		"NSEC": func(t *testing.T, env denialEnv) [3][]dns.RR {
			return [3][]dns.RR{
				env.nsec(t, "child.", "host.ent.child.", dns.TypeNS, dns.TypeSOA),
				env.nsec(t, "host.ent.child.", "zone.host.ent.child.", dns.TypeA),
				env.nsec(t, "zone.host.ent.child.", "child.", dns.TypeNS),
			}
		},
		"NSEC3": func(t *testing.T, env denialEnv) [3][]dns.RR {
			return [3][]dns.RR{nsec3(t, env), nsec3(t, env), nsec3(t, env)}
		},
	}
	for name, proof := range proofs {
		t.Run(name, func(t *testing.T) {
			setup := func(t *testing.T) denialEnv {
				env := newSignedChildEnv(t)
				p := proof(t, env)
				env.authority[rrsetKey{"ent.child.", dns.TypeDS}] = p[0]
				env.authority[rrsetKey{"host.ent.child.", dns.TypeDS}] = p[1]
				env.authority[rrsetKey{"zone.host.ent.child.", dns.TypeDS}] = p[2]
				return env
			}
			a := unsignedRR(t, "www.zone.host.ent.child. 300 IN A 192.0.2.1")
			answer := response(a.Header().Name, dns.TypeA, dns.RcodeSuccess, []dns.RR{a}, nil)

			t.Run("unsigned zone", func(t *testing.T) {
				env := setup(t)
				require.ErrorIs(t, env.v.Validate(answer), ErrInsecureDelegation)
			})

			t.Run("signed zone", func(t *testing.T) {
				env := setup(t)
				key, priv := genKey(t, "zone.host.ent.child.", 257)
				ds := key.ToDS(dns.SHA256)
				env.answer[rrsetKey{"zone.host.ent.child.", dns.TypeDS}] = []dns.RR{ds, signRRset(t, env.childZSK, env.childZSKpriv, env.now, []dns.RR{ds})}
				env.answer[rrsetKey{"zone.host.ent.child.", dns.TypeDNSKEY}] = []dns.RR{key, signRRset(t, key, priv, env.now, []dns.RR{key})}

				signed := []dns.RR{a, signRRset(t, key, priv, env.now, []dns.RR{a})}
				require.NoError(t, env.v.Validate(response(a.Header().Name, dns.TypeA, dns.RcodeSuccess, signed, nil)))
				require.ErrorIs(t, env.v.Validate(answer), ErrBogusDenial)
			})

			t.Run("not a zone", func(t *testing.T) {
				env := setup(t)
				a := unsignedRR(t, "host.ent.child. 300 IN A 192.0.2.66")
				require.ErrorIs(t, env.v.Validate(response("host.ent.child.", dns.TypeA, dns.RcodeSuccess, []dns.RR{a}, nil)), ErrNoSignature)

				// With keys that aren't in the chain of trust
				key, priv := genKey(t, "host.ent.child.", 257)
				env.answer[rrsetKey{"host.ent.child.", dns.TypeDNSKEY}] = []dns.RR{key, signRRset(t, key, priv, env.now, []dns.RR{key})}
				forged := []dns.RR{a, signRRset(t, key, priv, env.now, []dns.RR{a})}
				require.ErrorIs(t, env.v.Validate(response("host.ent.child.", dns.TypeA, dns.RcodeSuccess, forged, nil)), ErrNoKey)
			})

			t.Run("no proof", func(t *testing.T) {
				env := setup(t)
				delete(env.authority, rrsetKey{"ent.child.", dns.TypeDS})
				require.ErrorIs(t, env.v.Validate(answer), ErrBogusDenial)
			})
		})
	}
}

// TestFindZoneOptOut: an opt-out NSEC3 only proves an insecure delegation together
// with the one of the closest encloser, and never below a DNAME.
func TestFindZoneOptOut(t *testing.T) {
	// Both www.host.child. and www.child. hash into the span of the record for child.
	setup := func(t *testing.T, apex, host []uint16) (env denialEnv, chain, cover []dns.RR) {
		env = newSignedChildEnv(t)
		chain = signNSEC3Chain(t, env.childZSK, env.childZSKpriv, env.now, "child.",
			[]string{"child.", "host.child."},
			map[string][]uint16{"child.": apex, "host.child.": host})
		hostHash := dns.HashName("host.child.", dns.SHA1, 0, "")
		for i := 0; i < len(chain); i += 2 {
			chain[i].(*dns.NSEC3).Flags = 1
			chain[i+1] = signRRset(t, env.childZSK, env.childZSKpriv, env.now, chain[i:i+1])
			if hash, _ := splitNSEC3Owner(chain[i].(*dns.NSEC3)); hash != hostHash {
				cover = append(cover, chain[i], chain[i+1])
			}
		}
		env.authority[rrsetKey{"host.child.", dns.TypeDS}] = chain
		return env, chain, cover
	}
	apex := []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY}
	validate := func(env denialEnv, name string) error {
		a := unsignedRR(t, name+" 300 IN A 192.0.2.66")
		return env.v.Validate(response(name, dns.TypeA, dns.RcodeSuccess, []dns.RR{a}, nil))
	}

	t.Run("insecure delegation", func(t *testing.T) {
		env, chain, _ := setup(t, apex, []uint16{dns.TypeA, dns.TypeRRSIG})
		env.authority[rrsetKey{"www.host.child.", dns.TypeDS}] = chain
		require.ErrorIs(t, validate(env, "www.host.child."), ErrInsecureDelegation)
	})

	t.Run("without the closest encloser", func(t *testing.T) {
		env, _, cover := setup(t, apex, []uint16{dns.TypeA, dns.TypeRRSIG})
		env.authority[rrsetKey{"www.host.child.", dns.TypeDS}] = cover
		require.ErrorIs(t, validate(env, "www.host.child."), ErrBogusDenial)
	})

	t.Run("below a DNAME", func(t *testing.T) {
		for _, complete := range []bool{true, false} {
			env, chain, cover := setup(t, apex, []uint16{dns.TypeDNAME, dns.TypeRRSIG})
			env.authority[rrsetKey{"www.host.child.", dns.TypeDS}] = cover
			if complete {
				env.authority[rrsetKey{"www.host.child.", dns.TypeDS}] = chain
			}
			require.ErrorIs(t, validate(env, "www.host.child."), ErrBogusDenial)
		}
	})

	t.Run("below a DNAME at the apex", func(t *testing.T) {
		env, chain, _ := setup(t, []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeDNAME, dns.TypeRRSIG, dns.TypeDNSKEY}, []uint16{dns.TypeA, dns.TypeRRSIG})
		env.authority[rrsetKey{"www.child.", dns.TypeDS}] = chain
		require.ErrorIs(t, validate(env, "www.child."), ErrBogusDenial)
	})
}

// TestFindZoneRejectsForgedDelegation: it must not be possible to make a signed
// zone, or the names in it, appear unsigned or signed with other keys.
func TestFindZoneRejectsForgedDelegation(t *testing.T) {
	a := unsignedRR(t, "www.sub.child. 300 IN A 192.0.2.66")
	answer := response("www.sub.child.", dns.TypeA, dns.RcodeSuccess, []dns.RR{a}, nil)

	// Covers everything but the existing names, which includes those in sub.child.
	optOut := func(env denialEnv) []dns.RR {
		ns := signNSEC3Chain(t, env.childZSK, env.childZSKpriv, env.now, "child.",
			[]string{"child.", "sub.child."},
			map[string][]uint16{
				"child.":     {dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY},
				"sub.child.": {dns.TypeNS, dns.TypeDS, dns.TypeRRSIG},
			})
		for i := 0; i < len(ns); i += 2 {
			ns[i].(*dns.NSEC3).Flags = 1
			ns[i+1] = signRRset(t, env.childZSK, env.childZSKpriv, env.now, ns[i:i+1])
		}
		return ns
	}

	t.Run("opt-out for a name in the zone", func(t *testing.T) {
		env := newSignedChildEnv(t)
		env.authority[rrsetKey{"www.sub.child.", dns.TypeDS}] = optOut(env)
		require.ErrorIs(t, env.v.Validate(answer), ErrBogusDenial)
	})

	t.Run("without the DS", func(t *testing.T) {
		env := newSignedChildEnv(t)
		delete(env.answer, rrsetKey{"sub.child.", dns.TypeDS})
		env.authority[rrsetKey{"sub.child.", dns.TypeDS}] = optOut(env)
		env.authority[rrsetKey{"www.sub.child.", dns.TypeDS}] = optOut(env)
		require.ErrorIs(t, env.v.Validate(answer), ErrBogusDenial)
	})

	t.Run("without the DS, NSEC", func(t *testing.T) {
		env := newSignedChildEnv(t)
		delete(env.answer, rrsetKey{"sub.child.", dns.TypeDS})
		env.authority[rrsetKey{"sub.child.", dns.TypeDS}] = env.nsec(t, "sub.child.", "t.child.", dns.TypeNS, dns.TypeDS)
		require.ErrorIs(t, env.v.Validate(answer), ErrBogusDenial)
	})

	t.Run("wildcard NSEC", func(t *testing.T) {
		env := newSignedChildEnv(t)
		delete(env.answer, rrsetKey{"sub.child.", dns.TypeDS})
		env.authority[rrsetKey{"sub.child.", dns.TypeDS}] = rename(env.nsec(t, "*.child.", "t.child.", dns.TypeNS), "sub.child.")
		require.ErrorIs(t, env.v.Validate(answer), ErrBogusDenial)
	})

	t.Run("NSEC for other names", func(t *testing.T) {
		env := newSignedChildEnv(t)
		delete(env.answer, rrsetKey{"sub.child.", dns.TypeDS})
		env.authority[rrsetKey{"sub.child.", dns.TypeDS}] = env.nsec(t, "a.child.", "b.child.", dns.TypeA)
		env.authority[rrsetKey{"www.sub.child.", dns.TypeDS}] = optOut(env)
		require.ErrorIs(t, env.v.Validate(answer), ErrBogusDenial)
	})

	t.Run("DS of another zone", func(t *testing.T) {
		env := newSignedChildEnv(t)
		key, priv := genKey(t, "sub.child.", 257)
		ds := key.ToDS(dns.SHA256) // The digest includes the name
		ds.Hdr.Name = "evil.child."
		env.answer[rrsetKey{"sub.child.", dns.TypeDS}] = []dns.RR{ds, signRRset(t, env.childZSK, env.childZSKpriv, env.now, []dns.RR{ds})}
		env.answer[rrsetKey{"sub.child.", dns.TypeDNSKEY}] = []dns.RR{key, signRRset(t, key, priv, env.now, []dns.RR{key})}
		forged := []dns.RR{a, signRRset(t, key, priv, env.now, []dns.RR{a})}
		require.ErrorIs(t, env.v.Validate(response("www.sub.child.", dns.TypeA, dns.RcodeSuccess, forged, nil)), ErrBogusDenial)
	})

	t.Run("other DNSKEY", func(t *testing.T) {
		env := newSignedChildEnv(t)
		key, priv := genKey(t, "sub.child.", 257)
		forged := response("www.sub.child.", dns.TypeA, dns.RcodeSuccess, []dns.RR{a, signRRset(t, key, priv, env.now, []dns.RR{a})}, nil)

		env.answer[rrsetKey{"sub.child.", dns.TypeDNSKEY}] = []dns.RR{key, signRRset(t, key, priv, env.now, []dns.RR{key})}
		require.ErrorIs(t, env.v.Validate(forged), ErrDSMismatch)
	})

	t.Run("additional DNSKEY", func(t *testing.T) {
		env := newSignedChildEnv(t)
		key, priv := genKey(t, "sub.child.", 257)
		forged := response("www.sub.child.", dns.TypeA, dns.RcodeSuccess, []dns.RR{a, signRRset(t, key, priv, env.now, []dns.RR{a})}, nil)

		dnskey := rrsetKey{"sub.child.", dns.TypeDNSKEY}
		rrset := []dns.RR{env.answer[dnskey][0], env.answer[dnskey][1], key}
		env.answer[dnskey] = append(env.answer[dnskey], key, signRRset(t, key, priv, env.now, rrset))
		require.ErrorIs(t, env.v.Validate(forged), ErrSignatureInvalid)
	})

	t.Run("DS not signed by the parent", func(t *testing.T) {
		env := newSignedChildEnv(t)
		key, priv := genKey(t, "sub.child.", 257)
		fakeParent, fakeParentPriv := genKey(t, "child.", 256)
		ds := key.ToDS(dns.SHA256)
		env.answer[rrsetKey{"sub.child.", dns.TypeDS}] = []dns.RR{ds, signRRset(t, fakeParent, fakeParentPriv, env.now, []dns.RR{ds})}
		env.answer[rrsetKey{"sub.child.", dns.TypeDNSKEY}] = []dns.RR{key, signRRset(t, key, priv, env.now, []dns.RR{key})}
		forged := []dns.RR{a, signRRset(t, key, priv, env.now, []dns.RR{a})}
		require.ErrorIs(t, env.v.Validate(response("www.sub.child.", dns.TypeA, dns.RcodeSuccess, forged, nil)), ErrSignatureInvalid)
	})
}

// TestFindZoneUnsupportedAlgorithm: zones are treated as unsigned if none of the
// algorithms they're signed with are supported (RFC 4035 §5.2).
func TestFindZoneUnsupportedAlgorithm(t *testing.T) {
	env := newSignedChildEnv(t)
	a := unsignedRR(t, "www.sub.child. 300 IN A 192.0.2.1")
	answer := response("www.sub.child.", dns.TypeA, dns.RcodeSuccess, []dns.RR{a}, nil)

	supported := env.answer[rrsetKey{"sub.child.", dns.TypeDS}][0].(*dns.DS)
	algorithm, digest := *supported, *supported
	algorithm.Algorithm = dns.ED448
	digest.DigestType = dns.GOST94

	test := func(rrset ...dns.RR) error {
		env.v.ks = newKeystore(env.v.now)
		env.answer[rrsetKey{"sub.child.", dns.TypeDS}] = append(rrset, signRRset(t, env.childZSK, env.childZSKpriv, env.now, rrset))
		return env.v.Validate(answer)
	}
	require.ErrorIs(t, test(&algorithm), ErrInsecureDelegation)
	require.ErrorIs(t, test(&digest), ErrInsecureDelegation)

	// One is enough to require a signature
	err := test(&algorithm, supported)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrInsecureDelegation)
}

// TestFindZoneTrustAnchor: an anchor below the root is used instead of the chain
// of trust from the root.
func TestFindZoneTrustAnchor(t *testing.T) {
	env := newSignedChildEnv(t)
	key, priv := genKey(t, "unsigned.", 257)
	env.answer[rrsetKey{"unsigned.", dns.TypeDNSKEY}] = []dns.RR{key, signRRset(t, key, priv, env.now, []dns.RR{key})}
	a := unsignedRR(t, "unsigned. 300 IN A 192.0.2.1")
	unsigned := response("unsigned.", dns.TypeA, dns.RcodeSuccess, []dns.RR{a}, nil)
	signed := response("unsigned.", dns.TypeA, dns.RcodeSuccess, []dns.RR{a, signRRset(t, key, priv, env.now, []dns.RR{a})}, nil)

	require.ErrorIs(t, env.v.Validate(unsigned), ErrInsecureDelegation)

	ds := key.ToDS(dns.SHA256)
	env.v.SetAnchor("Unsigned", ds.KeyTag, ds.Algorithm, ds.DigestType, ds.Digest)
	require.NoError(t, env.v.Validate(signed))
	require.ErrorIs(t, env.v.Validate(unsigned), ErrNoSignature)

	// No anchor for the name
	delete(env.v.anchors, ".")
	env.v.ks = newKeystore(env.v.now)
	require.NoError(t, env.v.Validate(signed))
	require.ErrorIs(t, env.v.Validate(response("child.", dns.TypeA, dns.RcodeSuccess, env.signed(t, "child. 300 IN A 192.0.2.1"), nil)), ErrNoTrustAnchor)
}

// TestValidateRejectsSignerAboveTrustAnchor: zones above a trust anchor can't
// sign, deny or redirect the names at or below it, except for the DS and NSEC at
// the name of the anchor. They also don't make them insecure.
func TestValidateRejectsSignerAboveTrustAnchor(t *testing.T) {
	env := newSignedChildEnv(t)
	anchor := func(zone string) (*dns.DS, *dns.DNSKEY, crypto.Signer) {
		key, priv := genKey(t, zone, 257)
		env.answer[rrsetKey{zone, dns.TypeDNSKEY}] = []dns.RR{key, signRRset(t, key, priv, env.now, []dns.RR{key})}
		ds := key.ToDS(dns.SHA256)
		env.v.SetAnchor(zone, ds.KeyTag, ds.Algorithm, ds.DigestType, ds.Digest)
		return ds, key, priv
	}
	signedBy := func(key *dns.DNSKEY, priv crypto.Signer, rrset ...dns.RR) []dns.RR {
		return append(rrset, signRRset(t, key, priv, env.now, rrset))
	}

	// Anchor below an unsigned zone, where a signature by any key would do
	unsignedDS, key, priv := anchor("corp.unsigned.")
	other, otherPriv := genKey(t, "unsigned.", 257)
	for _, qname := range []string{"corp.unsigned.", "www.corp.unsigned."} {
		a := unsignedRR(t, qname+" 300 IN A 192.0.2.1")
		require.NoError(t, env.v.Validate(response(qname, dns.TypeA, dns.RcodeSuccess, signedBy(key, priv, a), nil)))
		require.ErrorIs(t, env.v.Validate(response(qname, dns.TypeA, dns.RcodeSuccess, signedBy(other, otherPriv, a), nil)), ErrSignerOutOfBailiwick)
	}
	nsec, sig := signNSEC(t, other, otherPriv, env.now, "corp.unsigned.", "d.unsigned.", []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC})
	for _, answer := range []*dns.Msg{
		response("corp.unsigned.", dns.TypeDS, dns.RcodeSuccess, signedBy(other, otherPriv, unsignedDS), nil),
		response("corp.unsigned.", dns.TypeNSEC, dns.RcodeSuccess, []dns.RR{nsec, sig}, nil),
		response("corp.unsigned.", dns.TypeDS, dns.RcodeSuccess, nil, []dns.RR{nsec, sig}),
	} {
		err := env.v.Validate(answer)
		require.Error(t, err, answer.Question[0].String())
		require.NotErrorIs(t, err, ErrInsecureDelegation, answer.Question[0].String())
	}

	// A DNAME of the unsigned zone, with and without the CNAME made from it
	redirect := []dns.RR{
		unsignedRR(t, "unsigned. 300 IN DNAME other.unsigned."),
		unsignedRR(t, "www.corp.unsigned. 300 IN CNAME www.corp.other.unsigned."),
		unsignedRR(t, "www.corp.other.unsigned. 300 IN A 192.0.2.1"),
	}
	for _, answer := range [][]dns.RR{redirect, {redirect[0], redirect[2]}} {
		err := env.v.Validate(response("www.corp.unsigned.", dns.TypeA, dns.RcodeSuccess, answer, nil))
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrInsecureDelegation)
	}

	// Anchor below a signed zone in which the name doesn't exist
	ds, key, priv := anchor("corp.child.")
	for _, qname := range []string{"corp.child.", "www.corp.child."} {
		a := unsignedRR(t, qname+" 300 IN A 192.0.2.1")
		require.NoError(t, env.v.Validate(response(qname, dns.TypeA, dns.RcodeSuccess, signedBy(key, priv, a), nil)))
		require.ErrorIs(t, env.v.Validate(response(qname, dns.TypeA, dns.RcodeSuccess, env.signed(t, a.String()), nil)), ErrSignerOutOfBailiwick)

		wildcard := rename(env.signed(t, "*.child. 300 IN A 192.0.2.1"), qname)
		noCloserMatch := env.nsec(t, "child.", "d.child.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)
		require.ErrorIs(t, env.v.Validate(response(qname, dns.TypeA, dns.RcodeSuccess, wildcard, noCloserMatch)), ErrSignerOutOfBailiwick)
	}
	nxdomain := env.nsec(t, "child.", "d.child.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)
	require.ErrorIs(t, env.v.Validate(response("corp.child.", dns.TypeA, dns.RcodeNameError, nil, nxdomain)), ErrDenialOfExistence)
	optOut := signNSEC3Chain(t, env.childZSK, env.childZSKpriv, env.now, "child.", []string{"child."},
		map[string][]uint16{"child.": {dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY}})
	optOut[0].(*dns.NSEC3).Flags = 1
	optOut[1] = signRRset(t, env.childZSK, env.childZSKpriv, env.now, optOut[:1])
	require.ErrorIs(t, env.v.Validate(response("corp.child.", dns.TypeA, dns.RcodeNameError, nil, optOut)), ErrDenialOfExistence)

	// A DNAME of the signed zone above is ignored too, one at the anchor works
	redirect = slices.Concat(
		env.signed(t, "child. 300 IN DNAME other.child."),
		env.signed(t, "www.corp.other.child. 300 IN A 192.0.2.1"),
		[]dns.RR{unsignedRR(t, "www.corp.child. 300 IN CNAME www.corp.other.child.")},
	)
	require.Error(t, env.v.Validate(response("www.corp.child.", dns.TypeA, dns.RcodeSuccess, redirect, nil)))
	redirect = slices.Concat(
		signedBy(key, priv, unsignedRR(t, "corp.child. 300 IN DNAME other.child.")),
		env.signed(t, "www.other.child. 300 IN A 192.0.2.1"),
		[]dns.RR{unsignedRR(t, "www.corp.child. 300 IN CNAME www.other.child.")},
	)
	require.NoError(t, env.v.Validate(response("www.corp.child.", dns.TypeA, dns.RcodeSuccess, redirect, nil)))

	// What the parent has at the zone cut, and the names that are its own
	require.NoError(t, env.v.Validate(response("corp.child.", dns.TypeDS, dns.RcodeSuccess, env.signed(t, ds.String()), nil)))
	delegation := env.nsec(t, "corp.child.", "d.child.", dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)
	require.NoError(t, env.v.Validate(response("corp.child.", dns.TypeDS, dns.RcodeSuccess, nil, delegation)))
	require.NoError(t, env.v.Validate(response("corq.child.", dns.TypeA, dns.RcodeNameError, nil,
		slices.Concat(delegation, env.nsec(t, "child.", "corp.child.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)))))
	require.Error(t, env.v.Validate(response("corp.child.", dns.TypeA, dns.RcodeSuccess, nil, delegation)))
}
