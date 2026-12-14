package dnssec

import (
	"slices"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// TestValidateRejectsUnansweredQuestion covers responses with a non-empty answer
// section that doesn't answer the question. It takes a proof of denial to accept
// those, just like an empty one.
func TestValidateRejectsUnansweredQuestion(t *testing.T) {
	env := newSignedChildEnv(t)
	a := env.signed(t, "www.child. 300 IN A 192.0.2.1")

	tests := map[string]*dns.Msg{
		"only RRSIG":            response("www.child.", dns.TypeTLSA, dns.RcodeSuccess, a[1:], nil),
		"only RRSIG, NXDOMAIN":  response("www.child.", dns.TypeTLSA, dns.RcodeNameError, a[1:], nil),
		"other name":            response("mail.child.", dns.TypeA, dns.RcodeSuccess, a, nil),
		"other type":            response("www.child.", dns.TypeTLSA, dns.RcodeSuccess, a, nil),
		"answer but NXDOMAIN":   response("www.child.", dns.TypeA, dns.RcodeNameError, a, nil),
		"CNAME without target":  response("alias.child.", dns.TypeA, dns.RcodeSuccess, env.signed(t, "alias.child. 300 IN CNAME www.child."), nil),
		"CNAME loop":            response("alias.child.", dns.TypeA, dns.RcodeSuccess, env.signed(t, "alias.child. 300 IN CNAME alias.child."), nil),
		"denial of the CNAME":   response("alias.child.", dns.TypeA, dns.RcodeSuccess, env.signed(t, "alias.child. 300 IN CNAME www.child."), env.nsec(t, "alias.child.", "b.child.", dns.TypeCNAME)),
		"ANY, other name":       response("mail.child.", dns.TypeANY, dns.RcodeSuccess, a, nil),
		"DNAME without target":  response("www.d.child.", dns.TypeA, dns.RcodeSuccess, env.signed(t, "d.child. 300 IN DNAME e.child."), nil),
		"response, no question": {Answer: a},
	}
	for name, answer := range tests {
		t.Run(name, func(t *testing.T) {
			err := env.v.Validate(answer)
			require.Error(t, err)
			require.NotErrorIs(t, err, ErrInsecureDelegation)
		})
	}
}

func TestValidateAcceptsAliases(t *testing.T) {
	env := newSignedChildEnv(t)
	cname := env.signed(t, "alias.child. 300 IN CNAME www.child.")
	a := env.signed(t, "www.child. 300 IN A 192.0.2.1")
	noAAAA := env.nsec(t, "www.child.", "x.child.", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)
	nx := env.nsec(t, "child.", "z.child.", dns.TypeNS, dns.TypeSOA)

	require.NoError(t, env.v.Validate(response("alias.child.", dns.TypeA, dns.RcodeSuccess, slices.Concat(a, cname), nil)))
	require.NoError(t, env.v.Validate(response("ALIAS.child.", dns.TypeA, dns.RcodeSuccess, slices.Concat(cname, a), nil)))
	require.NoError(t, env.v.Validate(response("alias.child.", dns.TypeCNAME, dns.RcodeSuccess, cname, nil)))
	require.NoError(t, env.v.Validate(response("alias.child.", dns.TypeANY, dns.RcodeSuccess, cname, nil)))

	// The denial has to be for the target
	require.NoError(t, env.v.Validate(response("alias.child.", dns.TypeAAAA, dns.RcodeSuccess, cname, noAAAA)))
	require.NoError(t, env.v.Validate(response("alias.child.", dns.TypeA, dns.RcodeNameError, cname, nx)))

	// A signed alias for a name in an unsigned zone is not authenticated, with
	// or without records
	cname = env.signed(t, "alias.child. 300 IN CNAME www.unsigned.")
	target := unsignedRR(t, "www.unsigned. 300 IN A 192.0.2.1")
	require.ErrorIs(t, env.v.Validate(response("alias.child.", dns.TypeA, dns.RcodeSuccess, append(cname, target), nil)), ErrInsecureDelegation)
	require.ErrorIs(t, env.v.Validate(response("alias.child.", dns.TypeAAAA, dns.RcodeSuccess, cname, nil)), ErrInsecureDelegation)
}

// TestValidateDNAME: the CNAME that is synthesized from a DNAME has no signature
// and is only accepted if it's what the DNAME says.
func TestValidateDNAME(t *testing.T) {
	env := newSignedChildEnv(t)
	records := slices.Concat(
		env.signed(t, "d.child. 300 IN DNAME e.child."),
		env.signed(t, "www.e.child. 300 IN A 192.0.2.1"),
		env.signed(t, "evil.child. 300 IN A 192.0.2.66"),
	)
	good := append(slices.Clone(records), unsignedRR(t, "www.d.child. 300 IN CNAME www.e.child."))
	bad := append(slices.Clone(records), unsignedRR(t, "www.d.child. 300 IN CNAME evil.child."))

	require.NoError(t, env.v.Validate(response("www.d.child.", dns.TypeA, dns.RcodeSuccess, good, nil)))
	require.NoError(t, env.v.Validate(response("www.d.child.", dns.TypeCNAME, dns.RcodeSuccess, good, nil)))
	require.Error(t, env.v.Validate(response("www.d.child.", dns.TypeA, dns.RcodeSuccess, bad, nil)))
}

// TestValidateInsecureDoesNotHideBogus: records from an unsigned zone must not
// let forged ones for a signed zone through. RRsets are validated in random
// order, so repeat it.
func TestValidateInsecureDoesNotHideBogus(t *testing.T) {
	env := newSignedChildEnv(t)
	for range 20 {
		answer := response("www.child.", dns.TypeA, dns.RcodeSuccess, []dns.RR{
			unsignedRR(t, "www.child. 300 IN CNAME a.unsigned."),
			unsignedRR(t, "a.unsigned. 300 IN CNAME b.unsigned."),
			unsignedRR(t, "b.unsigned. 300 IN A 192.0.2.66"),
		}, nil)
		err := env.v.Validate(answer)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrInsecureDelegation)
	}
}

// TestValidateRejectsDenialFromParent: the NSEC for a delegation in the parent
// zone says nothing about the content of the child zone (RFC 6840 §4.1).
func TestValidateRejectsDenialFromParent(t *testing.T) {
	env := newSignedChildEnv(t)
	nsec, sig := signNSEC(t, env.rootZSK, env.rootZSKpriv, env.now,
		"child.", "d.", []uint16{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC})
	ns := []dns.RR{nsec, sig}

	require.Error(t, env.v.Validate(response("child.", dns.TypeA, dns.RcodeSuccess, nil, ns)))
	require.Error(t, env.v.Validate(response("www.child.", dns.TypeA, dns.RcodeNameError, nil, ns)))

	// The DS is in the parent, so it is the child that can't deny it
	noDS := env.nsec(t, "host.child.", "i.child.", dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)
	require.NoError(t, env.v.Validate(response("host.child.", dns.TypeDS, dns.RcodeSuccess, nil, noDS)))
	apex := env.nsec(t, "child.", "a.child.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)
	require.Error(t, env.v.Validate(response("child.", dns.TypeDS, dns.RcodeSuccess, nil, apex)))

	// Names below a DNAME aren't absent
	dname := env.nsec(t, "d.child.", "e.child.", dns.TypeDNAME, dns.TypeRRSIG, dns.TypeNSEC)
	require.Error(t, env.v.Validate(response("www.d.child.", dns.TypeA, dns.RcodeNameError, nil, dname)))
}

// TestValidateRejectsDenialFromOtherZone: the last NSEC of a zone seems to cover
// everything after it, including names that aren't in the zone.
func TestValidateRejectsDenialFromOtherZone(t *testing.T) {
	env := newSignedChildEnv(t)
	nsec, sig := signNSEC(t, env.subZSK, env.subZSKpriv, env.now, "sub.child.", "sub.child.", []uint16{dns.TypeNS, dns.TypeSOA})
	ns := []dns.RR{nsec, sig}

	require.NoError(t, env.v.Validate(response("www.sub.child.", dns.TypeA, dns.RcodeNameError, nil, ns)))
	require.Error(t, env.v.Validate(response("www.child.", dns.TypeA, dns.RcodeNameError, nil, ns)))
}

// TestValidateRejectsNSEC3DenialFromParent is the same for NSEC3, where the
// parent also has records that cover the hash of any name in the child zone.
func TestValidateRejectsNSEC3DenialFromParent(t *testing.T) {
	env := newSignedChildEnv(t)
	parent := signNSEC3Chain(t, env.childZSK, env.childZSKpriv, env.now, "child.",
		[]string{"child.", "sub.child.", "a.child.", "b.child."},
		map[string][]uint16{
			"child.":     {dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY},
			"sub.child.": {dns.TypeNS, dns.TypeDS, dns.TypeRRSIG},
			"a.child.":   {dns.TypeA, dns.TypeRRSIG},
			"b.child.":   {dns.TypeA, dns.TypeRRSIG},
		})
	names := []string{"sub.child.", "www.sub.child.", "mail.sub.child.", "x.sub.child.", "y.sub.child."}
	bitmaps := map[string][]uint16{"sub.child.": {dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY}}
	for _, name := range names[1:] {
		bitmaps[name] = []uint16{dns.TypeA, dns.TypeRRSIG}
	}
	child := signNSEC3Chain(t, env.subZSK, env.subZSKpriv, env.now, "sub.child.", names, bitmaps)

	require.Error(t, env.v.Validate(response("sub.child.", dns.TypeA, dns.RcodeSuccess, nil, parent)))
	for _, name := range names[1:] {
		require.Error(t, env.v.Validate(response(name, dns.TypeA, dns.RcodeNameError, nil, parent)), name)
		require.Error(t, env.v.Validate(response(name, dns.TypeA, dns.RcodeNameError, nil, slices.Concat(parent, child))), name)
	}
	require.NoError(t, env.v.Validate(response("nx.sub.child.", dns.TypeA, dns.RcodeNameError, nil, slices.Concat(parent, child))))
}

// TestValidateRejectsNSEC3NXDOMAINForExistingName: the NSEC3 of a name proves
// that it exists, it doesn't cover it.
func TestValidateRejectsNSEC3NXDOMAINForExistingName(t *testing.T) {
	env := newSignedChildEnv(t)
	names := []string{"child.", "a.child.", "b.child.", "c.child.", "d.child."}
	bitmaps := map[string][]uint16{"child.": {dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY}}
	for _, name := range names[1:] {
		bitmaps[name] = []uint16{dns.TypeA, dns.TypeRRSIG}
	}
	ns := signNSEC3Chain(t, env.childZSK, env.childZSKpriv, env.now, "child.", names, bitmaps)

	for _, name := range names[1:] {
		require.Error(t, env.v.Validate(response(name, dns.TypeA, dns.RcodeNameError, nil, ns)), name)
	}
	require.NoError(t, env.v.Validate(response("nx.child.", dns.TypeA, dns.RcodeNameError, nil, ns)))
}

// TestValidateWildcard: records expanded from a wildcard need proof that there
// is no closer match for the name.
func TestValidateWildcard(t *testing.T) {
	env := newSignedChildEnv(t)
	a := func(owner string) []dns.RR {
		return rename(env.signed(t, "*.child. 300 IN A 192.0.2.1"), owner)
	}
	nsec3 := signNSEC3Chain(t, env.childZSK, env.childZSKpriv, env.now, "child.",
		[]string{"child.", "*.child.", "www.child."},
		map[string][]uint16{
			"child.":     {dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY},
			"*.child.":   {dns.TypeA, dns.TypeRRSIG},
			"www.child.": {dns.TypeA, dns.TypeRRSIG},
		})
	rootNSEC, rootNSECSig := signNSEC(t, env.rootZSK, env.rootZSKpriv, env.now,
		"b.", "d.", []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC})

	tests := map[string]struct {
		owner string
		ns    []dns.RR
		valid bool
	}{
		"wildcard itself":         {"*.child.", nil, true},
		"no proof":                {"www.child.", nil, false},
		"NSEC":                    {"nx.child.", env.nsec(t, "*.child.", "www.child.", dns.TypeA), true},
		"NSEC, more labels":       {"a.b.nx.child.", env.nsec(t, "*.child.", "www.child.", dns.TypeA), true},
		"NSEC, name exists":       {"www.child.", env.nsec(t, "*.child.", "www.child.", dns.TypeA), false},
		"NSEC, parent exists":     {"a.www.child.", env.nsec(t, "www.child.", "x.child.", dns.TypeA), false},
		"NSEC from another zone":  {"www.child.", []dns.RR{rootNSEC, rootNSECSig}, false},
		"NSEC3":                   {"nx.child.", nsec3, true},
		"NSEC3, more labels":      {"a.b.nx.child.", nsec3, true},
		"NSEC3, name exists":      {"www.child.", nsec3, false},
		"NSEC3, parent exists":    {"a.www.child.", nsec3, false},
		"NSEC, unsigned":          {"nx.child.", env.nsec(t, "*.child.", "www.child.", dns.TypeA)[:1], false},
		"NSEC, wildcard expanded": {"www.child.", rename(env.nsec(t, "*.child.", "x.child.", dns.TypeA), "a.child."), false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			err := env.v.Validate(response(test.owner, dns.TypeA, dns.RcodeSuccess, a(test.owner), test.ns))
			if test.valid {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrDenialOfExistence)
			}
		})
	}

	// The NSEC of the wildcard doesn't deny types for the names it matches
	ns := rename(env.nsec(t, "*.child.", "x.child.", dns.TypeA), "www.child.")
	require.Error(t, env.v.Validate(response("www.child.", dns.TypeTLSA, dns.RcodeSuccess, nil, ns)))
}

// TestValidateEmptyNonTerminal: a name without records exists if there are names
// below it. NXDOMAIN for it would deny those as well.
func TestValidateEmptyNonTerminal(t *testing.T) {
	env := newSignedChildEnv(t)
	ns := env.nsec(t, "child.", "host.ent.child.", dns.TypeNS, dns.TypeSOA)

	require.NoError(t, env.v.Validate(response("ent.child.", dns.TypeA, dns.RcodeSuccess, nil, ns)))
	require.Error(t, env.v.Validate(response("ent.child.", dns.TypeA, dns.RcodeNameError, nil, ns)))

	require.NoError(t, env.v.Validate(response("e.child.", dns.TypeA, dns.RcodeNameError, nil, ns)))
	require.Error(t, env.v.Validate(response("e.child.", dns.TypeA, dns.RcodeSuccess, nil, ns)))
}

// TestValidateOptOut: an opt-out NSEC3 doesn't prove that there isn't an unsigned
// delegation, so what depends on one isn't authenticated.
func TestValidateOptOut(t *testing.T) {
	env := newSignedChildEnv(t)
	chain := func(flags uint8) []dns.RR {
		ns := signNSEC3Chain(t, env.childZSK, env.childZSKpriv, env.now, "child.",
			[]string{"child.", "sub.child.", "*.child."},
			map[string][]uint16{
				"child.":     {dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeDNSKEY},
				"sub.child.": {dns.TypeNS, dns.TypeDS, dns.TypeRRSIG},
				"*.child.":   {dns.TypeA, dns.TypeRRSIG},
			})
		for i := 0; i < len(ns); i += 2 {
			ns[i].(*dns.NSEC3).Flags = flags
			ns[i+1] = signRRset(t, env.childZSK, env.childZSKpriv, env.now, ns[i:i+1])
		}
		return ns
	}
	a := rename(env.signed(t, "*.child. 300 IN A 192.0.2.1"), "nx.child.")

	require.NoError(t, env.v.Validate(response("nx.child.", dns.TypeA, dns.RcodeSuccess, a, chain(0))))
	require.NoError(t, env.v.Validate(response("nx.child.", dns.TypeAAAA, dns.RcodeSuccess, nil, chain(0))))

	for _, answer := range []*dns.Msg{
		response("nx.child.", dns.TypeA, dns.RcodeSuccess, a, chain(1)),
		response("nx.child.", dns.TypeAAAA, dns.RcodeSuccess, nil, chain(1)),
		response("nx.child.", dns.TypeDS, dns.RcodeSuccess, nil, chain(1)),
		response("nx.child.", dns.TypeA, dns.RcodeNameError, nil, chain(1)),
	} {
		require.ErrorIs(t, env.v.Validate(answer), ErrInsecureDelegation, answer.Question[0].String())
	}

	// Signed names aren't affected, including those in a signed child zone
	qnames := []string{"sub.child."}
	for c := 'a'; c <= 'z'; c++ {
		qnames = append(qnames, string(c)+".sub.child.")
	}
	for _, qname := range qnames {
		err := env.v.Validate(response(qname, dns.TypeDS, dns.RcodeSuccess, nil, chain(1)))
		require.Error(t, err, qname)
		require.NotErrorIs(t, err, ErrInsecureDelegation, qname)
	}
}

func TestValidateANY(t *testing.T) {
	env := newSignedChildEnv(t)
	require.Error(t, env.v.Validate(response("www.child.", dns.TypeANY, dns.RcodeSuccess, nil, env.nsec(t, "www.child.", "x.child.", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC))))
	require.NoError(t, env.v.Validate(response("www.child.", dns.TypeANY, dns.RcodeSuccess, nil, env.nsec(t, "www.child.", "x.child.", dns.TypeRRSIG, dns.TypeNSEC))))
}

// TestValidateAuthority: a valid response has no unauthenticated records in the
// authority section.
func TestValidateAuthority(t *testing.T) {
	env := newSignedChildEnv(t)
	a := env.signed(t, "www.child. 300 IN A 192.0.2.1")
	soa := env.signed(t, "child. 300 IN SOA ns.child. host.child. 1 2 3 4 5")
	nsec := env.nsec(t, "www.child.", "x.child.", dns.TypeA)
	ns := unsignedRR(t, "child. 300 IN NS ns.evil.")

	answer := response("www.child.", dns.TypeA, dns.RcodeSuccess, a, []dns.RR{ns})
	require.NoError(t, env.v.Validate(answer))
	require.Empty(t, answer.Ns)

	answer = response("www.child.", dns.TypeAAAA, dns.RcodeSuccess, nil, slices.Concat(soa, []dns.RR{ns}, nsec))
	require.NoError(t, env.v.Validate(answer))
	require.Equal(t, slices.Concat(soa, nsec), answer.Ns)

	// Nothing to authenticate in unsigned zones
	answer = response("unsigned.", dns.TypeA, dns.RcodeSuccess, []dns.RR{unsignedRR(t, "unsigned. 300 IN A 192.0.2.1")}, []dns.RR{ns})
	require.ErrorIs(t, env.v.Validate(answer), ErrInsecureDelegation)
	require.Len(t, answer.Ns, 1)
}

// TestValidateRejectsOtherRcodes: only NOERROR and NXDOMAIN responses can be
// valid, even if the records in others are signed.
func TestValidateRejectsOtherRcodes(t *testing.T) {
	env := newSignedChildEnv(t)
	a := env.signed(t, "www.child. 300 IN A 192.0.2.1")
	nx := env.nsec(t, "child.", "z.child.", dns.TypeNS, dns.TypeSOA)
	require.NoError(t, env.v.Validate(response("www.child.", dns.TypeA, dns.RcodeSuccess, a, nil)))
	require.NoError(t, env.v.Validate(response("a.child.", dns.TypeA, dns.RcodeNameError, nil, nx)))

	tests := map[string]*dns.Msg{
		"SERVFAIL":                 response("www.child.", dns.TypeA, dns.RcodeServerFailure, a, nil),
		"extended, NOERROR":        response("www.child.", dns.TypeA, dns.RcodeBadVers, a, nil),
		"extended, NXDOMAIN":       response("www.child.", dns.TypeA, dns.RcodeNameError|1<<4, a, nil),
		"extended, NXDOMAIN proof": response("a.child.", dns.TypeA, dns.RcodeNameError|1<<4, nil, nx),
	}
	for name, answer := range tests {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, env.v.Validate(answer), ErrRcode)
		})
	}
}

// TestValidateRemovesUnrelatedRecords: records that don't answer the question
// are removed and don't affect the result, whether they're signed or not.
func TestValidateRemovesUnrelatedRecords(t *testing.T) {
	env := newSignedChildEnv(t)
	a := env.signed(t, "www.child. 300 IN A 192.0.2.1")
	txt := env.signed(t, "www.child. 300 IN TXT \"text\"")
	cname := env.signed(t, "alias.child. 300 IN CNAME www.child.")
	dname := env.signed(t, "d.child. 300 IN DNAME child.")
	synthesized := unsignedRR(t, "www.d.child. 300 IN CNAME www.child.")
	noAAAA := env.nsec(t, "www.child.", "x.child.", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)

	for name, unrelated := range map[string][]dns.RR{
		"signed":   env.signed(t, "evil.child. 300 IN A 192.0.2.66"),
		"unsigned": {unsignedRR(t, "www.unsigned. 300 IN A 192.0.2.66")},
		"bogus":    {unsignedRR(t, "evil.child. 300 IN A 192.0.2.66")},
	} {
		t.Run(name, func(t *testing.T) {
			for _, test := range []struct {
				qname  string
				qtype  uint16
				answer []dns.RR
				ns     []dns.RR
			}{
				{"www.child.", dns.TypeA, a, nil},
				{"www.child.", dns.TypeANY, slices.Concat(a, txt), nil},
				{"alias.child.", dns.TypeA, slices.Concat(cname, a), nil},
				{"alias.child.", dns.TypeAAAA, cname, noAAAA},
				{"www.d.child.", dns.TypeA, slices.Concat(dname, []dns.RR{synthesized}, a), nil},
				{"www.d.child.", dns.TypeCNAME, append(slices.Clone(dname), synthesized), nil},
				{"www.child.", dns.TypeAAAA, nil, noAAAA},
			} {
				msg := response(test.qname, test.qtype, dns.RcodeSuccess, slices.Concat(unrelated, test.answer, unrelated), test.ns)
				require.NoError(t, env.v.Validate(msg), "%s/%s", test.qname, dns.TypeToString[test.qtype])
				require.ElementsMatch(t, test.answer, msg.Answer, "%s/%s", test.qname, dns.TypeToString[test.qtype])
			}
		})
	}

	// Other types at the name of the answer go as well
	msg := response("alias.child.", dns.TypeA, dns.RcodeSuccess, slices.Concat(cname, a, txt), nil)
	require.NoError(t, env.v.Validate(msg))
	require.Equal(t, slices.Concat(cname, a), msg.Answer)

	// Nothing is removed if validation fails
	bogus := []dns.RR{unsignedRR(t, "www.child. 300 IN A 192.0.2.66"), unsignedRR(t, "evil.child. 300 IN A 192.0.2.66")}
	msg = response("www.child.", dns.TypeA, dns.RcodeSuccess, bogus, nil)
	require.Error(t, env.v.Validate(msg))
	require.Len(t, msg.Answer, 2)
}
