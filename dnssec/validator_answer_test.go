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
			unsignedRR(t, "www.child. 300 IN A 192.0.2.66"),
			unsignedRR(t, "a.unsigned. 300 IN A 192.0.2.66"),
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
