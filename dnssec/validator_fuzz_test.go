package dnssec

import (
	"slices"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Types of the records in the zones used by FuzzValidate.
var fuzzZone = map[string][]uint16{
	"child.":       {dns.TypeNS, dns.TypeSOA, dns.TypeTXT, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY},
	"a.child.":     {dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC},
	"b.child.":     {dns.TypeTXT, dns.TypeRRSIG, dns.TypeNSEC},
	"c.child.":     {dns.TypeCNAME, dns.TypeRRSIG, dns.TypeNSEC},
	"sub.child.":   {dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC}, // Delegated to the zone below
	"*.w.child.":   {dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC},
	"x.w.child.":   {dns.TypeTXT, dns.TypeRRSIG, dns.TypeNSEC}, // The wildcard doesn't apply to it
	"y.sub.child.": {dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC},
}

// fuzzLookup returns the types that exist for a name and if it exists at all.
func fuzzLookup(name string) ([]uint16, bool) {
	name = dns.CanonicalName(name)
	switch {
	case name == "child.":
		return append([]uint16{dns.TypeDS}, fuzzZone[name]...), true // In the root zone
	case name == "sub.child.":
		return append([]uint16{dns.TypeDS}, fuzzZone["child."]...), true // In the zone above
	case name == "w.child.":
		return nil, true // Has names below
	case fuzzZone[name] != nil:
		return fuzzZone[name], true
	case dns.IsSubDomain("w.child.", name) && !dns.IsSubDomain("x.w.child.", name):
		return fuzzZone["*.w.child."], true
	}
	return nil, false
}

// Anything put together from valid records, or a modified response, has to be rejected unless
// it's true.
func FuzzValidate(f *testing.F) {
	names := []string{"child.", "a.child.", "b.child.", "c.child.", "sub.child.", "w.child.", "*.w.child.",
		"z.w.child.", "x.w.child.", "x.x.w.child.", "y.sub.child.", "nx.child.", "nx.a.child.", "nx.sub.child.", "unsigned."}
	types := []uint16{dns.TypeA, dns.TypeTXT, dns.TypeCNAME, dns.TypeDS, dns.TypeNS, dns.TypeDNSKEY, dns.TypeMX}

	// One zone with NSEC, the other with NSEC3
	var (
		envs    [2]denialEnv
		records [2][]dns.RR // Each followed by the signature
	)
	for i := range envs {
		env := newSignedChildEnv(f)
		envs[i] = env
		r := &records[i]
		for _, s := range []string{
			`child. 300 IN TXT "child"`,
			`a.child. 300 IN A 192.0.2.1`,
			`b.child. 300 IN TXT "b"`,
			`c.child. 300 IN CNAME a.child.`,
			`*.w.child. 300 IN A 192.0.2.2`,
			`x.w.child. 300 IN TXT "x"`,
		} {
			*r = append(*r, env.signed(f, s)...)
		}
		for _, s := range []string{
			`sub.child. 300 IN TXT "sub"`,
			`y.sub.child. 300 IN A 192.0.2.3`,
		} {
			rr := unsignedRR(f, s)
			*r = append(*r, rr, signRRset(f, env.subZSK, env.subZSKpriv, env.now, []dns.RR{rr}))
		}
		subNSEC := func(owner, next string, types []uint16) {
			nsec, sig := signNSEC(f, env.subZSK, env.subZSKpriv, env.now, owner, next, types)
			*r = append(*r, nsec, sig)
		}
		subNSEC("sub.child.", "y.sub.child.", fuzzZone["child."])
		subNSEC("y.sub.child.", "sub.child.", fuzzZone["y.sub.child."])

		owners := []string{"child.", "a.child.", "b.child.", "c.child.", "sub.child.", "*.w.child.", "x.w.child."}
		if i == 0 {
			for j, owner := range owners {
				*r = append(*r, env.nsec(f, owner, owners[(j+1)%len(owners)], fuzzZone[owner]...)...)
			}
		} else {
			*r = append(*r, signNSEC3Chain(f, env.childZSK, env.childZSKpriv, env.now, "child.", append(owners, "w.child."), fuzzZone)...)
		}
	}

	// Changes to a response, 3 bytes each. The messages and records can't be used as input
	// since the signatures are different every time.
	const (
		opAnswer = iota // Add a record and its signature to the answer section: index, name
		opNs            // Same for the authority section
		opRemove        // Remove a single record: index, section
		opByte          // Change a byte in the packed response: index, xor
		opRcode         // Set the rcode: value
		opCount
	)
	const sameName = 255
	apply := func(i int, a *dns.Msg, ops []byte) *dns.Msg {
		for ; len(ops) >= 3; ops = ops[3:] {
			x, y := int(ops[1]), int(ops[2])
			switch ops[0] % opCount {
			case opAnswer, opNs:
				x = x % (len(records[i]) / 2) * 2
				rrset := []dns.RR{dns.Copy(records[i][x]), dns.Copy(records[i][x+1])}
				if y != sameName {
					rename(rrset, names[y%len(names)])
				}
				if ops[0]%opCount == opAnswer {
					a.Answer = append(a.Answer, rrset...)
				} else {
					a.Ns = append(a.Ns, rrset...)
				}
			case opRemove:
				section := &a.Answer
				if y%2 == 1 {
					section = &a.Ns
				}
				if len(*section) > 0 {
					*section = slices.Delete(*section, x%len(*section), x%len(*section)+1)
				}
			case opByte:
				b, err := a.Pack()
				if err != nil {
					return nil
				}
				b[12+x*(len(b)-12)/256] ^= byte(y)
				changed := new(dns.Msg)
				if changed.Unpack(b) != nil || len(changed.Question) == 0 {
					return nil
				}
				a = changed
			case opRcode:
				a.Rcode = x % 4
			}
		}
		return a
	}

	const nsec, nsec3 = false, true
	nx := []byte{opRcode, dns.RcodeNameError, 0}
	f.Add(nsec, uint8(1), uint8(0), []byte{opAnswer, 1, sameName})                                  // a.child. A
	f.Add(nsec, uint8(3), uint8(0), []byte{opAnswer, 3, sameName, opAnswer, 1, sameName})           // c.child. A
	f.Add(nsec, uint8(1), uint8(1), []byte{opNs, 11, sameName})                                     // a.child. TXT
	f.Add(nsec, uint8(11), uint8(0), append([]byte{opNs, 10, sameName, opNs, 13, sameName}, nx...)) // nx.child. A
	f.Add(nsec, uint8(7), uint8(0), []byte{opAnswer, 4, 7, opNs, 16, sameName})                     // z.w.child. A
	f.Add(nsec, uint8(10), uint8(0), []byte{opAnswer, 7, sameName})                                 // y.sub.child. A
	for qname := range names {                                                                      // All NSEC3 records
		ops := slices.Clone(nx)
		for j := byte(10); j < 18; j++ {
			ops = append(ops, opNs, j, sameName)
		}
		f.Add(nsec3, uint8(qname), uint8(0), ops)
	}

	f.Fuzz(func(t *testing.T, useNSEC3 bool, qname, qtype uint8, ops []byte) {
		if len(ops) > 60 {
			t.Skip()
		}
		i := 0
		if useNSEC3 {
			i = 1
		}
		a := apply(i, response(names[int(qname)%len(names)], types[int(qtype)%len(types)], dns.RcodeSuccess, nil, nil), ops)
		if a == nil || a.Question[0].Qclass != dns.ClassINET {
			t.Skip()
		}
		before := a.String()
		if envs[i].v.Validate(a) != nil {
			return
		}

		// All records in the answer exist
		name, qt := a.Question[0].Name, a.Question[0].Qtype
		for _, rr := range a.Answer {
			if rr.Header().Rrtype == dns.TypeRRSIG {
				continue
			}
			require.True(t, slices.ContainsFunc(append(records[i], envs[i].all()...), func(valid dns.RR) bool {
				valid = dns.Copy(valid)
				name := rr.Header().Name
				if types, ok := fuzzLookup(name); ok && valid.Header().Name == "*.w.child." && slices.Equal(types, fuzzZone["*.w.child."]) {
					valid.Header().Name = name
				}
				return dns.IsDuplicate(valid, rr) && rr.Header().Ttl <= valid.Header().Ttl
			}), "%s\n%s", rr, before)
		}

		// And there are some if the name and type exist
		if qt != dns.TypeCNAME && dns.CanonicalName(name) == "c.child." && len(a.Answer) > 0 {
			name = "a.child."
		}
		if !dns.IsSubDomain("child.", name) {
			return
		}
		existing, ok := fuzzLookup(name)
		if a.Rcode == dns.RcodeNameError {
			require.False(t, ok, "NXDOMAIN for existing name\n%s", before)
		}
		if slices.Contains(existing, qt) || slices.Contains(existing, dns.TypeCNAME) {
			require.True(t, slices.ContainsFunc(a.Answer, func(rr dns.RR) bool {
				return dns.CanonicalName(rr.Header().Name) == dns.CanonicalName(name)
			}), "no records for existing type\n%s", before)
		}
	})
}

// all returns the records used to delegate and sign the zones.
func (env denialEnv) all() []dns.RR {
	var rrs []dns.RR
	for _, rrset := range env.answer {
		rrs = append(rrs, rrset...)
	}
	return rrs
}
