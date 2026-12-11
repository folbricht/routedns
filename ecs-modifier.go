package rdns

import (
	"net"

	"github.com/miekg/dns"
)

// ECSModifier manipulates EDNS0 Client Subnet in queries.
type ECSModifier struct {
	id       string
	resolver Resolver
	modifier ECSModifierFunc
}

var _ Resolver = &ECSModifier{}

// ECSModifierFunc takes a DNS query and modifies its EDNS0 Client Subnet record
type ECSModifierFunc func(id string, q *dns.Msg, ci ClientInfo)

// NewECSModifier initializes an ECS modifier.
func NewECSModifier(id string, resolver Resolver, f ECSModifierFunc) (*ECSModifier, error) {
	c := &ECSModifier{id: id, resolver: resolver, modifier: f}
	return c, nil
}

// Resolve modifies the OPT EDNS0 record and passes it to the next resolver.
func (r *ECSModifier) Resolve(q *dns.Msg, ci ClientInfo) (*dns.Msg, error) {
	// Modify a copy of the query. The original belongs to the caller; the
	// listener reads it after Resolve returns to decide UDP truncation and
	// DoT padding, so adding or removing EDNS0 in place would corrupt those
	// decisions for the client.
	if r.modifier != nil {
		q = q.Copy()
		r.modifier(r.id, q, ci)
	}

	// Pass it on upstream
	return r.resolver.Resolve(q, ci)
}

func (r *ECSModifier) String() string {
	return r.id
}

func ECSModifierDelete(id string, q *dns.Msg, ci ClientInfo) {
	edns0 := q.IsEdns0()
	if edns0 == nil {
		return
	}
	// Filter out any ECS options
	var hasECS bool
	newOpt := make([]dns.EDNS0, 0, len(edns0.Option))
	for _, opt := range edns0.Option {
		if _, ok := opt.(*dns.EDNS0_SUBNET); ok {
			hasECS = true
			continue
		}
		newOpt = append(newOpt, opt)
	}
	edns0.Option = newOpt

	// Only log if id is set to a non-empty string. Avoids double-logging
	// if called by other modifiers
	if hasECS && id != "" {
		logger(id, q, ci).Debug("removing ecs option")
	}
}

func ECSModifierAdd(addr net.IP, prefix4, prefix6 uint8) ECSModifierFunc {

	return func(id string, q *dns.Msg, ci ClientInfo) {
		// Drop any existing ECS options
		ECSModifierDelete("", q, ci)

		// If no address is configured, use that of the client
		sourceIP := addr
		if sourceIP == nil {
			sourceIP = ci.SourceIP
		}

		// Internal or anonymous lookups (DNSSEC validation, prefetch, ODoH)
		// carry no client IP, so there's nothing to add.
		if sourceIP == nil {
			return
		}

		var (
			family uint16
			mask   uint8
		)
		if ip4 := sourceIP.To4(); len(ip4) == net.IPv4len {
			family = 1 // ip4
			sourceIP = ip4
			mask = prefix4
			sourceIP = sourceIP.Mask(net.CIDRMask(int(prefix4), 32))
		} else {
			family = 2 // ip6
			mask = prefix6
			sourceIP = sourceIP.Mask(net.CIDRMask(int(prefix6), 128))
		}

		// Add a new record if there's no EDNS0 at all
		edns0 := q.IsEdns0()
		if edns0 == nil {
			q.SetEdns0(4096, false)
			edns0 = q.IsEdns0()
		}

		// Append the ECS option
		ecs := new(dns.EDNS0_SUBNET)
		ecs.Code = dns.EDNS0SUBNET
		ecs.Family = family      // 1 for IPv4 source address, 2 for IPv6
		ecs.SourceNetmask = mask // 32 for IPV4, 128 for IPv6
		ecs.SourceScope = 0
		ecs.Address = sourceIP
		edns0.Option = append(edns0.Option, ecs)

		log := logger(id, q, ci)
		log.Debug("adding ecs option",
			"ecs", sourceIP.String(),
			"mask", mask)
	}
}

func ECSModifierAddIfMissing(addr net.IP, prefix4, prefix6 uint8) ECSModifierFunc {
	addFunc := ECSModifierAdd(addr, prefix4, prefix6)

	return func(id string, q *dns.Msg, ci ClientInfo) {
		// See if we have an ECS option already
		edns0 := q.IsEdns0()
		if edns0 != nil {
			// Find the ECS option
			for _, opt := range edns0.Option {
				ecs, ok := opt.(*dns.EDNS0_SUBNET)
				if ok {
					log := logger(id, q, ci)
					log.Debug("ecs option already present",
						"ecs", ecs.Address.String(),
						"mask", ecs.SourceNetmask)

					return // There's an ECS option already, don't touch it
				}
			}
		}

		// No ECS option found, add it
		addFunc(id, q, ci)
	}
}

// ECSModifierPrivacy limits the prefix length of ECS options. Shorter prefixes are kept, a
// client can send 0 to opt out of ECS (RFC 7871 7.1.2).
func ECSModifierPrivacy(prefix4, prefix6 uint8) ECSModifierFunc {
	return func(id string, q *dns.Msg, ci ClientInfo) {
		edns0 := q.IsEdns0()
		if edns0 == nil {
			return
		}

		// Find the ECS option
		var (
			hasECS     bool
			beforeAddr net.IP
			afterAddr  net.IP
		)
		for _, opt := range edns0.Option {
			ecs, ok := opt.(*dns.EDNS0_SUBNET)
			if !ok {
				continue
			}
			switch ecs.Family {
			case 1: // ip4
				beforeAddr = ecs.Address.To4()
				ecs.SourceNetmask = min(ecs.SourceNetmask, prefix4)
				afterAddr = beforeAddr.Mask(net.CIDRMask(int(ecs.SourceNetmask), 32))
				ecs.Address = afterAddr
			case 2: // ip6
				beforeAddr = ecs.Address
				ecs.SourceNetmask = min(ecs.SourceNetmask, prefix6)
				afterAddr = beforeAddr.Mask(net.CIDRMask(int(ecs.SourceNetmask), 128))
				ecs.Address = afterAddr
			}
			hasECS = true
		}

		if hasECS {
			log := logger(id, q, ci)
			log.Debug("modifying ecs privacy",
				"before-addr", beforeAddr.String(),
				"after-addr", afterAddr.String(),
				"ip4prefix", prefix4,
				"ip6prefix", prefix6)
		}
	}
}

// ecsAddress returns the address in the ECS option of a query, nil if there is none. There
// should be only one option (RFC 7871), but a forwarder could have added its own after one
// sent by the client. The last one is used since the client's could be spoofed. A prefix
// length of 0 means the client doesn't want its address to be used, so there is none.
func ecsAddress(q *dns.Msg) net.IP {
	edns0 := q.IsEdns0()
	if edns0 == nil {
		return nil
	}
	var ip net.IP
	for _, opt := range edns0.Option {
		if ecs, ok := opt.(*dns.EDNS0_SUBNET); ok {
			ip = nil
			if ecs.SourceNetmask > 0 {
				ip = ecs.Address
			}
		}
	}
	return ip
}
