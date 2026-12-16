package rdns

import "github.com/miekg/dns"

// Handle HIP records like those of unknown types (RFC 3597). They can hold a list of
// names of any length, and decoding it can take 500 times the size of the message.
func init() {
	delete(dns.TypeToRR, dns.TypeHIP)
}
