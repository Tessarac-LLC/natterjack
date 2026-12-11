/*
Copyright 2026 Tessarac, LLC.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package dataplane

import (
	"fmt"
	"net/netip"
)

// WellKnownPrefix is the NAT64 prefix of RFC 6052, the one DNS64 resolvers
// (the AWS Route 53 Resolver among them) synthesize addresses in.
var WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

// embed puts an IPv4 address in the last 32 bits of a /96 prefix.
func embed(p netip.Prefix, a netip.Addr) netip.Addr {
	b := p.Addr().As16()
	v := a.As4()
	copy(b[12:], v[:])
	return netip.AddrFrom16(b)
}

// Embedded is the IPv4 address in the last 32 bits of an IPv6 address.
func Embedded(a netip.Addr) netip.Addr {
	b := a.As16()
	return netip.AddrFrom4([4]byte(b[12:]))
}

// ValidNAT64Prefix reports why p cannot be a NAT64 prefix: the translator
// embeds IPv4 addresses in the last 32 bits, so only a /96 works, and it
// must be unicast space no host uses itself (not ::/96, which holds :: and
// ::1, nor link-local or multicast), or steering it would capture the
// node's own traffic.
func ValidNAT64Prefix(p netip.Prefix) error {
	if !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 96 || p.Masked() != p {
		return fmt.Errorf("NAT64 prefix %s must be an IPv6 /96 network", p)
	}
	if !p.Addr().IsGlobalUnicast() {
		return fmt.Errorf("NAT64 prefix %s must be global unicast space, such as %s", p, WellKnownPrefix)
	}
	return nil
}
