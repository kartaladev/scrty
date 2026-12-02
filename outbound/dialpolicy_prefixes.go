package outbound

import "net/netip"

// refusedPrefixes are the blocks the built-in policy refuses, beyond
// multicast, the unspecified address and anything outside IPv6 global unicast.
//
// They come from the IANA IPv4 and IPv6 Special-Purpose Address Registries as
// read on 2026-12-02: every entry whose "Globally Reachable" is False or not
// applicable. Where a block holds a globally reachable exception (inside
// 192.0.0.0/24 and 2001::/23) the whole block is refused, which is stricter
// than the registry and costs nothing for the destinations this policy guards.
// Teredo (2001::/32, inside 2001::/23) and 6to4 (2002::/16) are refused whole
// because they can carry any IPv4 address.
//
// IPv6 entries outside 2000::/3 (::/128, ::1/128, 100::/64, 100:0:0:1::/64,
// 5f00::/16, fc00::/7, fe80::/10) are not listed: the global-unicast rule
// refuses them, and every block assigned after this table. Local-use NAT64
// (64:ff9b:1::/48) is outside 2000::/3 too, and is listed anyway so that the
// refusal of an address that can embed any IPv4 address does not rest on that
// rule alone.
//
// TestPublicDestinationsOnly pins each entry. When the registries change, the
// table and the test change together.
var refusedPrefixes = []netip.Prefix{
	// IPv4 Special-Purpose Address Registry.
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),

	// IPv6 Special-Purpose Address Registry.
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	// Outside 2000::/3, so the global-unicast rule refuses it as well; the entry
	// is explicit so the refusal does not rest on that rule alone. No test
	// through the public API can tell the entry from the rule.
	netip.MustParsePrefix("64:ff9b:1::/48"),
}

// globalUnicast is the IPv6 global unicast space. An IPv6 address outside it is
// refused before the table is consulted, so that a special-purpose block
// assigned after the table was written is refused rather than allowed.
var globalUnicast = netip.MustParsePrefix("2000::/3")

// wellKnownNAT64 is the well-known NAT64 prefix. An address in it is a
// translation of the IPv4 address in its last 32 bits, and is judged as that
// address.
var wellKnownNAT64 = netip.MustParsePrefix("64:ff9b::/96")
