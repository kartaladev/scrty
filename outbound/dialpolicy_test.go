package outbound_test

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/outbound"
)

// TestPublicDestinationsOnly pins the built-in policy against the IANA IPv4 and
// IPv6 special-purpose address registries, as read on 2026-12-02. Every entry
// the policy refuses has a row inside it and a row on its last address, and
// most have a row on a public neighbour, so a prefix that grows or shrinks by a
// bit is noticed.
func TestPublicDestinationsOnly(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		addr   string
		assert func(t *testing.T, err error)
	}

	refused := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, outbound.ErrDestinationRefused)
		require.ErrorIs(t, err, outbound.ErrRefused)
	}
	allowed := func(t *testing.T, err error) {
		t.Helper()
		assert.NoError(t, err)
	}

	cases := []testCase{
		// IPv4 special-purpose registry.
		{name: "0.0.0.0/8 inside", addr: "0.1.2.3", assert: refused},
		{name: "0.0.0.0/8 last", addr: "0.255.255.255", assert: refused},
		{name: "0.0.0.0/8 public neighbour", addr: "1.0.0.0", assert: allowed},
		{name: "10.0.0.0/8 inside", addr: "10.0.0.5", assert: refused},
		{name: "10.0.0.0/8 last", addr: "10.255.255.255", assert: refused},
		{name: "10.0.0.0/8 public neighbour below", addr: "9.255.255.255", assert: allowed},
		{name: "10.0.0.0/8 public neighbour above", addr: "11.0.0.0", assert: allowed},
		{name: "100.64.0.0/10 inside", addr: "100.64.0.1", assert: refused},
		{name: "100.64.0.0/10 last", addr: "100.127.255.255", assert: refused},
		{name: "100.64.0.0/10 public neighbour below", addr: "100.63.255.255", assert: allowed},
		{name: "100.64.0.0/10 public neighbour above", addr: "100.128.0.0", assert: allowed},
		{name: "127.0.0.0/8 inside", addr: "127.0.0.1", assert: refused},
		{name: "127.0.0.0/8 last", addr: "127.255.255.255", assert: refused},
		{name: "127.0.0.0/8 public neighbour", addr: "128.0.0.0", assert: allowed},
		{name: "169.254.0.0/16 metadata address", addr: "169.254.169.254", assert: refused},
		{name: "169.254.0.0/16 last", addr: "169.254.255.255", assert: refused},
		{name: "169.254.0.0/16 public neighbour", addr: "169.255.0.0", assert: allowed},
		{name: "172.16.0.0/12 inside", addr: "172.16.0.1", assert: refused},
		{name: "172.16.0.0/12 last", addr: "172.31.255.255", assert: refused},
		{name: "172.16.0.0/12 public neighbour below", addr: "172.15.255.255", assert: allowed},
		{name: "172.16.0.0/12 public neighbour above", addr: "172.32.0.0", assert: allowed},
		{name: "192.0.0.0/24 inside", addr: "192.0.0.1", assert: refused},
		{name: "192.0.0.0/24 globally reachable exception, refused too", addr: "192.0.0.9", assert: refused},
		{name: "192.0.0.0/24 last", addr: "192.0.0.255", assert: refused},
		{name: "192.0.0.0/24 public neighbour", addr: "192.0.1.0", assert: allowed},
		{name: "192.0.2.0/24 inside", addr: "192.0.2.1", assert: refused},
		{name: "192.0.2.0/24 last", addr: "192.0.2.255", assert: refused},
		{name: "192.0.2.0/24 public neighbour", addr: "192.0.3.0", assert: allowed},
		{name: "192.88.99.0/24 inside", addr: "192.88.99.1", assert: refused},
		{name: "192.88.99.0/24 last", addr: "192.88.99.255", assert: refused},
		{name: "192.88.99.0/24 public neighbour", addr: "192.88.100.0", assert: allowed},
		{name: "192.168.0.0/16 inside", addr: "192.168.1.1", assert: refused},
		{name: "192.168.0.0/16 last", addr: "192.168.255.255", assert: refused},
		{name: "192.168.0.0/16 public neighbour", addr: "192.169.0.0", assert: allowed},
		{name: "198.18.0.0/15 inside", addr: "198.18.0.1", assert: refused},
		{name: "198.18.0.0/15 last", addr: "198.19.255.255", assert: refused},
		{name: "198.18.0.0/15 public neighbour below", addr: "198.17.255.255", assert: allowed},
		{name: "198.18.0.0/15 public neighbour above", addr: "198.20.0.0", assert: allowed},
		{name: "198.51.100.0/24 inside", addr: "198.51.100.1", assert: refused},
		{name: "198.51.100.0/24 last", addr: "198.51.100.255", assert: refused},
		{name: "198.51.100.0/24 public neighbour", addr: "198.51.101.0", assert: allowed},
		{name: "203.0.113.0/24 inside", addr: "203.0.113.1", assert: refused},
		{name: "203.0.113.0/24 last", addr: "203.0.113.255", assert: refused},
		{name: "203.0.113.0/24 public neighbour", addr: "203.0.114.0", assert: allowed},
		{name: "240.0.0.0/4 inside", addr: "240.0.0.1", assert: refused},
		{name: "240.0.0.0/4 last before broadcast", addr: "255.255.255.254", assert: refused},
		{name: "255.255.255.255/32", addr: "255.255.255.255", assert: refused},
		{name: "IPv4 unspecified", addr: "0.0.0.0", assert: refused},
		{name: "IPv4 multicast inside", addr: "224.0.0.1", assert: refused},
		{name: "IPv4 multicast last", addr: "239.255.255.255", assert: refused},
		{name: "IPv4 multicast public neighbour", addr: "223.255.255.255", assert: allowed},

		// IPv6 special-purpose registry, inside 2000::/3.
		{name: "2001::/23 inside", addr: "2001::1", assert: refused},
		{name: "2001::/23 last", addr: "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", assert: refused},
		{name: "2001::/23 public neighbour", addr: "2001:200::1", assert: allowed},
		{name: "Teredo 2001::/32, refused whole", addr: "2001:0:4136:e378:8000:63bf:3fff:fdd2", assert: refused},
		{name: "2001:db8::/32 inside", addr: "2001:db8::1", assert: refused},
		{name: "2001:db8::/32 last", addr: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", assert: refused},
		{name: "2001:db8::/32 public neighbour", addr: "2001:db9::1", assert: allowed},
		{name: "6to4 2002::/16 carrying a public address, refused whole", addr: "2002:808:808::1", assert: refused},
		{name: "2002::/16 last", addr: "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", assert: refused},
		{name: "2002::/16 public neighbour", addr: "2003::1", assert: allowed},
		{name: "3fff::/20 inside", addr: "3fff::1", assert: refused},
		{name: "3fff::/20 last", addr: "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", assert: refused},
		{name: "3fff::/20 public neighbour", addr: "3fff:1000::1", assert: allowed},
		{name: "local-use NAT64 64:ff9b:1::/48 carrying a public address, refused whole", addr: "64:ff9b:1::808:808", assert: refused},
		{name: "64:ff9b:1::/48 last", addr: "64:ff9b:1:ffff:ffff:ffff:ffff:ffff", assert: refused},

		// IPv6 special-purpose registry, outside 2000::/3: refused by the
		// global-unicast rule, and listed so the registry is pinned whole.
		{name: "::/128 unspecified", addr: "::", assert: refused},
		{name: "::1/128 loopback", addr: "::1", assert: refused},
		{name: "100::/64 inside", addr: "100::1", assert: refused},
		{name: "100::/64 last", addr: "100::ffff:ffff:ffff:ffff", assert: refused},
		{name: "100:0:0:1::/64 inside", addr: "100:0:0:1::1", assert: refused},
		{name: "100:0:0:1::/64 last", addr: "100::1:ffff:ffff:ffff:ffff", assert: refused},
		{name: "5f00::/16 inside", addr: "5f00::1", assert: refused},
		{name: "5f00::/16 last", addr: "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff", assert: refused},
		{name: "fc00::/7 inside", addr: "fc00::1", assert: refused},
		{name: "fc00::/7 last", addr: "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", assert: refused},
		{name: "fe80::/10 inside", addr: "fe80::1", assert: refused},
		{name: "fe80::/10 last", addr: "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", assert: refused},
		{name: "IPv6 multicast", addr: "ff02::1", assert: refused},

		// The global-unicast rule: a block outside 2000::/3 that no table lists,
		// including one assigned after the table was written, is refused.
		{name: "below 2000::/3", addr: "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", assert: refused},
		{name: "first address of 2000::/3", addr: "2000::", assert: allowed},
		{name: "last address of 2000::/3", addr: "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", assert: allowed},
		{name: "inside 2000::/3 and in no special-purpose entry", addr: "3ffe::1", assert: allowed},
		{name: "above 2000::/3", addr: "4000::1", assert: refused},
		{name: "IPv4-compatible form, outside 2000::/3", addr: "::808:808", assert: refused},

		// Embedded IPv4 forms are judged as the address they carry.
		{name: "IPv4-mapped private", addr: "::ffff:10.0.0.5", assert: refused},
		{name: "IPv4-mapped loopback", addr: "::ffff:127.0.0.1", assert: refused},
		{name: "IPv4-mapped public", addr: "::ffff:8.8.8.8", assert: allowed},
		{name: "well-known NAT64 carrying a private address", addr: "64:ff9b::a00:5", assert: refused},
		{name: "well-known NAT64 carrying loopback", addr: "64:ff9b::7f00:1", assert: refused},
		{name: "well-known NAT64 carrying the metadata address", addr: "64:ff9b::a9fe:a9fe", assert: refused},
		{name: "well-known NAT64 carrying a public address", addr: "64:ff9b::808:808", assert: allowed},

		// Zones.
		{name: "zoned link-local", addr: "fe80::1%eth0", assert: refused},
		{name: "zoned address otherwise public", addr: "2606:4700::1111%eth0", assert: refused},

		// The zero address, which a consumer's code can hand the policy without
		// parsing anything, is refused rather than allowed.
		{name: "invalid address", addr: "", assert: refused},

		// Public addresses.
		{name: "public IPv4", addr: "8.8.8.8", assert: allowed},
		{name: "public IPv6", addr: "2606:4700::1111", assert: allowed},
	}

	policy := outbound.PublicDestinationsOnly()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var target netip.AddrPort
			if tc.addr != "" {
				addr, err := netip.ParseAddr(tc.addr)
				require.NoError(t, err)
				target = netip.AddrPortFrom(addr, 443)
			}

			tc.assert(t, policy(t.Context(), "tcp", target))
		})
	}
}
