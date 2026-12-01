package origin_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/kartaladev/scrty/internal/origin"
)

// TestIsLoopback pins the one loopback definition every cleartext exemption
// relies on: the redirect allowlists here, and the CORS and CSRF origin checks
// of the HTTP chain.
func TestIsLoopback(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		host   string
		assert func(t *testing.T, loopback bool)
	}

	yes := func(t *testing.T, loopback bool) { assert.True(t, loopback) }
	no := func(t *testing.T, loopback bool) { assert.False(t, loopback) }

	cases := []testCase{
		{name: "the name localhost", host: "localhost", assert: yes},
		{name: "127.0.0.1", host: "127.0.0.1", assert: yes},
		{name: "the top of 127.0.0.0/8", host: "127.255.255.254", assert: yes},
		{name: "IPv6 loopback", host: "::1", assert: yes},
		{name: "IPv6 loopback written in full", host: "0:0:0:0:0:0:0:1", assert: yes},
		{name: "IPv4-mapped loopback", host: "::ffff:127.0.0.1", assert: yes},
		{name: "upper case is the caller's to fold", host: "LOCALHOST", assert: no},
		{name: "a subdomain of localhost", host: "dev.localhost", assert: no},
		{name: "localhost with a trailing dot", host: "localhost.", assert: no},
		{name: "a look-alike name", host: "localhost.example.com", assert: no},
		{name: "a look-alike address name", host: "127.0.0.1.example.com", assert: no},
		{name: "shorthand IPv4", host: "127.1", assert: no},
		{name: "a decimal IPv4", host: "2130706433", assert: no},
		{name: "the unspecified address", host: "0.0.0.0", assert: no},
		{name: "the IPv6 unspecified address", host: "::", assert: no},
		{name: "a bracketed literal is not a bare host", host: "[::1]", assert: no},
		{name: "a host with a port is not a bare host", host: "localhost:3000", assert: no},
		{name: "a public address", host: "203.0.113.7", assert: no},
		{name: "empty", host: "", assert: no},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, origin.IsLoopback(tc.host))
		})
	}
}
