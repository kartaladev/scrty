package ginsec_test

import (
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/ginsec"
)

// TestGin_PrivilegeGuardFailsAtWiring pins that a privilege guard naming no
// usable privilege, or a blank group or resource, panics when the route is
// wired, with an error matching httpsec.ErrConfig, as the net/http guards do:
// built, it would refuse every request.
func TestGin_PrivilegeGuardFailsAtWiring(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name            string
		group, resource string
		build           func(p *ginsec.PrivilegeGuard) gin.HandlerFunc
		assert          func(t *testing.T, recovered any)
	}

	refusedAsConfig := func(t *testing.T, recovered any) {
		t.Helper()

		require.NotNil(t, recovered, "building the guard must panic at wiring")
		err, ok := recovered.(error)
		require.True(t, ok, "the panic value must be an error, got %T: %v", recovered, recovered)
		assert.ErrorIs(t, err, httpsec.ErrConfig)
	}

	builds := func(t *testing.T, recovered any) {
		t.Helper()
		assert.Nil(t, recovered, "a guard naming usable privileges must build")
	}

	cases := []testCase{
		{
			name: "RequireAll with no privileges", group: "orders", resource: "order",
			build:  func(p *ginsec.PrivilegeGuard) gin.HandlerFunc { return p.RequireAll() },
			assert: refusedAsConfig,
		},
		{
			name: "RequireAny with no privileges", group: "orders", resource: "order",
			build:  func(p *ginsec.PrivilegeGuard) gin.HandlerFunc { return p.RequireAny() },
			assert: refusedAsConfig,
		},
		{
			name: "RequireAny with one empty privilege", group: "orders", resource: "order",
			build:  func(p *ginsec.PrivilegeGuard) gin.HandlerFunc { return p.RequireAny("") },
			assert: refusedAsConfig,
		},
		{
			name: "RequireAll with a whitespace privilege among good ones", group: "orders", resource: "order",
			build:  func(p *ginsec.PrivilegeGuard) gin.HandlerFunc { return p.RequireAll("read", " \t") },
			assert: refusedAsConfig,
		},
		{
			name: "RequireOne with an empty privilege", group: "orders", resource: "order",
			build:  func(p *ginsec.PrivilegeGuard) gin.HandlerFunc { return p.RequireOne("") },
			assert: refusedAsConfig,
		},
		{
			name: "a blank group", group: " ", resource: "order",
			build:  func(p *ginsec.PrivilegeGuard) gin.HandlerFunc { return p.RequireOne("read") },
			assert: refusedAsConfig,
		},
		{
			name: "an empty resource", group: "orders", resource: "",
			build:  func(p *ginsec.PrivilegeGuard) gin.HandlerFunc { return p.RequireAny("read") },
			assert: refusedAsConfig,
		},
		{
			name: "control: RequireAll with usable privileges", group: "orders", resource: "order",
			build:  func(p *ginsec.PrivilegeGuard) gin.HandlerFunc { return p.RequireAll("read", "write") },
			assert: builds,
		},
		{
			name: "control: RequireOne with a usable privilege", group: "orders", resource: "order",
			build:  func(p *ginsec.PrivilegeGuard) gin.HandlerFunc { return p.RequireOne("read") },
			assert: builds,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := mustGuards(t, nil, ginsec.WithChainAuthorizer()).ResourcePrivileges(tc.group, tc.resource)

			var recovered any

			func() {
				defer func() { recovered = recover() }()

				tc.build(p)
			}()

			tc.assert(t, recovered)
		})
	}
}
