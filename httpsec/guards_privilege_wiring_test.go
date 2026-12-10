package httpsec_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/httpsec"
)

// TestPrivilegeGuard_NamingNoPrivilegeFailsAtWiring pins that a privilege
// guard that could never be satisfied, or that names nothing to check, is a
// wiring mistake reported as the route is wired, by a panic whose value wraps
// ErrConfig, and never a refusal of every request once traffic arrives.
func TestPrivilegeGuard_NamingNoPrivilegeFailsAtWiring(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		build  func(g *httpsec.Guards) func(http.Handler) http.Handler
		assert func(t *testing.T, build func())
	}

	refused := func(wantInMsg string) func(t *testing.T, build func()) {
		return func(t *testing.T, build func()) {
			requireConfigPanic(t, build, wantInMsg)
		}
	}

	wired := func(t *testing.T, build func()) {
		assert.NotPanics(t, build)
	}

	cases := []testCase{
		{
			name: "RequireAll with no privilege",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("admin", "user").RequireAll()
			},
			assert: refused("RequireAll"),
		},
		{
			name: "RequireAny with no privilege",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("admin", "user").RequireAny()
			},
			assert: refused("RequireAny"),
		},
		{
			name: "RequireAny with an empty privilege",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("admin", "user").RequireAny("")
			},
			assert: refused("RequireAny"),
		},
		{
			name: "RequireAll with a blank privilege beside a named one",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("admin", "user").RequireAll("read", " \t")
			},
			assert: refused("RequireAll"),
		},
		{
			name: "RequireOne with an empty privilege",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("admin", "user").RequireOne("")
			},
			assert: refused("RequireOne"),
		},
		{
			name: "a blank group",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("", "user").RequireAll("read")
			},
			assert: refused("group"),
		},
		{
			name: "a whitespace group",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("  ", "user").RequireAny("read")
			},
			assert: refused("group"),
		},
		{
			name: "a blank resource",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("admin", "").RequireAny("read")
			},
			assert: refused("resource"),
		},
		{
			name: "a whitespace resource",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("admin", "\n").RequireOne("read")
			},
			assert: refused("resource"),
		},
		{
			name: "named privileges are wired",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("admin", "user").RequireAll("read", "write")
			},
			assert: wired,
		},
		{
			name: "non-ASCII names are the consumer's and are wired",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("settings", "Keys").RequireAny(" update")
			},
			assert: wired,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			g, err := httpsec.NewGuards(NewMockAuthorizer(gomock.NewController(t)))
			require.NoError(t, err)

			tc.assert(t, func() { _ = tc.build(g) })
		})
	}
}
