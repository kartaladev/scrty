package fibersec_test

import (
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
)

// TestFiberGuards_PrivilegeWiringMistakesPanic pins that a privilege guard no
// request could ever pass is refused where it is wired, with an error matching
// httpsec.ErrConfig, as net/http's guards do, rather than refusing every
// request once traffic arrives.
func TestFiberGuards_PrivilegeWiringMistakesPanic(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		build  func(g *fibersec.Guards) fiber.Handler
		assert func(t *testing.T, build func())
	}

	panicsWithConfig := func(wantText string) func(t *testing.T, build func()) {
		return func(t *testing.T, build func()) {
			t.Helper()

			defer func() {
				got := recover()
				require.NotNil(t, got, "wiring the guard did not panic")

				err, ok := got.(error)
				require.True(t, ok, "the panic value is %T, not an error", got)
				assert.ErrorIs(t, err, httpsec.ErrConfig)
				assert.Contains(t, err.Error(), wantText)
			}()

			build()
		}
	}

	doesNotPanic := func(t *testing.T, build func()) {
		t.Helper()
		assert.NotPanics(t, build)
	}

	cases := []testCase{
		{
			name:   "RequireOne with a blank privilege",
			build:  func(g *fibersec.Guards) fiber.Handler { return g.ResourcePrivileges("admin", "user").RequireOne("") },
			assert: panicsWithConfig("RequireOne"),
		},
		{
			name:   "RequireOne with a whitespace privilege",
			build:  func(g *fibersec.Guards) fiber.Handler { return g.ResourcePrivileges("admin", "user").RequireOne(" \t") },
			assert: panicsWithConfig("RequireOne"),
		},
		{
			name:   "RequireAll with no privilege",
			build:  func(g *fibersec.Guards) fiber.Handler { return g.ResourcePrivileges("admin", "user").RequireAll() },
			assert: panicsWithConfig("RequireAll"),
		},
		{
			name: "RequireAll with a blank privilege among others",
			build: func(g *fibersec.Guards) fiber.Handler {
				return g.ResourcePrivileges("admin", "user").RequireAll("read", " ")
			},
			assert: panicsWithConfig("position 1"),
		},
		{
			name:   "RequireAny with no privilege",
			build:  func(g *fibersec.Guards) fiber.Handler { return g.ResourcePrivileges("admin", "user").RequireAny() },
			assert: panicsWithConfig("RequireAny"),
		},
		{
			name: "RequireAny with a blank privilege among others",
			build: func(g *fibersec.Guards) fiber.Handler {
				return g.ResourcePrivileges("admin", "user").RequireAny("", "write")
			},
			assert: panicsWithConfig("position 0"),
		},
		{
			name:   "a blank group",
			build:  func(g *fibersec.Guards) fiber.Handler { return g.ResourcePrivileges(" ", "user").RequireOne("read") },
			assert: panicsWithConfig("group"),
		},
		{
			name:   "a blank resource",
			build:  func(g *fibersec.Guards) fiber.Handler { return g.ResourcePrivileges("admin", "").RequireAny("read") },
			assert: panicsWithConfig("resource"),
		},
		{
			name: "a well-formed guard still builds",
			build: func(g *fibersec.Guards) fiber.Handler {
				return g.ResourcePrivileges("admin", "user").RequireAll("read", "write")
			},
			assert: doesNotPanic,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			g, err := fibersec.NewGuards(permittingAuthorizer(t))
			require.NoError(t, err)

			tc.assert(t, func() { _ = tc.build(g) })
		})
	}
}
