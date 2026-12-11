package test_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
	"github.com/kartaladev/scrty/httpsec/ginsec"
)

// privilegeFinishers is the three ways a privilege guard is finished, over
// whichever framework built it. The return values are dropped: only whether
// finishing panicked, and with what, is under test.
type privilegeFinishers struct {
	one func(privilege string)
	all func(privileges ...string)
	any func(privileges ...string)
}

// TestGuards_PrivilegeWiringParity pins that the net/http, gin and fiber
// privilege guards refuse the same bad wiring the same way: a panic, at wiring,
// with an error matching httpsec.ErrConfig, and that wiring that is right does
// not panic. The rule is restated in each adapter, so the three are held to it
// side by side.
func TestGuards_PrivilegeWiringParity(t *testing.T) {
	t.Parallel()

	const (
		group    = "crm"
		resource = "lead"
	)

	// newGuard starts a privilege guard over group and resource on one framework.
	type newGuard func(t *testing.T, group, resource string) privilegeFinishers

	frameworks := map[string]newGuard{
		"net/http": func(t *testing.T, group, resource string) privilegeFinishers {
			t.Helper()

			g, err := httpsec.NewGuards(nil, httpsec.WithChainAuthorizer())
			require.NoError(t, err)

			p := g.ResourcePrivileges(group, resource)

			return privilegeFinishers{
				one: func(s string) { p.RequireOne(s) },
				all: func(s ...string) { p.RequireAll(s...) },
				any: func(s ...string) { p.RequireAny(s...) },
			}
		},
		"gin": func(t *testing.T, group, resource string) privilegeFinishers {
			t.Helper()

			g, err := ginsec.NewGuards(nil, ginsec.WithChainAuthorizer())
			require.NoError(t, err)

			p := g.ResourcePrivileges(group, resource)

			return privilegeFinishers{
				one: func(s string) { p.RequireOne(s) },
				all: func(s ...string) { p.RequireAll(s...) },
				any: func(s ...string) { p.RequireAny(s...) },
			}
		},
		"fiber": func(t *testing.T, group, resource string) privilegeFinishers {
			t.Helper()

			g, err := fibersec.NewGuards(nil, fibersec.WithChainAuthorizer())
			require.NoError(t, err)

			p := g.ResourcePrivileges(group, resource)

			return privilegeFinishers{
				one: func(s string) { p.RequireOne(s) },
				all: func(s ...string) { p.RequireAll(s...) },
				any: func(s ...string) { p.RequireAny(s...) },
			}
		},
	}

	// wired and refused are the two outcomes a case ends in.
	wired := func(t *testing.T, recovered any) {
		t.Helper()

		assert.Nil(t, recovered, "right wiring does not panic")
	}
	refused := func(t *testing.T, recovered any) {
		t.Helper()

		err, ok := recovered.(error)
		require.True(t, ok, "it panics with an error, got %T: %v", recovered, recovered)
		assert.ErrorIs(t, err, httpsec.ErrConfig)
	}

	type testCase struct {
		name     string
		group    string
		resource string
		// finish is the Require call under test.
		finish func(f privilegeFinishers)
		assert func(t *testing.T, recovered any)
	}

	cases := []testCase{
		{name: "One with a privilege is wired", group: group, resource: resource,
			finish: func(f privilegeFinishers) { f.one("read") }, assert: wired},
		{name: "All with privileges is wired", group: group, resource: resource,
			finish: func(f privilegeFinishers) { f.all("read", "write") }, assert: wired},
		{name: "Any with privileges is wired", group: group, resource: resource,
			finish: func(f privilegeFinishers) { f.any("read", "write") }, assert: wired},
		{name: "One with a blank privilege", group: group, resource: resource,
			finish: func(f privilegeFinishers) { f.one(" ") }, assert: refused},
		{name: "All with no privilege", group: group, resource: resource,
			finish: func(f privilegeFinishers) { f.all() }, assert: refused},
		{name: "All with a blank privilege among others", group: group, resource: resource,
			finish: func(f privilegeFinishers) { f.all("read", "") }, assert: refused},
		{name: "Any with no privilege", group: group, resource: resource,
			finish: func(f privilegeFinishers) { f.any() }, assert: refused},
		{name: "Any with a blank privilege among others", group: group, resource: resource,
			finish: func(f privilegeFinishers) { f.any("read", "\t") }, assert: refused},
		{name: "One with a blank group", group: " ", resource: resource,
			finish: func(f privilegeFinishers) { f.one("read") }, assert: refused},
		{name: "All with a blank resource", group: group, resource: "",
			finish: func(f privilegeFinishers) { f.all("read") }, assert: refused},
		{name: "Any with a blank group", group: "", resource: resource,
			finish: func(f privilegeFinishers) { f.any("read") }, assert: refused},
		{name: "Any with a blank resource", group: group, resource: "\n",
			finish: func(f privilegeFinishers) { f.any("read") }, assert: refused},
	}

	for _, tc := range cases {
		for name, build := range frameworks {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				f := build(t, tc.group, tc.resource)

				tc.assert(t, recoverValue(func() { tc.finish(f) }))
			})
		}
	}
}

// recoverValue is what fn panicked with, and nil when it did not.
func recoverValue(fn func()) (recovered any) {
	defer func() { recovered = recover() }()

	fn()

	return nil
}
