package test_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
	"github.com/kartaladev/scrty/httpsec/ginsec"
)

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

	// mode is which of the three finishers is called.
	type mode string

	const (
		modeOne mode = "RequireOne"
		modeAll mode = "RequireAll"
		modeAny mode = "RequireAny"
	)

	type testCase struct {
		name       string
		mode       mode
		group      string
		resource   string
		privileges []string
		wantPanic  bool
	}

	cases := []testCase{
		{name: "One with a privilege is wired", mode: modeOne, group: group, resource: resource, privileges: []string{"read"}},
		{name: "All with privileges is wired", mode: modeAll, group: group, resource: resource, privileges: []string{"read", "write"}},
		{name: "Any with privileges is wired", mode: modeAny, group: group, resource: resource, privileges: []string{"read", "write"}},
		{name: "One with a blank privilege", mode: modeOne, group: group, resource: resource, privileges: []string{" "}, wantPanic: true},
		{name: "All with no privilege", mode: modeAll, group: group, resource: resource, wantPanic: true},
		{name: "All with a blank privilege among others", mode: modeAll, group: group, resource: resource, privileges: []string{"read", ""}, wantPanic: true},
		{name: "Any with no privilege", mode: modeAny, group: group, resource: resource, wantPanic: true},
		{name: "Any with a blank privilege among others", mode: modeAny, group: group, resource: resource, privileges: []string{"read", "\t"}, wantPanic: true},
		{name: "One with a blank group", mode: modeOne, group: " ", resource: resource, privileges: []string{"read"}, wantPanic: true},
		{name: "All with a blank resource", mode: modeAll, group: group, resource: "", privileges: []string{"read"}, wantPanic: true},
		{name: "Any with a blank group", mode: modeAny, group: "", resource: resource, privileges: []string{"read"}, wantPanic: true},
		{name: "Any with a blank resource", mode: modeAny, group: group, resource: "\n", privileges: []string{"read"}, wantPanic: true},
	}

	// frameworks builds each adapter's guard for a case, and returns nothing
	// the table needs: only whether it panicked, and with what.
	type framework struct {
		name  string
		build func(t *testing.T, tc testCase)
	}

	frameworks := []framework{
		{name: "net/http", build: func(t *testing.T, tc testCase) {
			t.Helper()

			g, err := httpsec.NewGuards(nil, httpsec.WithChainAuthorizer())
			require.NoError(t, err)

			p := g.ResourcePrivileges(tc.group, tc.resource)

			switch tc.mode {
			case modeOne:
				p.RequireOne(firstOrEmpty(tc.privileges))
			case modeAll:
				p.RequireAll(tc.privileges...)
			case modeAny:
				p.RequireAny(tc.privileges...)
			}
		}},
		{name: "gin", build: func(t *testing.T, tc testCase) {
			t.Helper()

			g, err := ginsec.NewGuards(nil, ginsec.WithChainAuthorizer())
			require.NoError(t, err)

			p := g.ResourcePrivileges(tc.group, tc.resource)

			switch tc.mode {
			case modeOne:
				p.RequireOne(firstOrEmpty(tc.privileges))
			case modeAll:
				p.RequireAll(tc.privileges...)
			case modeAny:
				p.RequireAny(tc.privileges...)
			}
		}},
		{name: "fiber", build: func(t *testing.T, tc testCase) {
			t.Helper()

			g, err := fibersec.NewGuards(nil, fibersec.WithChainAuthorizer())
			require.NoError(t, err)

			p := g.ResourcePrivileges(tc.group, tc.resource)

			switch tc.mode {
			case modeOne:
				p.RequireOne(firstOrEmpty(tc.privileges))
			case modeAll:
				p.RequireAll(tc.privileges...)
			case modeAny:
				p.RequireAny(tc.privileges...)
			}
		}},
	}

	for _, tc := range cases {
		for _, fw := range frameworks {
			t.Run(fw.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				if !tc.wantPanic {
					assert.NotPanics(t, func() { fw.build(t, tc) })

					return
				}

				recovered := recoverValue(func() { fw.build(t, tc) })

				err, ok := recovered.(error)
				require.True(t, ok, "it panics with an error, got %T: %v", recovered, recovered)
				assert.ErrorIs(t, err, httpsec.ErrConfig)
			})
		}
	}
}

// firstOrEmpty is the one privilege RequireOne takes: the first, or the empty
// string a case with none names.
func firstOrEmpty(privileges []string) string {
	if len(privileges) == 0 {
		return ""
	}

	return privileges[0]
}

// recoverValue is what fn panicked with, and nil when it did not.
func recoverValue(fn func()) (recovered any) {
	defer func() { recovered = recover() }()

	fn()

	return nil
}
