package httpsectest

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/identity"
)

func TestRealm_LoadPrivileges(t *testing.T) {
	t.Parallel()

	read := func(names ...string) []identity.Privilege {
		out := make([]identity.Privilege, 0, len(names))
		for _, n := range names {
			out = append(out, identity.Privilege{Name: n, Granted: true})
		}

		return out
	}

	type testCase struct {
		name    string
		entries []Entry
		role    string
		nilRoot bool
		ctx     func(ctx context.Context) context.Context // nil means identity
		assert  func(t *testing.T, got []*identity.ResourcePrivileges, err error)
	}

	cases := []testCase{
		{
			name: "shared role returns its grants in the order given",
			entries: []Entry{
				Role("auditor",
					Grants("master", "vessels", "read", "export"),
					Grants("master", "voyages", "read")),
			},
			role: "auditor",
			assert: func(t *testing.T, got []*identity.ResourcePrivileges, err error) {
				require.NoError(t, err)
				assert.Equal(t, []*identity.ResourcePrivileges{
					{Group: "master", Resource: "vessels", Privileges: read("read", "export")},
					{Group: "master", Resource: "voyages", Privileges: read("read")},
				}, got)
			},
		},
		{
			name:    "implicit role returns the user's inline grants",
			entries: []Entry{User("u", Grants("master", "vessels", "read"))},
			role:    "httpsectest:user:u",
			assert: func(t *testing.T, got []*identity.ResourcePrivileges, err error) {
				require.NoError(t, err)
				assert.Equal(t, []*identity.ResourcePrivileges{
					{Group: "master", Resource: "vessels", Privileges: read("read")},
				}, got)
			},
		},
		{
			name:    "user with no grants: its implicit role grants nothing",
			entries: []Entry{User("u")},
			role:    "httpsectest:user:u",
			assert: func(t *testing.T, got []*identity.ResourcePrivileges, err error) {
				require.ErrorIs(t, err, identity.ErrPrivilegesNotFound)
				assert.Nil(t, got)
			},
		},
		{
			name:    "declared role without grants grants nothing",
			entries: []Entry{Role("empty")},
			role:    "empty",
			assert: func(t *testing.T, got []*identity.ResourcePrivileges, err error) {
				require.ErrorIs(t, err, identity.ErrPrivilegesNotFound)
				assert.Nil(t, got)
			},
		},
		{
			name:    "unknown role",
			entries: []Entry{Role("auditor", Grants("g", "r", "read"))},
			role:    "ghost",
			assert: func(t *testing.T, got []*identity.ResourcePrivileges, err error) {
				require.ErrorIs(t, err, identity.ErrPrivilegesNotFound)
				assert.Nil(t, got)
			},
		},
		{
			name:    "implicit-looking name of an undeclared user",
			entries: []Entry{User("u", Grants("g", "r", "read"))},
			role:    "httpsectest:user:ghost",
			assert: func(t *testing.T, _ []*identity.ResourcePrivileges, err error) {
				require.ErrorIs(t, err, identity.ErrPrivilegesNotFound)
			},
		},
		{
			name:    "empty role name",
			entries: []Entry{Role("auditor", Grants("g", "r", "read"))},
			role:    "",
			assert: func(t *testing.T, _ []*identity.ResourcePrivileges, err error) {
				require.ErrorIs(t, err, identity.ErrPrivilegesNotFound)
			},
		},
		{
			name:    "cancelled context is an outage, not a denial",
			entries: []Entry{Role("auditor", Grants("g", "r", "read"))},
			role:    "auditor",
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: func(t *testing.T, got []*identity.ResourcePrivileges, err error) {
				require.ErrorIs(t, err, context.Canceled)
				assert.NotErrorIs(t, err, identity.ErrPrivilegesNotFound)
				assert.Nil(t, got)
			},
		},
		{
			name:    "the nil realm of a failed build grants nothing",
			nilRoot: true,
			role:    "auditor",
			assert: func(t *testing.T, got []*identity.ResourcePrivileges, err error) {
				require.ErrorIs(t, err, identity.ErrPrivilegesNotFound)
				assert.Nil(t, got)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var realm *Realm

			if !tc.nilRoot {
				realm = NewRealm(t, tc.entries...)
				require.NotNil(t, realm)
			}

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			got, err := realm.LoadPrivileges(ctx, tc.role)
			tc.assert(t, got, err)
		})
	}
}

func TestRealm_LoadPrivileges_ReturnsOwnedSlices(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name  string
		spoil func(got []*identity.ResourcePrivileges)
	}

	cases := []testCase{
		{name: "outer slice", spoil: func(got []*identity.ResourcePrivileges) { got[0] = nil }},
		{name: "element", spoil: func(got []*identity.ResourcePrivileges) { got[0].Resource = "spoiled" }},
		{name: "privileges slice", spoil: func(got []*identity.ResourcePrivileges) { got[0].Privileges[0].Name = "spoiled" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			privileges := []string{"read"}
			realm := NewRealm(t, Role("r", Grants("g", "res", privileges...)))
			require.NotNil(t, realm)

			first, err := realm.LoadPrivileges(t.Context(), "r")
			require.NoError(t, err)
			require.NotEmpty(t, first)
			tc.spoil(first)

			privileges[0] = "spoiled by the declarer"

			second, err := realm.LoadPrivileges(t.Context(), "r")
			require.NoError(t, err)
			assert.Equal(t, []*identity.ResourcePrivileges{
				{Group: "g", Resource: "res", Privileges: []identity.Privilege{{Name: "read", Granted: true}}},
			}, second)
		})
	}
}

// TestRealm_LoadPrivileges_RefusesAfterItsTestEnded pins that a realm used
// once its test has ended refuses to load privileges, as every other entry
// point does, and returns no grants.
func TestRealm_LoadPrivileges_RefusesAfterItsTestEnded(t *testing.T) {
	t.Parallel()

	var realm *Realm

	t.Run("build the realm", func(t *testing.T) {
		realm = NewRealm(t, Role("auditor", Grants("g", "r", "read")))
		require.NotNil(t, realm)
	})

	got, err := realm.LoadPrivileges(t.Context(), "auditor")

	require.ErrorIs(t, err, ErrRealmClosed)
	assert.Nil(t, got)
}
