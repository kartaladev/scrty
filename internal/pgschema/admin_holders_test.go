package pgschema_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/internal/pgschema"
)

func TestProtectedKey(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name                       string
		group, resource, privilege string
		assert                     func(t *testing.T, key string)
	}

	cases := []testCase{
		{
			name: "plain names join with a slash", group: "settings", resource: "roles", privilege: "update",
			assert: func(t *testing.T, key string) { assert.Equal(t, "settings/roles/update", key) },
		},
		{
			name: "ASCII whitespace is trimmed and ASCII case folded", group: " Settings\t", resource: "ROLES\v",
			privilege: "\r\nUpdate ",
			assert:    func(t *testing.T, key string) { assert.Equal(t, "settings/roles/update", key) },
		},
		{
			name: "non-ASCII letters and spaces are kept", group: "settings", resource: "\u212Aeys",
			privilege: "\u00a0update",
			assert:    func(t *testing.T, key string) { assert.Equal(t, "settings/\u212Aeys/\u00a0update", key) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, pgschema.ProtectedKey(tc.group, tc.resource, tc.privilege))
		})
	}
}

// TestProtectedHoldersExistFoldsASCIIOnly pins that the holder check never
// folds with lower() or upper(), which fold beyond ASCII under the
// database's collation.
func TestProtectedHoldersExistFoldsASCIIOnly(t *testing.T) {
	t.Parallel()

	assert.NotContains(t, pgschema.ProtectedHoldersExist, "lower(")
	assert.NotContains(t, pgschema.ProtectedHoldersExist, "upper(")
	assert.Contains(t, pgschema.ProtectedHoldersExist, "scope IN ('', 'all')")
}

func TestNormalizeProtected(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		in     []admin.ProtectedPrivilege
		assert func(t *testing.T, got []pgschema.Protected, err error)
	}

	update := admin.ProtectedPrivilege{Group: "settings", Resource: "roles", Privilege: "update"}
	refused := func(want error) func(t *testing.T, got []pgschema.Protected, err error) {
		return func(t *testing.T, got []pgschema.Protected, err error) {
			require.ErrorIs(t, err, want)
			assert.Nil(t, got)
		}
	}

	cases := []testCase{
		{
			name: "folded duplicates collapse and the set sorts by key",
			in: []admin.ProtectedPrivilege{
				{Group: "settings", Resource: "users", Privilege: "read"},
				{Group: " Settings", Resource: "ROLES", Privilege: "Update\t"},
				update,
			},
			assert: func(t *testing.T, got []pgschema.Protected, err error) {
				require.NoError(t, err)
				assert.Equal(t, []pgschema.Protected{
					{Privilege: update, Key: "settings/roles/update"},
					{Privilege: admin.ProtectedPrivilege{Group: "settings", Resource: "users", Privilege: "read"},
						Key: "settings/users/read"},
				}, got)
			},
		},
		{
			name: "names sharing a key stay apart",
			in: []admin.ProtectedPrivilege{
				{Group: "a/b", Resource: "c", Privilege: "d"},
				{Group: "a", Resource: "b/c", Privilege: "d"},
			},
			assert: func(t *testing.T, got []pgschema.Protected, err error) {
				require.NoError(t, err)
				require.Len(t, got, 2)
				assert.Equal(t, got[0].Key, got[1].Key)
			},
		},
		{
			name: "it is idempotent",
			in:   []admin.ProtectedPrivilege{{Group: " Settings", Resource: "Roles", Privilege: "UPDATE"}},
			assert: func(t *testing.T, got []pgschema.Protected, err error) {
				require.NoError(t, err)
				again, err := pgschema.NormalizeProtected([]admin.ProtectedPrivilege{got[0].Privilege})
				require.NoError(t, err)
				assert.Equal(t, got, again)
			},
		},
		{name: "none is refused", assert: refused(pgschema.ErrProtectedNone)},
		{
			name:   "a blank group is refused",
			in:     []admin.ProtectedPrivilege{{Group: " ", Resource: "roles", Privilege: "update"}},
			assert: refused(pgschema.ErrProtectedBlank),
		},
		{
			name:   "a resource of Unicode whitespace is blank",
			in:     []admin.ProtectedPrivilege{{Group: "settings", Resource: "\u00a0\u3000", Privilege: "update"}},
			assert: refused(pgschema.ErrProtectedBlank),
		},
		{
			name:   "an empty privilege is refused",
			in:     []admin.ProtectedPrivilege{{Group: "settings", Resource: "roles"}},
			assert: refused(pgschema.ErrProtectedBlank),
		},
		{
			name:   "a NUL byte is refused",
			in:     []admin.ProtectedPrivilege{{Group: "settings", Resource: "roles", Privilege: "up\x00date"}},
			assert: refused(pgschema.ErrProtectedUnstored),
		},
		{
			name:   "invalid UTF-8 is refused",
			in:     []admin.ProtectedPrivilege{{Group: "settings\xff", Resource: "roles", Privilege: "update"}},
			assert: refused(pgschema.ErrProtectedUnstored),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := pgschema.NormalizeProtected(tc.in)
			tc.assert(t, got, err)
		})
	}
}
