package pgschema_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/kartaladev/scrty/internal/pgschema"
)

// TestAdminGroupStatementsLocks pins the row lock each group and organization
// statement takes, the order D3's deadlock argument rests on: a deletion locks
// its own row FOR UPDATE, a rename or flag change FOR NO KEY UPDATE (which a
// referencing write's FOR KEY SHARE does not wait on), and a referencing
// write holds the referenced row FOR KEY SHARE.
func TestAdminGroupStatementsLocks(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		stmt   string
		assert func(t *testing.T, stmt string)
	}

	locks := func(clause string) func(t *testing.T, stmt string) {
		return func(t *testing.T, stmt string) {
			t.Helper()
			assert.True(t, strings.HasSuffix(stmt, " "+clause), "want the statement to end with %q: %s", clause, stmt)
		}
	}

	cases := []testCase{
		{name: "a group deletion locks the group FOR UPDATE", stmt: pgschema.LockAdminGroup, assert: locks("FOR UPDATE")},
		{
			name: "a group update locks the group FOR NO KEY UPDATE", stmt: pgschema.NoKeyUpdateAdminGroup,
			assert: locks("FOR NO KEY UPDATE"),
		},
		{
			name: "an organization naming a group holds it FOR KEY SHARE", stmt: pgschema.ShareGroup,
			assert: locks("FOR KEY SHARE"),
		},
		{
			name: "an organization deletion locks the organization FOR UPDATE", stmt: pgschema.LockAdminOrganization,
			assert: locks("FOR UPDATE"),
		},
		{
			name: "an organization update locks the organization FOR NO KEY UPDATE",
			stmt: pgschema.NoKeyUpdateAdminOrganization, assert: locks("FOR NO KEY UPDATE"),
		},
		{
			name: "a group deletion removes by identifier alone, the reference check is its own statement",
			stmt: pgschema.DeleteAdminGroup,
			assert: func(t *testing.T, stmt string) {
				assert.Equal(t, "DELETE FROM scrty_groups WHERE id = $1", stmt)
			},
		},
		{
			name: "an organization deletion removes by identifier alone, the reference check is its own statement",
			stmt: pgschema.DeleteAdminOrganization,
			assert: func(t *testing.T, stmt string) {
				assert.Equal(t, "DELETE FROM scrty_organizations WHERE id = $1", stmt)
			},
		},
		{
			name: "a group is referenced by any organization naming it",
			stmt: pgschema.GroupNamedByOrganization,
			assert: func(t *testing.T, stmt string) {
				assert.Equal(t, "SELECT EXISTS (SELECT 1 FROM scrty_organizations WHERE group_id = $1)", stmt)
			},
		},
		{
			name: "an organization is referenced by a live user only",
			stmt: pgschema.OrganizationNamedByLiveUser,
			assert: func(t *testing.T, stmt string) {
				assert.Equal(t, "SELECT EXISTS (SELECT 1 FROM scrty_users WHERE organization_id = $1 AND deleted_at IS NULL)",
					stmt)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.stmt)
		})
	}
}

// TestAdminGroupListings pins the two listings' search, keyed cursor, order
// and limit: the cursor comparison and the order fold case with the same
// lower(), so they agree, and the cursor is keyed on the identifier, since a
// stored name may be empty.
func TestAdminGroupListings(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		stmt   string
		assert func(t *testing.T, stmt string)
	}

	cases := []testCase{
		{
			name: "groups",
			stmt: pgschema.ListAdminGroups,
			assert: func(t *testing.T, stmt string) {
				assert.Equal(t, `SELECT g.id, g.name, g.internal, g.version, g.created_at, g.updated_at
FROM scrty_groups g
WHERE ($1::text = '' OR g.name ILIKE $1)
  AND ($2::uuid IS NULL OR (lower(g.name), g.id) > (lower($3::text), $2::uuid))
ORDER BY lower(g.name), g.id
LIMIT $4`, stmt)
			},
		},
		{
			name: "organizations",
			stmt: pgschema.ListAdminOrganizations,
			assert: func(t *testing.T, stmt string) {
				assert.Equal(t, `SELECT o.id, o.name, o.group_id, o.version, o.created_at, o.updated_at
FROM scrty_organizations o
WHERE ($1::text = '' OR o.name ILIKE $1)
  AND ($2::uuid IS NULL OR o.group_id = $2::uuid)
  AND ($3::uuid IS NULL OR (lower(o.name), o.id) > (lower($4::text), $3::uuid))
ORDER BY lower(o.name), o.id
LIMIT $5`, stmt)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.stmt)
		})
	}
}
