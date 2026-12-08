package pgschema_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/pgschema"
)

func TestLikePattern(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		search string
		assert func(t *testing.T, got string)
	}

	cases := []testCase{
		{name: "empty is no search", search: "", assert: func(t *testing.T, got string) { assert.Empty(t, got) }},
		{name: "plain text is wrapped", search: "ada", assert: func(t *testing.T, got string) { assert.Equal(t, "%ada%", got) }},
		{
			name: "wildcards and the escape are literal", search: `a_b%c\d`,
			assert: func(t *testing.T, got string) { assert.Equal(t, `%a\_b\%c\\d%`, got) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, pgschema.LikePattern(tc.search))
		})
	}
}

func TestUpdateAdminUserQuery(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		columns []string
		values  []any
		assert  func(t *testing.T, query string, args []any, panicked bool)
	}

	cases := []testCase{
		{
			name: "no column writes the time and the version only",
			assert: func(t *testing.T, query string, args []any, panicked bool) {
				require.False(t, panicked)
				assert.Equal(t, "UPDATE scrty_users SET updated_at = $1, version = version + 1 WHERE id = $2", query)
				assert.Equal(t, []any{"now", "uid"}, args)
			},
		},
		{
			name:    "named columns bind in order",
			columns: []string{pgschema.ColumnName, pgschema.ColumnEmail},
			values:  []any{"n", "e"},
			assert: func(t *testing.T, query string, args []any, panicked bool) {
				require.False(t, panicked)
				assert.Equal(t, "UPDATE scrty_users SET name = $1, email = $2, "+
					"email_changed_at = CASE WHEN COALESCE("+asciiFold("email")+", '') <> COALESCE("+asciiFold("$2::text")+", '') "+
					"THEN $3::timestamptz ELSE email_changed_at END, "+
					"updated_at = $3, version = version + 1 WHERE id = $4", query)
				assert.Equal(t, []any{"n", "e", "now", "uid"}, args)
				assert.NotContains(t, query, "lower(", "the email-change stamp folds ASCII letters only")
			},
		},
		{
			name:    "the verification kept for the same email compares the stored email ignoring ASCII case only",
			columns: []string{pgschema.ColumnEmail, pgschema.ColumnEmailVerifiedAtIfSameEmail},
			values:  []any{"E", "E"},
			assert: func(t *testing.T, query string, args []any, panicked bool) {
				require.False(t, panicked)
				assert.Equal(t, "UPDATE scrty_users SET email = $1, "+
					"email_changed_at = CASE WHEN COALESCE("+asciiFold("email")+", '') <> COALESCE("+asciiFold("$1::text")+", '') "+
					"THEN $3::timestamptz ELSE email_changed_at END, "+
					"email_verified_at = CASE WHEN "+asciiFold("email")+" = "+asciiFold("$2::text")+" THEN email_verified_at END, "+
					"updated_at = $3, version = version + 1 WHERE id = $4", query)
				assert.Equal(t, []any{"E", "E", "now", "uid"}, args)
				assert.NotContains(t, query, "lower(", "the stamp and the verification fold ASCII letters only")
			},
		},
		{
			name:    "a write naming no email never touches the email change time",
			columns: []string{pgschema.ColumnName, pgschema.ColumnEmailVerifiedAt},
			values:  []any{"n", "v"},
			assert: func(t *testing.T, query string, _ []any, panicked bool) {
				require.False(t, panicked)
				assert.NotContains(t, query, "email_changed_at")
			},
		},
		{
			name:    "an unknown column panics",
			columns: []string{"password"},
			values:  []any{"x"},
			assert: func(t *testing.T, _ string, _ []any, panicked bool) {
				assert.True(t, panicked)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				query    string
				args     []any
				panicked = true
			)
			func() {
				defer func() { _ = recover() }()
				query, args = pgschema.UpdateAdminUserQuery(tc.columns, tc.values, "now", "uid")
				panicked = false
			}()
			tc.assert(t, query, args, panicked)
		})
	}
}

// asciiFold is the SQL that folds the text expression expr to lower case on
// the ASCII letters only. The email-change stamp and the verification rule use
// it instead of lower(), whose Unicode folding under a UTF-8 ctype calls
// "İcorp.example" and the Kelvin-sign "Kcorp.example" the same addresses as
// "icorp.example" and "kcorp.example", which IDNA maps to other domains.
func asciiFold(expr string) string {
	return "translate(" + expr + ", 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')"
}

// TestUpdateImportedUserStampsEmailChange pins that an import's update stamps
// the email change time from the store clock ($11) only when the email differs
// beyond ASCII letter case, and that the user and record loads read the column.
func TestUpdateImportedUserStampsEmailChange(t *testing.T) {
	t.Parallel()

	assert.Contains(t, pgschema.UpdateImportedUser,
		"email_changed_at = CASE WHEN COALESCE("+asciiFold("email")+", '') <> COALESCE("+asciiFold("$4::text")+", '') "+
			"THEN $11::timestamptz ELSE email_changed_at END")
	assert.NotContains(t, pgschema.UpdateImportedUser, "lower(", "the import's email-change stamp folds ASCII letters only")

	for name, query := range map[string]string{
		"UserRecordByUsername":      pgschema.UserRecordByUsername,
		"UserRecordByID":            pgschema.UserRecordByID,
		"UserRecordByVerifiedEmail": pgschema.UserRecordByVerifiedEmail,
	} {
		assert.Contains(t, query, "email, email_verified_at, email_changed_at", name)
	}
}

func TestLockImportIdentifierUsesTwoKeyForm(t *testing.T) {
	t.Parallel()

	want := fmt.Sprintf("pg_advisory_xact_lock(%d::int4, hashtext($1::text))", pgschema.ImportLockClass)
	assert.Contains(t, pgschema.LockImportIdentifier, want)
}

// TestListAdminUsersBindsCursorAndOffset pins the one listing statement that
// serves both the cursor and the offset page: the filters on $1 to $7 (the
// organization and group on $6 and $7), the cursor comparison on $8 and $9,
// the order, the limit $10 and the offset $11.
// A cursor listing binds offset zero, so its rows are those it had before the
// offset joined the statement.
func TestListAdminUsersBindsCursorAndOffset(t *testing.T) {
	t.Parallel()

	const want = `SELECT id, username, name, email, email_verified_at, active, organization_id, version,
  created_at, updated_at
FROM scrty_users u
WHERE u.deleted_at IS NULL
  AND ($1::text = '' OR u.username ILIKE $1 OR u.name ILIKE $1 OR u.email ILIKE $1)
  AND ($2::boolean IS NULL OR u.active = $2::boolean)
  AND ($3::text = '' OR EXISTS (SELECT 1 FROM scrty_assigned_roles r
       WHERE r.user_id = u.id AND r.role_name = $3::text))
  AND ($4::text IS NULL OR EXISTS (SELECT 1 FROM scrty_user_attributes a
       WHERE a.user_id = u.id AND a.name = $4::text AND a.value = $5::text))
  AND ($6::uuid IS NULL OR u.organization_id = $6::uuid)
  AND ($7::uuid IS NULL OR EXISTS (SELECT 1 FROM scrty_organizations o
       WHERE o.id = u.organization_id AND o.group_id = $7::uuid))
  AND ($8::text = '' OR (lower(u.username), u.id) > (lower($8::text), $9::uuid))
ORDER BY lower(u.username), u.id
LIMIT $10 OFFSET $11`

	assert.Equal(t, want, pgschema.ListAdminUsers)
}

// TestAdminUserListingStatements checks that the listing and the count apply
// exactly the same filters, $1 to $7, so the two cannot drift apart: the
// listing adds the cursor, the order, the limit and the offset, and the count
// has none of them.
func TestAdminUserListingStatements(t *testing.T) {
	t.Parallel()

	const (
		filters = `WHERE u.deleted_at IS NULL
  AND ($1::text = '' OR u.username ILIKE $1 OR u.name ILIKE $1 OR u.email ILIKE $1)
  AND ($2::boolean IS NULL OR u.active = $2::boolean)
  AND ($3::text = '' OR EXISTS (SELECT 1 FROM scrty_assigned_roles r
       WHERE r.user_id = u.id AND r.role_name = $3::text))
  AND ($4::text IS NULL OR EXISTS (SELECT 1 FROM scrty_user_attributes a
       WHERE a.user_id = u.id AND a.name = $4::text AND a.value = $5::text))
  AND ($6::uuid IS NULL OR u.organization_id = $6::uuid)
  AND ($7::uuid IS NULL OR EXISTS (SELECT 1 FROM scrty_organizations o
       WHERE o.id = u.organization_id AND o.group_id = $7::uuid))`
		cursor = `(lower(u.username), u.id) >`
		order  = `ORDER BY lower(u.username), u.id`
	)

	type testCase struct {
		name   string
		stmt   string
		assert func(t *testing.T, stmt string)
	}

	cases := []testCase{
		{
			name: "the listing",
			stmt: pgschema.ListAdminUsers,
			assert: func(t *testing.T, stmt string) {
				assert.Contains(t, stmt, filters+"\n  AND ($8::text = '' OR "+cursor)
				assert.True(t, strings.HasSuffix(stmt, order+"\nLIMIT $10 OFFSET $11"), stmt)
			},
		},
		{
			name: "the count",
			stmt: pgschema.CountAdminUsers,
			assert: func(t *testing.T, stmt string) {
				assert.Equal(t, "SELECT count(*) FROM scrty_users u\n"+filters, stmt)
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
