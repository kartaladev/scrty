package test

import (
	"database/sql"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/store/sqlstore"
)

// versionIdentityEmailChangedAt is the version of the identity migration that
// adds the time a user's email last changed.
const versionIdentityEmailChangedAt int64 = 20261205000000

// Users the email-change-time tests seed.
const (
	emailAda   = "00000000-0000-0000-0000-0000000000e1"
	emailBo    = "00000000-0000-0000-0000-0000000000e2"
	emailCarol = "00000000-0000-0000-0000-0000000000e3"
)

// emailChangedAtRows reads the stored email-change time of every user, in
// identifier order, as text, with NULL as "null".
func emailChangedAtRows(t *testing.T, db *sql.DB) []string {
	t.Helper()

	return queryStrings(t, db, `SELECT id || '|' || coalesce(email_changed_at::text, 'null') FROM scrty_users ORDER BY id`)
}

// TestIdentityMigration_EmailChangedAt pins that the email-change-time
// migration adds one nullable column with no default to a populated database
// without changing a row, that existing users read back with no change time,
// and that its rollback removes the column and nothing else.
func TestIdentityMigration_EmailChangedAt(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		assert func(t *testing.T, db *sql.DB, p *goose.Provider)
	}

	cases := []testCase{
		{
			name: "applies to existing users, who read back with no change time",
			assert: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				ctx := t.Context()
				require.Empty(t, tableColumns(t, db, "scrty_users", []string{"email_changed_at"}),
					"the column is absent before the migration")
				before := userRows(t, db)

				res, err := p.UpTo(ctx, versionIdentityEmailChangedAt)
				require.NoError(t, err)
				require.NotEmpty(t, res)
				assert.Equal(t, versionIdentityEmailChangedAt, res[len(res)-1].Source.Version)

				assert.Equal(t, []string{"email_changed_at timestamp with time zone NULL DEFAULT "},
					tableColumns(t, db, "scrty_users", []string{"email_changed_at"}),
					"a nullable timestamptz with no default")
				assert.Equal(t, []string{emailAda + "|null", emailBo + "|null", emailCarol + "|null"},
					emailChangedAtRows(t, db), "every existing user, a deleted one too, has no change time")
				// userRows now carries the new column, so compare without it:
				// every other value of every row is as it was.
				assert.Equal(t, before,
					queryStrings(t, db, `SELECT (to_jsonb(u) - 'email_changed_at')::text FROM scrty_users u ORDER BY id`),
					"no row is added, removed or changed, apart from the new column")

				store, err := sqlstore.NewIdentityStore(db)
				require.NoError(t, err)
				for _, username := range []string{"ada", "bo"} {
					d, err := store.LoadByUsername(ctx, username)
					require.NoError(t, err, username)
					assert.True(t, d.EmailChangedAt.IsZero(), "%s reads back with no email change time", username)
				}
				_, err = store.LoadByUsername(ctx, "carol")
				require.ErrorIs(t, err, identity.ErrUserNotFound)
			},
		},
		{
			name: "Down removes the column and every user reads back as before",
			assert: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				ctx := t.Context()
				before := userRows(t, db)
				catalog := catalogOf(t, db)

				_, err := p.UpTo(ctx, versionIdentityEmailChangedAt)
				require.NoError(t, err)
				res, err := p.Down(ctx)
				require.NoError(t, err)
				assert.Equal(t, versionIdentityEmailChangedAt, res.Source.Version)

				assert.Empty(t, tableColumns(t, db, "scrty_users", []string{"email_changed_at"}), "the column is gone")
				assert.Equal(t, before, userRows(t, db), "every user reads back as before")
				assertCatalogsEqual(t, catalog, catalogOf(t, db))
			},
		},
		{
			name: "a second Down after the column was dropped by hand still completes",
			assert: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				ctx := t.Context()

				_, err := p.UpTo(ctx, versionIdentityEmailChangedAt)
				require.NoError(t, err)
				_, err = db.ExecContext(ctx, `ALTER TABLE scrty_users DROP COLUMN email_changed_at`)
				require.NoError(t, err)

				_, err = p.Down(ctx)
				require.NoError(t, err, "the rollback tolerates a column that is already gone")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			db, p := identityAt(t)
			_, err := p.UpTo(t.Context(), versionIdentityUsernameFolded)
			require.NoError(t, err)

			_, err = db.ExecContext(t.Context(), `INSERT INTO scrty_users (id, username, password, email, created_at, updated_at, deleted_at)
				VALUES ($1, 'ada', '\x01', 'ada@example.com', now(), now(), NULL),
				       ($2, 'bo', '\x01', NULL, now(), now(), NULL),
				       ($3, 'carol', '\x01', NULL, now(), now(), now())`, emailAda, emailBo, emailCarol)
			require.NoError(t, err)

			tc.assert(t, db, p)
		})
	}
}
