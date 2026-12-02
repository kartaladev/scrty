package sqlstore_test

import (
	"database/sql"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/store/migrate"
	"github.com/kartaladev/scrty/test"
)

const (
	// identityBaselineVersion is the identity set's baseline migration.
	identityBaselineVersion int64 = 20261201000000
	// identityVersionsMigration is the migration that adds the version columns
	// and the two reference indexes.
	identityVersionsMigration int64 = 20261202000000

	migrationGroupID = "00000000-0000-0000-0000-0000000000a1"
	migrationOrgID   = "00000000-0000-0000-0000-0000000000b1"
	migrationUserID  = "00000000-0000-0000-0000-0000000000c1"
)

// TestIdentityMigration_GroupOrganizationVersionsOnPopulatedDatabase pins that
// the migration adding group and organization versions applies to a database
// whose tables already hold rows, is a no-op when applied again, and rolls back
// to rows still readable through the baseline's queries, twice without error.
func TestIdentityMigration_GroupOrganizationVersionsOnPopulatedDatabase(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		assert func(t *testing.T, db *sql.DB, p *goose.Provider)
	}

	cases := []testCase{
		{
			name: "baseline rows load with version 1 after Up",
			assert: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				_, err := p.Up(t.Context())
				require.NoError(t, err)

				assert.Equal(t, []string{"1"}, queryText(t, db, `SELECT version::text FROM scrty_groups`))
				assert.Equal(t, []string{"1"}, queryText(t, db, `SELECT version::text FROM scrty_organizations`))
				assert.Equal(t, []string{"scrty_organizations_group_id", "scrty_users_organization_live"},
					queryText(t, db, `SELECT indexname FROM pg_indexes
						WHERE schemaname = current_schema()
						  AND indexname IN ('scrty_organizations_group_id', 'scrty_users_organization_live')
						ORDER BY indexname`))
			},
		},
		{
			name: "a second Up changes nothing",
			assert: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				_, err := p.Up(t.Context())
				require.NoError(t, err)
				before := snapshot(t, db)

				res, err := p.Up(t.Context())
				require.NoError(t, err)
				assert.Empty(t, res, "no migration is pending")
				assert.Equal(t, before, snapshot(t, db))
			},
		},
		{
			name: "Down leaves the rows readable",
			assert: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				_, err := p.UpTo(t.Context(), identityVersionsMigration)
				require.NoError(t, err)

				res, err := p.Down(t.Context())
				require.NoError(t, err)
				assert.Equal(t, identityVersionsMigration, res.Source.Version)

				assert.Equal(t, 0, columnCount(t, db, "scrty_groups", "version"), "the group version column is gone")
				assert.Equal(t, 0, columnCount(t, db, "scrty_organizations", "version"), "the organization version column is gone")
				assert.Empty(t, queryText(t, db, `SELECT indexname FROM pg_indexes
					WHERE schemaname = current_schema()
					  AND indexname IN ('scrty_organizations_group_id', 'scrty_users_organization_live')`))

				var name string
				require.NoError(t, db.QueryRowContext(t.Context(),
					`SELECT name FROM scrty_organizations WHERE id = $1`, migrationOrgID).Scan(&name))
				assert.Equal(t, "Acme", name)
				var (
					gid, gname string
					internal   bool
					c, u       time.Time
				)
				require.NoError(t, db.QueryRowContext(t.Context(), pgschema.GroupByID, migrationGroupID).
					Scan(&gid, &gname, &internal, &c, &u))
				assert.Equal(t, "Staff", gname)
			},
		},
		{
			name: "Down twice succeeds",
			assert: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				_, err := p.UpTo(t.Context(), identityVersionsMigration)
				require.NoError(t, err)
				_, err = p.Down(t.Context())
				require.NoError(t, err)

				// Re-run the migration's own Down by hand: the second
				// rollback finds every object already gone.
				down := downStatements(t)
				for range 2 {
					tx, err := db.BeginTx(t.Context(), nil)
					require.NoError(t, err)
					_, err = tx.ExecContext(t.Context(), down)
					require.NoError(t, err, "the Down section tolerates objects already gone")
					require.NoError(t, tx.Commit())
				}
				assert.Equal(t, []string{"1"}, queryText(t, db, `SELECT count(*)::text FROM scrty_organizations`))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			set := migrate.Identity()
			db := test.RunTestPostgres(t).DB
			sub, err := fs.Sub(set.FS(), set.Dir)
			require.NoError(t, err)
			p, err := goose.NewProvider(goose.DialectPostgres, db, sub, goose.WithTableName(set.VersionTable))
			require.NoError(t, err)

			_, err = p.UpTo(t.Context(), identityBaselineVersion)
			require.NoError(t, err)
			seedBaseline(t, db)

			tc.assert(t, db, p)
		})
	}
}

// seedBaseline inserts one group, one organization in it and one user in the
// organization, through the baseline's columns only.
func seedBaseline(t *testing.T, db *sql.DB) {
	t.Helper()

	for _, stmt := range []string{
		`INSERT INTO scrty_groups (id, name, created_at, updated_at) VALUES ('` + migrationGroupID + `', 'Staff', now(), now())`,
		`INSERT INTO scrty_organizations (id, name, group_id, created_at, updated_at)
			VALUES ('` + migrationOrgID + `', 'Acme', '` + migrationGroupID + `', now(), now())`,
		`INSERT INTO scrty_users (id, username, password, organization_id, created_at, updated_at)
			VALUES ('` + migrationUserID + `', 'ana', '\x01', '` + migrationOrgID + `', now(), now())`,
	} {
		_, err := db.ExecContext(t.Context(), stmt)
		require.NoError(t, err)
	}
}

// snapshot renders every row of the three seeded tables, as JSON, in a stable order.
func snapshot(t *testing.T, db *sql.DB) []string {
	t.Helper()

	return queryText(t, db, `SELECT to_jsonb(g)::text FROM scrty_groups g
		UNION ALL SELECT to_jsonb(o)::text FROM scrty_organizations o
		UNION ALL SELECT to_jsonb(u)::text FROM scrty_users u ORDER BY 1`)
}

func columnCount(t *testing.T, db *sql.DB, table, column string) int {
	t.Helper()

	var n int
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`, table, column).Scan(&n))

	return n
}

// queryText runs a single-column text query.
func queryText(t *testing.T, db *sql.DB, query string) []string {
	t.Helper()

	rows, err := db.QueryContext(t.Context(), query)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()

	var out []string
	for rows.Next() {
		var s string
		require.NoError(t, rows.Scan(&s))
		out = append(out, s)
	}
	require.NoError(t, rows.Err())

	return out
}

// downStatements returns the Down section of the versions migration, as one
// statement batch, so the test can run it again over an already rolled-back
// schema.
func downStatements(t *testing.T) string {
	t.Helper()

	set := migrate.Identity()
	sub, err := fs.Sub(set.FS(), set.Dir)
	require.NoError(t, err)
	data, err := fs.ReadFile(sub, "20261202000000_group_organization_versions.sql")
	require.NoError(t, err)

	_, down, found := strings.Cut(string(data), "-- +goose Down")
	require.True(t, found, "the migration has a Down section")

	return down
}
