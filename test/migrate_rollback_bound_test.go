package test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/store/migrate"
)

// TestMigrationRollback_LockBound pins that rolling back the identity
// baseline and its later migrations, and the security-state baseline, waits a bounded
// time for the ACCESS EXCLUSIVE lock their DROP statements take: a long transaction
// holding a table fails the rollback with lock_not_available within the bound,
// instead of queueing every query on the table behind it, and leaves the
// migration applied; the same rollback succeeds once the lock is gone.
func TestMigrationRollback_LockBound(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// open returns a database at the migration under test, its provider
		// and version table.
		open    func(t *testing.T) (*sql.DB, *goose.Provider, string)
		version int64
		// locked is the table a reader holds.
		locked string
		// present reports whether an object the migration created, which a
		// refused rollback keeps, still exists.
		present func(t *testing.T, db *sql.DB) bool
	}

	hasColumn := func(table, column string) func(t *testing.T, db *sql.DB) bool {
		return func(t *testing.T, db *sql.DB) bool {
			return len(tableColumns(t, db, table, []string{column})) > 0
		}
	}

	cases := []testCase{
		{
			name: "identity baseline",
			open: func(t *testing.T) (*sql.DB, *goose.Provider, string) {
				db, p := identityAt(t)

				return db, p, migrate.IdentityVersionTable
			},
			version: versionIdentityBaseline,
			locked:  "scrty_users", present: hasColumn("scrty_users", "deleted_at"),
		},
		{
			name: "identity group and organization versions",
			open: func(t *testing.T) (*sql.DB, *goose.Provider, string) {
				db, p := identityAt(t)

				return db, p, migrate.IdentityVersionTable
			},
			version: versionIdentityGroupOrganizationVersions,
			locked:  "scrty_groups", present: hasColumn("scrty_groups", "version"),
		},
		{
			name: "identity usernames unique ignoring case",
			open: func(t *testing.T) (*sql.DB, *goose.Provider, string) {
				db, p := identityAt(t)

				return db, p, migrate.IdentityVersionTable
			},
			version: versionIdentityUsernameFolded,
			locked:  "scrty_users",
			present: func(t *testing.T, db *sql.DB) bool { return indexDef(t, db, foldedUsernameIndex) != "" },
		},
		{
			name: "identity email change time",
			open: func(t *testing.T) (*sql.DB, *goose.Provider, string) {
				db, p := identityAt(t)

				return db, p, migrate.IdentityVersionTable
			},
			version: versionIdentityEmailChangedAt,
			locked:  "scrty_users",
			present: hasColumn("scrty_users", "email_changed_at"),
		},
		{
			name: "security-state baseline",
			open: func(t *testing.T) (*sql.DB, *goose.Provider, string) {
				set := migrate.SecurityState()
				db := RunTestPostgres(t).DB
				p := provider(t, db, set.FS(), set.Dir, set.VersionTable)
				rollBackAtCleanup(t, db, p, set.VersionTable)

				return db, p, set.VersionTable
			},
			version: versionSecurityStateBaseline,
			locked:  "scrty_sessions", present: hasColumn("scrty_sessions", "selected_role"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			db, p, versions := tc.open(t)
			ctx := t.Context()

			_, err := p.UpTo(ctx, tc.version)
			require.NoError(t, err)
			applied := catalogOf(t, db)

			// A reader mid-transaction holds ACCESS SHARE, which the DROP's
			// ACCESS EXCLUSIVE lock waits behind.
			holder, err := db.BeginTx(ctx, nil)
			require.NoError(t, err)
			released := false
			release := func() {
				if !released {
					released = true
					_ = holder.Rollback()
				}
			}
			t.Cleanup(release)
			_, err = holder.ExecContext(ctx, `LOCK TABLE `+tc.locked+` IN ACCESS SHARE MODE`)
			require.NoError(t, err)

			const deadline = 10 * time.Second
			downCtx, cancel := context.WithTimeout(ctx, deadline)
			defer cancel()
			started := time.Now()
			_, err = p.Down(downCtx)
			elapsed := time.Since(started)

			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr, "the rollback fails with the server's error, not a client timeout: %v", err)
			assert.Equal(t, "55P03", pgErr.Code, "lock_not_available")
			assert.Less(t, elapsed, deadline, "the bound, not the caller's deadline, ended the wait")

			assert.Equal(t, 1, queryCount(t, db, `SELECT count(*) FROM `+versions+
				` WHERE is_applied AND version_id = $1`, tc.version), "the migration stays applied")
			assert.True(t, tc.present(t, db), "a refused rollback drops nothing")
			assertCatalogsEqual(t, applied, catalogOf(t, db))

			release()
			res, err := p.Down(ctx)
			require.NoError(t, err, "the same rollback succeeds once the lock is gone")
			assert.Equal(t, tc.version, res.Source.Version)
			assert.False(t, tc.present(t, db))
		})
	}
}

// TestMigrationUp_LockBound pins that applying each identity migration after
// the baseline waits a bounded time for the lock it takes: a long transaction
// holding the table fails Up with lock_not_available within the bound, instead
// of queueing every query on the table behind it, and leaves the migration
// unapplied; the same Up succeeds once the lock is gone.
func TestMigrationUp_LockBound(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// from is the version the database starts at; version is the
		// migration under test.
		from, version int64
		// hold is the statement a transaction runs to hold the table.
		hold string
		// present reports whether an object the migration creates exists.
		present func(t *testing.T, db *sql.DB) bool
	}

	cases := []testCase{
		{
			name: "group and organization versions",
			from: versionIdentityBaseline, version: versionIdentityGroupOrganizationVersions,
			// A reader mid-transaction holds ACCESS SHARE, which the ALTER
			// TABLE's ACCESS EXCLUSIVE lock waits behind.
			hold: `LOCK TABLE scrty_groups IN ACCESS SHARE MODE`,
			present: func(t *testing.T, db *sql.DB) bool {
				return len(tableColumns(t, db, "scrty_groups", []string{"version"})) > 0
			},
		},
		{
			name: "email change time",
			from: versionIdentityUsernameFolded, version: versionIdentityEmailChangedAt,
			// A reader mid-transaction holds ACCESS SHARE, which the ALTER
			// TABLE's ACCESS EXCLUSIVE lock waits behind.
			hold: `LOCK TABLE scrty_users IN ACCESS SHARE MODE`,
			present: func(t *testing.T, db *sql.DB) bool {
				return len(tableColumns(t, db, "scrty_users", []string{"email_changed_at"})) > 0
			},
		},
		{
			name: "usernames unique ignoring case",
			from: versionIdentityGroupOrganizationVersions, version: versionIdentityUsernameFolded,
			// A writer mid-transaction holds ROW EXCLUSIVE, which the
			// migration's SHARE lock waits behind.
			hold:    `LOCK TABLE scrty_users IN ROW EXCLUSIVE MODE`,
			present: func(t *testing.T, db *sql.DB) bool { return indexDef(t, db, foldedUsernameIndex) != "" },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			db, p := identityAt(t)
			ctx := t.Context()

			_, err := p.UpTo(ctx, tc.from)
			require.NoError(t, err)
			applied := catalogOf(t, db)

			holder, err := db.BeginTx(ctx, nil)
			require.NoError(t, err)
			released := false
			release := func() {
				if !released {
					released = true
					_ = holder.Rollback()
				}
			}
			t.Cleanup(release)
			_, err = holder.ExecContext(ctx, tc.hold)
			require.NoError(t, err)

			const deadline = 10 * time.Second
			upCtx, cancel := context.WithTimeout(ctx, deadline)
			defer cancel()
			started := time.Now()
			_, err = p.UpTo(upCtx, tc.version)
			elapsed := time.Since(started)

			var pgErr *pgconn.PgError
			require.ErrorAs(t, err, &pgErr, "Up fails with the server's error, not a client timeout: %v", err)
			assert.Equal(t, "55P03", pgErr.Code, "lock_not_available")
			assert.Less(t, elapsed, deadline, "the bound, not the caller's deadline, ended the wait")
			assert.False(t, tc.present(t, db), "a refused Up adds nothing")
			assertCatalogsEqual(t, applied, catalogOf(t, db))

			release()
			_, err = p.UpTo(ctx, tc.version)
			require.NoError(t, err, "the same Up succeeds once the lock is gone")
			assert.True(t, tc.present(t, db))
		})
	}
}
