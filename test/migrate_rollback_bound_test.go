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
// baseline and its later migration, and the security-state baseline, waits a bounded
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
		// locked is the table a reader holds; column is one of its columns
		// the migration created, which a refused rollback keeps.
		locked, column string
	}

	cases := []testCase{
		{
			name: "identity baseline",
			open: func(t *testing.T) (*sql.DB, *goose.Provider, string) {
				db, p := identityAt(t)

				return db, p, migrate.IdentityVersionTable
			},
			version: versionIdentityBaseline,
			locked:  "scrty_users", column: "deleted_at",
		},
		{
			name: "identity group and organization versions",
			open: func(t *testing.T) (*sql.DB, *goose.Provider, string) {
				db, p := identityAt(t)

				return db, p, migrate.IdentityVersionTable
			},
			version: versionIdentityGroupOrganizationVersions,
			locked:  "scrty_groups", column: "version",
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
			locked:  "scrty_sessions", column: "selected_role",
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
			assert.NotEmpty(t, tableColumns(t, db, tc.locked, []string{tc.column}),
				"a refused rollback drops nothing")
			assertCatalogsEqual(t, applied, catalogOf(t, db))

			release()
			res, err := p.Down(ctx)
			require.NoError(t, err, "the same rollback succeeds once the lock is gone")
			assert.Equal(t, tc.version, res.Source.Version)
			assert.Empty(t, tableColumns(t, db, tc.locked, []string{tc.column}))
		})
	}
}

// TestMigrationUp_LockBound pins that applying the identity group and
// organization versions migration waits a bounded time for the ACCESS
// EXCLUSIVE lock its ALTER TABLE takes: a long transaction holding scrty_groups
// fails Up with lock_not_available within the bound, instead of queueing every
// query on the table behind it, and leaves the migration unapplied; the same
// Up succeeds once the lock is gone.
func TestMigrationUp_LockBound(t *testing.T) {
	t.Parallel()

	db, p := identityAt(t)
	ctx := t.Context()

	_, err := p.UpTo(ctx, versionIdentityBaseline)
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
	_, err = holder.ExecContext(ctx, `LOCK TABLE scrty_groups IN ACCESS SHARE MODE`)
	require.NoError(t, err)

	const deadline = 10 * time.Second
	upCtx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	started := time.Now()
	_, err = p.UpTo(upCtx, versionIdentityGroupOrganizationVersions)
	elapsed := time.Since(started)

	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr, "Up fails with the server's error, not a client timeout: %v", err)
	assert.Equal(t, "55P03", pgErr.Code, "lock_not_available")
	assert.Less(t, elapsed, deadline, "the bound, not the caller's deadline, ended the wait")
	assert.Empty(t, tableColumns(t, db, "scrty_groups", []string{"version"}), "a refused Up adds nothing")
	assertCatalogsEqual(t, applied, catalogOf(t, db))

	release()
	_, err = p.UpTo(ctx, versionIdentityGroupOrganizationVersions)
	require.NoError(t, err, "the same Up succeeds once the lock is gone")
	assert.NotEmpty(t, tableColumns(t, db, "scrty_groups", []string{"version"}))
}
