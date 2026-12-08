package test

import (
	"database/sql"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/store/migrate"
	"github.com/kartaladev/scrty/store/sqlstore"
)

// versionIdentityUsernameFolded is the version of the identity migration that
// makes usernames unique ignoring case.
const versionIdentityUsernameFolded int64 = 20261203000000

// foldedUsernameIndex and foldedReservationIndex are the two indexes the
// migration adds: unique over every user's lower-cased username, and a plain
// index over the lower-cased reserved username.
const (
	foldedUsernameIndex    = "scrty_users_username_folded"
	foldedReservationIndex = "scrty_username_reservations_folded"
)

// Users the folding tests seed. Their identifiers sort in this order.
const (
	foldAlice    = "00000000-0000-0000-0000-0000000000f1"
	foldAlice2   = "00000000-0000-0000-0000-0000000000f2"
	foldBob      = "00000000-0000-0000-0000-0000000000f3"
	foldCarol    = "00000000-0000-0000-0000-0000000000f4"
	foldWriter   = "00000000-0000-0000-0000-0000000000f5"
	foldStranger = "00000000-0000-0000-0000-0000000000f6"
)

// uuidPattern matches one user identifier in the migration's refusal.
var uuidPattern = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// foldingAt returns a database with the identity set applied up to the
// migration before the folding one, its provider, and the set's rollback at
// cleanup.
func foldingAt(t *testing.T) (*sql.DB, *goose.Provider) {
	t.Helper()

	db, p := identityAt(t)
	_, err := p.UpTo(t.Context(), versionIdentityGroupOrganizationVersions)
	require.NoError(t, err)

	return db, p
}

// insertFoldUser inserts a user with the given identifier and username,
// soft-deleted when deleted is set.
func insertFoldUser(t *testing.T, db *sql.DB, id, username string, deleted bool) {
	t.Helper()

	require.NoError(t, execFoldUser(t, db, id, username, deleted))
}

func execFoldUser(t *testing.T, db *sql.DB, id, username string, deleted bool) error {
	t.Helper()

	_, err := db.ExecContext(t.Context(), `INSERT INTO scrty_users (id, username, password, created_at, updated_at, deleted_at)
		VALUES ($1, $2, '\x01', now(), now(), CASE WHEN $3 THEN now() END)`, id, username, deleted)

	return err
}

// userRows renders every user row as JSON, in identifier order.
func userRows(t *testing.T, db *sql.DB) []string {
	t.Helper()

	return queryStrings(t, db, `SELECT to_jsonb(u)::text FROM scrty_users u ORDER BY id`)
}

// indexDef is the definition of the named index, or "" when it does not exist.
func indexDef(t *testing.T, db *sql.DB, name string) string {
	t.Helper()

	defs := queryStrings(t, db, `SELECT replace(indexdef, ' ON ' || quote_ident(schemaname) || '.', ' ON ')
		FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1`, name)
	if len(defs) == 0 {
		return ""
	}

	return defs[0]
}

// foldedVersionRecorded reports whether the folding migration's version is
// recorded in the identity set's version table.
func foldedVersionRecorded(t *testing.T, db *sql.DB) bool {
	t.Helper()

	return queryCount(t, db, `SELECT count(*) FROM `+migrate.IdentityVersionTable+
		` WHERE version_id = $1`, versionIdentityUsernameFolded) > 0
}

// TestIdentityMigration_UsernameUniqueIgnoringCase pins that the folding
// migration applies to a populated database without changing a row or the
// baseline's list index, refuses a later case variant of any username,
// deleted users' included, leaves reservations free to hold case variants,
// and that its rollback drops only the two indexes it added.
func TestIdentityMigration_UsernameUniqueIgnoringCase(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		assert func(t *testing.T, db *sql.DB, p *goose.Provider)
	}

	// seed is the populated database every case starts from: two live users
	// and a deleted one, no two of them equal ignoring case.
	seed := func(t *testing.T, db *sql.DB) {
		t.Helper()

		insertFoldUser(t, db, foldAlice, "alice", false)
		insertFoldUser(t, db, foldBob, "Bob", false)
		insertFoldUser(t, db, foldCarol, "carol", true)
	}

	cases := []testCase{
		{
			name: "applies to a populated database and every user loads as before",
			assert: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				ctx := t.Context()
				before := userRows(t, db)
				listIndex := indexDef(t, db, "scrty_users_username_lower")
				require.NotEmpty(t, listIndex)

				res, err := p.UpTo(ctx, versionIdentityUsernameFolded)
				require.NoError(t, err)
				require.NotEmpty(t, res)
				assert.Equal(t, versionIdentityUsernameFolded, res[len(res)-1].Source.Version)

				assert.Equal(t, before, userRows(t, db), "no row is changed")
				assert.Equal(t, listIndex, indexDef(t, db, "scrty_users_username_lower"),
					"the baseline's list index is untouched")
				assert.Equal(t,
					"CREATE UNIQUE INDEX scrty_users_username_folded ON scrty_users USING btree (lower(username))",
					indexDef(t, db, foldedUsernameIndex))
				assert.Equal(t,
					"CREATE INDEX scrty_username_reservations_folded ON scrty_username_reservations USING btree (lower(username))",
					indexDef(t, db, foldedReservationIndex))

				// The store reads the whole set's schema, so the migrations
				// after this one are applied before it loads.
				_, err = p.Up(ctx)
				require.NoError(t, err)

				store, err := sqlstore.NewIdentityStore(db)
				require.NoError(t, err)
				for _, username := range []string{"alice", "Bob"} {
					d, err := store.LoadByUsername(ctx, username)
					require.NoError(t, err, username)
					assert.Equal(t, username, d.Username)
				}
				_, err = store.LoadByUsername(ctx, "carol")
				require.ErrorIs(t, err, identity.ErrUserNotFound, "a deleted user stays hidden")
			},
		},
		{
			name: "a case variant of a live or deleted user's username fails on the folded index",
			assert: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				_, err := p.UpTo(t.Context(), versionIdentityUsernameFolded)
				require.NoError(t, err)

				for _, variant := range []string{"ALICE", "bob", "Carol"} {
					var pgErr *pgconn.PgError
					require.ErrorAs(t, execFoldUser(t, db, foldWriter, variant, false), &pgErr, variant)
					assert.Equal(t, "23505", pgErr.Code, "unique_violation for %s", variant)
					assert.Equal(t, foldedUsernameIndex, pgErr.ConstraintName, variant)
				}
				assert.NoError(t, execFoldUser(t, db, foldWriter, "dave", false), "an unrelated username is free")
			},
		},
		{
			name: "reservations may still hold case variants of one name",
			assert: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				_, err := p.UpTo(t.Context(), versionIdentityUsernameFolded)
				require.NoError(t, err)

				for _, name := range []string{"ada", "Ada"} {
					_, err := db.ExecContext(t.Context(), `INSERT INTO scrty_username_reservations
						(username, released_by, reserved_until) VALUES ($1, $2, now() + interval '1 day')`, name, foldAlice)
					require.NoError(t, err, name)
				}
			},
		},
		{
			name: "Down drops only the two new indexes",
			assert: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				ctx := t.Context()
				before := catalogOf(t, db)

				_, err := p.UpTo(ctx, versionIdentityUsernameFolded)
				require.NoError(t, err)
				res, err := p.Down(ctx)
				require.NoError(t, err)
				assert.Equal(t, versionIdentityUsernameFolded, res.Source.Version)

				assertCatalogsEqual(t, before, catalogOf(t, db))
				assert.Empty(t, indexDef(t, db, foldedUsernameIndex))
				assert.Empty(t, indexDef(t, db, foldedReservationIndex))
				assert.NotEmpty(t, indexDef(t, db, "scrty_users_username_lower"))
				assert.False(t, foldedVersionRecorded(t, db))
				assert.NoError(t, execFoldUser(t, db, foldWriter, "ALICE", false),
					"a case variant is accepted again after the rollback")
			},
		},
		{
			name: "a second Up changes nothing",
			assert: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				ctx := t.Context()
				_, err := p.UpTo(ctx, versionIdentityUsernameFolded)
				require.NoError(t, err)
				before := catalogOf(t, db)

				res, err := p.UpTo(ctx, versionIdentityUsernameFolded)
				require.NoError(t, err)
				assert.Empty(t, res, "no migration is pending")
				assertCatalogsEqual(t, before, catalogOf(t, db))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			db, p := foldingAt(t)
			seed(t, db)

			tc.assert(t, db, p)
		})
	}
}

// assertFoldRefusal checks that err is the folding migration's own refusal:
// the server's error naming count colliding users and exactly ids, quoting
// none of usernames, with no folded index left and no version recorded.
func assertFoldRefusal(t *testing.T, db *sql.DB, err error, count string, ids []string, usernames ...string) {
	t.Helper()

	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr, "the refusal is the server's error: %v", err)
	assert.Equal(t, "23505", pgErr.Code, "unique_violation")
	assert.Empty(t, pgErr.ConstraintName, "the guard refuses before any index is built")
	assert.Contains(t, pgErr.Message, "scrty: "+count+" users have usernames that differ only in letter case")
	assert.Equal(t, ids, uuidPattern.FindAllString(pgErr.Message, -1), "the identifiers named, in identifier order")
	for _, text := range []string{err.Error(), pgErr.Message, pgErr.Detail, pgErr.Hint, pgErr.Where} {
		for _, u := range usernames {
			assert.NotContains(t, strings.ToLower(text), strings.ToLower(u), "the refusal quotes no username")
		}
	}

	assert.Empty(t, indexDef(t, db, foldedUsernameIndex), "nothing is built")
	assert.Empty(t, indexDef(t, db, foldedReservationIndex), "nothing is built")
	assert.False(t, foldedVersionRecorded(t, db), "no version is recorded")
}

// TestIdentityMigration_RefusesExistingCaseCollision pins that the folding
// migration refuses a database holding usernames equal ignoring case, deleted
// users included, naming at most 100 user identifiers and the count but no
// username, and changing nothing; and that a writer racing it with a case
// variant waits for it and then fails on the new index.
func TestIdentityMigration_RefusesExistingCaseCollision(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// seed prepares the database at the migration before the folding one.
		seed func(t *testing.T, db *sql.DB, p *goose.Provider)
		// apply applies the folding migration; nil applies it with UpTo.
		apply  func(t *testing.T, db *sql.DB, p *goose.Provider) error
		assert func(t *testing.T, db *sql.DB, before []string, err error)
	}

	cases := []testCase{
		{
			name: "a live alice and a deleted Alice",
			seed: func(t *testing.T, db *sql.DB, _ *goose.Provider) {
				insertFoldUser(t, db, foldAlice, "alice", false)
				insertFoldUser(t, db, foldAlice2, "Alice", true)
				insertFoldUser(t, db, foldBob, "bob", false)
			},
			assert: func(t *testing.T, db *sql.DB, before []string, err error) {
				assertFoldRefusal(t, db, err, "2", []string{foldAlice, foldAlice2}, "alice", "bob")
				assert.NotContains(t, err.Error(), "(first 100)", "every colliding user is named")
				assert.Equal(t, before, userRows(t, db), "both users are unchanged")
			},
		},
		{
			name: "400 000 colliding users",
			seed: func(t *testing.T, db *sql.DB, _ *goose.Provider) {
				// Pairs collider-k and COLLIDER-k; identifiers ascend with i.
				_, err := db.ExecContext(t.Context(), `INSERT INTO scrty_users (id, username, password, created_at, updated_at)
					SELECT ('00000000-0000-0000-0000-' || lpad(to_hex(i), 12, '0'))::uuid,
					       CASE WHEN i % 2 = 0 THEN 'collider-' ELSE 'COLLIDER-' END || (i / 2),
					       '\x01', now(), now()
					  FROM generate_series(0, 399999) AS i`)
				require.NoError(t, err)
			},
			assert: func(t *testing.T, db *sql.DB, _ []string, err error) {
				ids := make([]string, 100)
				for i := range ids {
					ids[i] = "00000000-0000-0000-0000-" + strings.Repeat("0", 10) + hex2(i)
				}
				assertFoldRefusal(t, db, err, "400000", ids, "collider")
				assert.Contains(t, err.Error(), "(first 100)")
				assert.Less(t, len(err.Error()), 8<<10, "the error stays short")
				assert.Equal(t, 400000, rowCount(t, db, "scrty_users"), "no user is removed")
			},
		},
		{
			name: "a case variant created after a rollback stops the next Up",
			seed: func(t *testing.T, db *sql.DB, p *goose.Provider) {
				insertFoldUser(t, db, foldAlice, "alice", false)
				_, err := p.UpTo(t.Context(), versionIdentityUsernameFolded)
				require.NoError(t, err)
				_, err = p.Down(t.Context())
				require.NoError(t, err)
				insertFoldUser(t, db, foldAlice2, "ALICE", false)
			},
			assert: func(t *testing.T, db *sql.DB, before []string, err error) {
				assertFoldRefusal(t, db, err, "2", []string{foldAlice, foldAlice2}, "alice")
				assert.Equal(t, before, userRows(t, db))
			},
		},
		{
			name: "a writer adding a case variant during the migration waits, then fails on the new index",
			seed: func(t *testing.T, db *sql.DB, _ *goose.Provider) {
				insertFoldUser(t, db, foldAlice, "alice", false)
			},
			apply: racingWriter,
			assert: func(t *testing.T, db *sql.DB, before []string, err error) {
				require.NoError(t, err, "the migration applies; the writer loses")
				assert.True(t, foldedVersionRecorded(t, db))
				assert.Equal(t, before, userRows(t, db), "the writer's case variant is not stored")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			db, p := foldingAt(t)
			tc.seed(t, db, p)
			before := userRows(t, db)

			var err error
			if tc.apply != nil {
				err = tc.apply(t, db, p)
			} else {
				_, err = p.UpTo(t.Context(), versionIdentityUsernameFolded)
			}
			tc.assert(t, db, before, err)
		})
	}
}

// hex2 renders i as two lower-case hexadecimal digits.
func hex2(i int) string {
	const digits = "0123456789abcdef"

	return string([]byte{digits[i/16], digits[i%16]})
}

// racingWriter applies the folding migration while another connection inserts
// ALICE beside the seeded alice. The migration is held after it has locked
// scrty_users, while building the reservations index, before the unique
// index, by a transaction holding the reservations table; the writer starts
// then, and must wait for the migration's lock. Once both wait, the holder
// lets go. The migration's wait counts against its 5s lock_timeout, so the
// writer is given at most two seconds to start waiting. The migration's
// outcome is asserted first, so a lock timeout shows as such rather than as
// the writer's; then the writer's. It returns the migration's outcome.
func racingWriter(t *testing.T, db *sql.DB, p *goose.Provider) error {
	t.Helper()

	ctx := t.Context()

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
	_, err = holder.ExecContext(ctx, `LOCK TABLE scrty_username_reservations IN ROW EXCLUSIVE MODE`)
	require.NoError(t, err)

	migrated := make(chan error, 1)
	go func() {
		_, err := p.UpTo(ctx, versionIdentityUsernameFolded)
		migrated <- err
	}()
	waitForLockWait(t, db, migrated, `%`+foldedReservationIndex+`%`, 4*time.Second)

	written := make(chan error, 1)
	go func() {
		_, err := db.ExecContext(ctx, `INSERT INTO scrty_users (id, username, password, created_at, updated_at)
			VALUES ($1, 'ALICE', '\x01', now(), now())`, foldWriter)
		written <- err
	}()
	// The migration is already waiting on the holder, against its
	// lock_timeout: this wait must end well inside it.
	waitForLockWait(t, db, written, `INSERT INTO scrty_users%`, 2*time.Second)

	release()

	var migrateErr, writeErr error
	select {
	case migrateErr = <-migrated:
	case <-time.After(30 * time.Second):
		t.Fatal("the migration did not finish")
	}
	select {
	case writeErr = <-written:
	case <-time.After(30 * time.Second):
		t.Fatal("the writer did not finish")
	}

	require.NoError(t, migrateErr, "the migration applies while the writer waits")

	var pgErr *pgconn.PgError
	require.ErrorAs(t, writeErr, &pgErr, "the writer fails with the server's error: %v", writeErr)
	assert.Equal(t, "23505", pgErr.Code, "unique_violation")
	assert.Equal(t, foldedUsernameIndex, pgErr.ConstraintName, "the writer fails on the new index")
	// The server's Detail line quotes the key; the stores never surface the
	// driver's text, so only the message is checked here.
	assert.NotContains(t, strings.ToLower(pgErr.Message), "alice")

	return migrateErr
}

// waitForLockWait polls until a session of this database is waiting on a lock
// running a statement LIKE pattern, for at most within. It fails the test if
// done delivers first, meaning the statement finished without waiting.
func waitForLockWait(t *testing.T, db *sql.DB, done chan error, pattern string, within time.Duration) {
	t.Helper()

	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			done <- err
			t.Fatalf("the statement %q finished without waiting: %v", pattern, err)
		default:
		}
		if queryCount(t, db, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE $1`, pattern) > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no session waited on a lock running %q", pattern)
}
