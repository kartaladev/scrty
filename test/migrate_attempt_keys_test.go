package test

import (
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/store/migrate"
	"github.com/kartaladev/scrty/store/sqlstore"
)

// versionAttemptKeys is the version of the migration that moves the keys of the
// login-attempt and failure-streak tables into the identifier namespace.
const versionAttemptKeys int64 = 20261130000000

const (
	attemptKeyTimeText = "2030-01-02 03:04:05.123456+00"
	attemptKeyHoldText = "2030-01-02 04:00:00.654321+00"
)

// seedAttemptKeys writes, under bare keys, the window attempts and streaks the
// migration is asserted against: an account's username with a hold, an unknown
// identifier with a hold, and a streak that is not held.
func seedAttemptKeys(t *testing.T, db *sql.DB) {
	t.Helper()

	_, err := db.ExecContext(t.Context(), `
INSERT INTO scrty_login_attempts (id, username, attempted_at) VALUES
  ('0192f000-0000-7000-8000-000000000a01', 'ada',    '`+attemptKeyTimeText+`'),
  ('0192f000-0000-7000-8000-000000000a02', 'ada',    '2030-01-02 03:04:06+00'),
  ('0192f000-0000-7000-8000-000000000a03', 'nobody', '2030-01-02 03:04:07+00');
INSERT INTO scrty_login_failure_streaks (id, username, failures, newest_failure_at, held_at) VALUES
  ('0192f000-0000-7000-8000-000000000b01', 'ada',    3, '`+attemptKeyTimeText+`', '`+attemptKeyHoldText+`'),
  ('0192f000-0000-7000-8000-000000000b02', 'nobody', 5, '2030-01-02 03:04:08+00', '`+attemptKeyHoldText+`'),
  ('0192f000-0000-7000-8000-000000000b03', 'bob',    1, '2030-01-02 03:04:09+00', NULL)`)
	require.NoError(t, err)
}

// attemptKeyRows lists every key in both tables with the values the migration
// must keep, as text so a comparison is byte for byte.
func attemptKeyRows(t *testing.T, db *sql.DB) []string {
	t.Helper()

	return append(
		queryStrings(t, db, `SELECT id::text || '|' || username || '|' || attempted_at::text
			FROM scrty_login_attempts ORDER BY id`),
		queryStrings(t, db, `SELECT id::text || '|' || username || '|' || failures::text || '|' ||
			newest_failure_at::text || '|' || coalesce(held_at::text, 'none')
			FROM scrty_login_failure_streaks ORDER BY id`)...)
}

// TestAttemptKeysMigration_PopulatedUpgrade pins the migration that moves the keys
// of the attempt and streak tables into the identifier namespace, on a database that
// holds rows recorded before it: every key gains the prefix, the rest of each row is
// kept byte for byte, and the rows are read back through a store under the new key.
func TestAttemptKeysMigration_PopulatedUpgrade(t *testing.T) {
	t.Parallel()

	set := migrate.SecurityState()
	db := RunTestPostgres(t).DB
	p := provider(t, db, set.FS(), set.Dir, set.VersionTable)
	rollBackAtCleanup(t, db, p, set.VersionTable)
	ctx := t.Context()

	_, err := p.UpTo(ctx, versionPersistentCookie)
	require.NoError(t, err)
	seedAttemptKeys(t, db)
	before := attemptKeyRows(t, db)
	require.Len(t, before, 6)

	results, err := p.Up(ctx)
	require.NoError(t, err)
	require.Len(t, results, 1, "only the key rewrite is pending")
	assert.Equal(t, versionAttemptKeys, results[0].Source.Version)

	store, err := sqlstore.NewAttemptStore(db)
	require.NoError(t, err)
	since := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	held := time.Date(2030, 1, 2, 4, 0, 0, 654321000, time.UTC)

	type testCase struct {
		name   string
		assert func(t *testing.T)
	}
	cases := []testCase{
		{
			name: "an unknown identifier's hold survives the upgrade",
			assert: func(t *testing.T) {
				got, err := store.FailureStreak(ctx, "name:nobody", since)
				require.NoError(t, err)
				assert.Equal(t, 5, got.Failures)
				assert.Equal(t, held, got.HeldAt)
				bare, err := store.FailureStreak(ctx, "nobody", since)
				require.NoError(t, err)
				assert.True(t, bare.HeldAt.IsZero(), "no streak is left under the bare identifier")
				assert.Equal(t, 0, queryCount(t, db, `SELECT count(*) FROM scrty_login_failure_streaks WHERE username = 'nobody'`))
				assert.Equal(t, 1, queryCount(t, db, `SELECT count(*) FROM scrty_login_attempts WHERE username = 'name:nobody'`))
			},
		},
		{
			name: "account state recorded under a username moves to the identifier key",
			assert: func(t *testing.T) {
				got, err := store.FailureStreak(ctx, "name:ada", since)
				require.NoError(t, err)
				assert.Equal(t, 3, got.Failures)
				assert.Equal(t, held, got.HeldAt)
				bare, err := store.FailureStreak(ctx, "ada", since)
				require.NoError(t, err)
				assert.Equal(t, 0, bare.Failures, "nothing is found under the bare username")
				n, err := store.FailureCount(ctx, "name:ada", since)
				require.NoError(t, err)
				assert.Equal(t, 2, n, "both window attempts move")
				n, err = store.FailureCount(ctx, "ada", since)
				require.NoError(t, err)
				assert.Equal(t, 0, n)
			},
		},
		{
			name: "a streak that is not held keeps no hold",
			assert: func(t *testing.T) {
				got, err := store.FailureStreak(ctx, "name:bob", since)
				require.NoError(t, err)
				assert.Equal(t, 1, got.Failures)
				assert.True(t, got.HeldAt.IsZero())
			},
		},
		{
			name: "every key carries the prefix and nothing else changes",
			assert: func(t *testing.T) {
				assert.Equal(t, 0, queryCount(t, db, `SELECT count(*) FROM scrty_login_attempts WHERE username NOT LIKE 'name:%'`))
				assert.Equal(t, 0, queryCount(t, db, `SELECT count(*) FROM scrty_login_failure_streaks WHERE username NOT LIKE 'name:%'`))
				assert.Equal(t, 3, rowCount(t, db, "scrty_login_attempts"))
				assert.Equal(t, 3, rowCount(t, db, "scrty_login_failure_streaks"))

				after := attemptKeyRows(t, db)
				require.Len(t, after, len(before))
				for i := range before {
					assert.Equal(t, before[i], stripAttemptKeyPrefix(t, after[i]),
						"id, time, count and hold are kept byte for byte")
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { tc.assert(t) })
	}
}

// stripAttemptKeyPrefix removes the identifier prefix from the key in a row listed
// by attemptKeyRows, so it can be compared with the row before the upgrade.
func stripAttemptKeyPrefix(t *testing.T, row string) string {
	t.Helper()

	first := indexByte(row, '|')
	require.GreaterOrEqual(t, first, 0)
	rest := row[first+1:]
	require.True(t, len(rest) >= 5 && rest[:5] == "name:", "key %q has no identifier prefix", rest)

	return row[:first+1] + rest[5:]
}

func indexByte(s string, b byte) int {
	for i := range len(s) {
		if s[i] == b {
			return i
		}
	}

	return -1
}

// TestAttemptKeysMigration_Rollback pins the rollback: a row keyed by an account is
// deleted, a row keyed by an identifier loses the prefix and nothing else changes.
func TestAttemptKeysMigration_Rollback(t *testing.T) {
	t.Parallel()

	set := migrate.SecurityState()
	db := RunTestPostgres(t).DB
	p := provider(t, db, set.FS(), set.Dir, set.VersionTable)
	rollBackAtCleanup(t, db, p, set.VersionTable)
	ctx := t.Context()

	_, err := p.UpTo(ctx, versionAttemptKeys)
	require.NoError(t, err)

	const account = "user:0192f000-0000-7000-8000-0000000000aa"
	_, err = db.ExecContext(ctx, `
INSERT INTO scrty_login_attempts (id, username, attempted_at) VALUES
  ('0192f000-0000-7000-8000-000000000c01', $1, '`+attemptKeyTimeText+`'),
  ('0192f000-0000-7000-8000-000000000c02', 'name:nobody', '`+attemptKeyTimeText+`')`, account)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO scrty_login_failure_streaks (id, username, failures, newest_failure_at, held_at) VALUES
  ('0192f000-0000-7000-8000-000000000d01', $1, 4, '`+attemptKeyTimeText+`', '`+attemptKeyHoldText+`'),
  ('0192f000-0000-7000-8000-000000000d02', 'name:nobody', 5, '`+attemptKeyTimeText+`', '`+attemptKeyHoldText+`')`, account)
	require.NoError(t, err)

	_, err = p.Down(ctx)
	require.NoError(t, err)

	assert.Equal(t, []string{"nobody"}, queryStrings(t, db, `SELECT username FROM scrty_login_attempts`))
	assert.Equal(t, []string{"nobody|5|" + "2030-01-02 03:04:05.123456+00" + "|" + "2030-01-02 04:00:00.654321+00"},
		queryStrings(t, db, `SELECT username || '|' || failures::text || '|' || newest_failure_at::text || '|' || held_at::text
			FROM scrty_login_failure_streaks`), "the account's row is gone, the identifier's keeps its count and hold")
	assert.Equal(t, 0, queryCount(t, db, `SELECT count(*) FROM scrty_login_attempts WHERE username LIKE 'user:%'`))
	assert.Equal(t, 0, queryCount(t, db, `SELECT count(*) FROM scrty_login_failure_streaks WHERE username LIKE 'user:%'`))
}

// TestAttemptKeysMigration_RollbackSkipsTableDroppedOutOfBand pins that the rollback
// tolerates a table removed outside the migrations: it skips the missing table, still
// restores the other one without the prefix, and reports no error.
func TestAttemptKeysMigration_RollbackSkipsTableDroppedOutOfBand(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		drop   string
		assert func(t *testing.T, db *sql.DB, err error)
	}
	cases := []testCase{
		{
			name: "attempt table dropped keeps the streaks restored",
			drop: "scrty_login_attempts",
			assert: func(t *testing.T, db *sql.DB, err error) {
				require.NoError(t, err)
				assert.False(t, regclassExists(t, db, "scrty_login_attempts"))
				assert.Equal(t, []string{"nobody"}, queryStrings(t, db, `SELECT username FROM scrty_login_failure_streaks`),
					"the account's streak is gone and the identifier's loses the prefix")
			},
		},
		{
			name: "streak table dropped keeps the attempts restored",
			drop: "scrty_login_failure_streaks",
			assert: func(t *testing.T, db *sql.DB, err error) {
				require.NoError(t, err)
				assert.False(t, regclassExists(t, db, "scrty_login_failure_streaks"))
				assert.Equal(t, []string{"nobody"}, queryStrings(t, db, `SELECT username FROM scrty_login_attempts`),
					"the account's attempt is gone and the identifier's loses the prefix")
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			set := migrate.SecurityState()
			db := RunTestPostgres(t).DB
			p := provider(t, db, set.FS(), set.Dir, set.VersionTable)
			rollBackAtCleanup(t, db, p, set.VersionTable)
			ctx := t.Context()

			_, err := p.UpTo(ctx, versionAttemptKeys)
			require.NoError(t, err)

			_, err = db.ExecContext(ctx, `
INSERT INTO scrty_login_attempts (id, username, attempted_at) VALUES
  ('0192f000-0000-7000-8000-000000000e01', 'user:0192f000-0000-7000-8000-0000000000aa', '`+attemptKeyTimeText+`'),
  ('0192f000-0000-7000-8000-000000000e02', 'name:nobody', '`+attemptKeyTimeText+`');
INSERT INTO scrty_login_failure_streaks (id, username, failures, newest_failure_at, held_at) VALUES
  ('0192f000-0000-7000-8000-000000000f01', 'user:0192f000-0000-7000-8000-0000000000aa', 4, '`+attemptKeyTimeText+`', NULL),
  ('0192f000-0000-7000-8000-000000000f02', 'name:nobody', 5, '`+attemptKeyTimeText+`', NULL)`)
			require.NoError(t, err)

			_, err = db.ExecContext(ctx, `DROP TABLE `+tc.drop)
			require.NoError(t, err)

			_, err = p.Down(ctx)
			tc.assert(t, db, err)
		})
	}
}
