package test

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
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
func attemptKeyRows(ctx context.Context, t *testing.T, db *sql.DB) []string {
	t.Helper()

	return append(
		queryKeyStrings(ctx, t, db, `SELECT id::text || '|' || username || '|' || attempted_at::text
			FROM scrty_login_attempts ORDER BY id`),
		queryKeyStrings(ctx, t, db, `SELECT id::text || '|' || username || '|' || failures::text || '|' ||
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
	before := attemptKeyRows(ctx, t, db)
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
				assert.Equal(t, 0, countRows(ctx, t, db, `SELECT count(*) FROM scrty_login_failure_streaks WHERE username = 'nobody'`))
				assert.Equal(t, 1, countRows(ctx, t, db, `SELECT count(*) FROM scrty_login_attempts WHERE username = 'name:nobody'`))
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
				assert.Equal(t, 0, countRows(ctx, t, db, `SELECT count(*) FROM scrty_login_attempts WHERE username NOT LIKE 'name:%'`))
				assert.Equal(t, 0, countRows(ctx, t, db, `SELECT count(*) FROM scrty_login_failure_streaks WHERE username NOT LIKE 'name:%'`))
				assert.Equal(t, 3, countRows(ctx, t, db, "SELECT count(*) FROM scrty_login_attempts"))
				assert.Equal(t, 3, countRows(ctx, t, db, "SELECT count(*) FROM scrty_login_failure_streaks"))

				after := attemptKeyRows(ctx, t, db)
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
	assert.Equal(t, 0, countRows(ctx, t, db, `SELECT count(*) FROM scrty_login_attempts WHERE username LIKE 'user:%'`))
	assert.Equal(t, 0, countRows(ctx, t, db, `SELECT count(*) FROM scrty_login_failure_streaks WHERE username LIKE 'user:%'`))
}

// TestAttemptKeysMigration_RollbackAfterMixedRollout pins the rollback of a database an
// older version also wrote to after the upgrade: a bare key beside its prefixed twin is
// merged into the bare row (larger count, newer failure, the later hold, a hold kept when
// only one row has it) before the prefix is stripped, so the rollback does not fail on the
// unique key, and rows with no twin are only stripped.
func TestAttemptKeysMigration_RollbackAfterMixedRollout(t *testing.T) {
	t.Parallel()

	const (
		earlier = "2030-01-02 03:00:00+00"
		later   = "2030-01-02 05:00:00+00"
		holdA   = "2030-01-02 04:00:00+00"
		holdB   = "2030-01-02 06:00:00+00"
	)

	type seed struct {
		key, at string
		n       int
		held    string // empty means not held
	}
	type testCase struct {
		name   string
		seeds  []seed
		assert func(t *testing.T, rows []string)
	}
	cases := []testCase{
		{
			name: "the prefixed hold and the bare larger count merge into the bare row",
			seeds: []seed{
				{key: "name:nobody", n: 5, at: earlier, held: holdA},
				{key: "nobody", n: 9, at: later},
			},
			assert: func(t *testing.T, rows []string) {
				assert.Equal(t, []string{"nobody|9|2030-01-02 05:00:00+00|2030-01-02 04:00:00+00"}, rows)
			},
		},
		{
			name: "the bare hold and the prefixed larger count merge into the bare row",
			seeds: []seed{
				{key: "name:nobody", n: 9, at: later},
				{key: "nobody", n: 2, at: earlier, held: holdA},
			},
			assert: func(t *testing.T, rows []string) {
				assert.Equal(t, []string{"nobody|9|2030-01-02 05:00:00+00|2030-01-02 04:00:00+00"}, rows)
			},
		},
		{
			name: "two holds keep the later one",
			seeds: []seed{
				{key: "name:nobody", n: 3, at: earlier, held: holdB},
				{key: "nobody", n: 3, at: later, held: holdA},
			},
			assert: func(t *testing.T, rows []string) {
				assert.Equal(t, []string{"nobody|3|2030-01-02 05:00:00+00|2030-01-02 06:00:00+00"}, rows)
			},
		},
		{
			name: "neither row held leaves the merged row not held",
			seeds: []seed{
				{key: "name:nobody", n: 3, at: later},
				{key: "nobody", n: 1, at: earlier},
			},
			assert: func(t *testing.T, rows []string) {
				assert.Equal(t, []string{"nobody|3|2030-01-02 05:00:00+00|none"}, rows)
			},
		},
		{
			name: "several collisions merge together and rows with no twin are only stripped",
			seeds: []seed{
				{key: "name:a", n: 4, at: later, held: holdA},
				{key: "a", n: 1, at: earlier},
				{key: "name:b", n: 1, at: earlier},
				{key: "b", n: 7, at: later, held: holdB},
				{key: "name:solo", n: 2, at: earlier, held: holdA},
				{key: "legacy", n: 6, at: earlier},
				{key: "user:0192f000-0000-7000-8000-0000000000aa", n: 8, at: later, held: holdB},
			},
			assert: func(t *testing.T, rows []string) {
				assert.Equal(t, []string{
					"a|4|2030-01-02 05:00:00+00|2030-01-02 04:00:00+00",
					"b|7|2030-01-02 05:00:00+00|2030-01-02 06:00:00+00",
					"legacy|6|2030-01-02 03:00:00+00|none",
					"solo|2|2030-01-02 03:00:00+00|2030-01-02 04:00:00+00",
				}, rows)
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

			for i, s := range tc.seeds {
				var held any
				if s.held != "" {
					held = s.held
				}
				_, err = db.ExecContext(ctx, `INSERT INTO scrty_login_failure_streaks (id, username, failures, newest_failure_at, held_at)
					VALUES ($1, $2, $3, $4, $5)`, fmt.Sprintf("0192f000-0000-7000-8000-0000000010%02d", i), s.key, s.n, s.at, held)
				require.NoError(t, err)
			}

			_, err = p.Down(ctx)
			require.NoError(t, err, "the rollback merges a bare key with its prefixed twin instead of failing on the unique key")

			tc.assert(t, queryStrings(t, db, `SELECT username || '|' || failures::text || '|' || newest_failure_at::text || '|' ||
				coalesce(held_at::text, 'none') FROM scrty_login_failure_streaks ORDER BY username`))
		})
	}
}

// TestAttemptKeysMigration_LiteralPrefixedIdentifier pins that the rewrite is exact in both
// directions when an identifier itself begins with the prefix: a pre-upgrade "x" beside a
// pre-upgrade "name:x" is prefixed to "name:x" and "name:name:x" whatever the row order, and the
// rollback restores each row to its original key without merging them.
func TestAttemptKeysMigration_LiteralPrefixedIdentifier(t *testing.T) {
	t.Parallel()

	const heldAt = "2030-01-02 04:00:00+00"
	type seed struct {
		key  string
		n    int
		held bool
	}
	type testCase struct {
		name        string
		seeds       []seed
		assertUp    func(t *testing.T, rows []string)
		assertAfter func(t *testing.T, rows []string)
	}
	cases := []testCase{
		{
			name:  "x inserted first beside name:x",
			seeds: []seed{{key: "x", n: 1}, {key: "name:x", n: 9, held: true}},
			assertUp: func(t *testing.T, rows []string) {
				t.Helper()

				assert.Equal(t, []string{"name:name:x|9|held", "name:x|1|none"}, rows)
			},
			assertAfter: func(t *testing.T, rows []string) {
				t.Helper()

				assert.Equal(t, []string{"name:x|9|held", "x|1|none"}, rows)
			},
		},
		{
			name:  "name:x inserted first beside x",
			seeds: []seed{{key: "name:x", n: 9, held: true}, {key: "x", n: 1}},
			assertUp: func(t *testing.T, rows []string) {
				t.Helper()

				assert.Equal(t, []string{"name:name:x|9|held", "name:x|1|none"}, rows)
			},
			assertAfter: func(t *testing.T, rows []string) {
				t.Helper()

				assert.Equal(t, []string{"name:x|9|held", "x|1|none"}, rows)
			},
		},
		{
			name:  "three levels",
			seeds: []seed{{key: "name:name:x", n: 3}, {key: "x", n: 1}, {key: "name:x", n: 2, held: true}},
			assertUp: func(t *testing.T, rows []string) {
				t.Helper()

				assert.Equal(t, []string{"name:name:name:x|3|none", "name:name:x|2|held", "name:x|1|none"}, rows)
			},
			assertAfter: func(t *testing.T, rows []string) {
				t.Helper()

				assert.Equal(t, []string{"name:name:x|3|none", "name:x|2|held", "x|1|none"}, rows)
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

			_, err := p.UpTo(ctx, versionPersistentCookie)
			require.NoError(t, err)
			for i, s := range tc.seeds {
				var held any
				if s.held {
					held = heldAt
				}
				_, err = db.ExecContext(ctx, `INSERT INTO scrty_login_failure_streaks (id, username, failures, newest_failure_at, held_at)
					VALUES ($1, $2, $3, '2030-01-02 03:00:00+00', $4)`, fmt.Sprintf("0192f000-0000-7000-8000-0000000020%02d", i), s.key, s.n, held)
				require.NoError(t, err)
			}

			const rowsQuery = `SELECT username || '|' || failures::text || '|' ||
				CASE WHEN held_at IS NULL THEN 'none' ELSE 'held' END FROM scrty_login_failure_streaks ORDER BY username`

			_, err = p.Up(ctx)
			require.NoError(t, err, "the rewrite must not meet the unique key whatever the row order")
			tc.assertUp(t, queryStrings(t, db, rowsQuery))

			_, err = p.Down(ctx)
			require.NoError(t, err)
			tc.assertAfter(t, queryStrings(t, db, rowsQuery))
		})
	}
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

// countRows is the single count query returns, run on ctx.
func countRows(ctx context.Context, t *testing.T, db *sql.DB, query string) int {
	t.Helper()

	var n int
	require.NoError(t, db.QueryRowContext(ctx, query).Scan(&n))

	return n
}

// fixedClock is a clock that always reads at.
type fixedClock struct{ at time.Time }

func (c fixedClock) Now() time.Time { return c.at }

// TestAttemptKeysMigration_PolicyAfterUpgrade pins, at the policy level, what the
// upgrade does to holds recorded under bare keys: an unknown identifier's hold
// survives it, refusing the identifier as held, and a user's hold, recorded under
// her username, no longer follows an attempt that resolved her account, which is
// judged under her account key and allowed.
func TestAttemptKeysMigration_PolicyAfterUpgrade(t *testing.T) {
	t.Parallel()

	const adaID identity.UserID = "u-ada"

	set := migrate.SecurityState()
	db := RunTestPostgres(t).DB
	p := provider(t, db, set.FS(), set.Dir, set.VersionTable)
	rollBackAtCleanup(t, db, p, set.VersionTable)
	ctx := t.Context()

	_, err := p.UpTo(ctx, versionPersistentCookie)
	require.NoError(t, err)
	seedAttemptKeys(t, db) // holds "nobody" and "ada" under their bare keys

	_, err = p.Up(ctx)
	require.NoError(t, err)

	store, err := sqlstore.NewAttemptStore(db)
	require.NoError(t, err)

	// The seeded holds were set at 2030-01-02 04:00 UTC; judge within their window.
	lp, err := lockout.New(
		lockout.WithAttemptStore(store),
		lockout.WithFailureStreakLimit(5), lockout.WithSliding(3, 24*time.Hour),
		lockout.WithClock(fixedClock{at: time.Date(2030, 1, 2, 5, 0, 0, 0, time.UTC)}),
	)
	require.NoError(t, err)

	type testCase struct {
		name   string
		input  policy.Input
		assert func(t *testing.T, d policy.Decision)
	}
	cases := []testCase{
		{
			name:  "an unknown identifier's hold survives the upgrade",
			input: policy.Input{Username: "nobody"},
			assert: func(t *testing.T, d policy.Decision) {
				assert.Equal(t, policy.Deny, d.Outcome)
				require.ErrorIs(t, d.Reason, lockout.ErrAccountHeld)
			},
		},
		{
			// The record of her hold survived under the identifier, so a login
			// that resolved no account is refused as held.
			name:  "a username judged with no account is held by the record under her identifier",
			input: policy.Input{Username: "ada"},
			assert: func(t *testing.T, d policy.Decision) {
				assert.Equal(t, policy.Deny, d.Outcome)
				require.ErrorIs(t, d.Reason, lockout.ErrAccountHeld)
			},
		},
		{
			name:  "a user judged under her account is not held by her username's old record",
			input: policy.Input{Username: "ada", Account: adaID},
			assert: func(t *testing.T, d policy.Decision) {
				assert.Equal(t, policy.Allow, d.Outcome, "reason: %v", d.Reason)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.input
			tc.assert(t, lp.Evaluate(ctx, &in))
		})
	}
}

// queryKeyStrings is the single text column query returns, one string per row,
// run on ctx.
func queryKeyStrings(ctx context.Context, t *testing.T, db *sql.DB, query string) []string {
	t.Helper()

	rows, err := db.QueryContext(ctx, query)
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
