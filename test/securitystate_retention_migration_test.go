package test

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/store/migrate"
	"github.com/kartaladev/scrty/store/sqlstore"
)

// versionHandoffBindingAttemptRetention is the migration that adds the handoff
// binding columns and the login-attempt retention columns.
const versionHandoffBindingAttemptRetention int64 = 20261210000000

// retentionTables are the tables the migration changes.
var retentionTables = []string{
	"scrty_oidc_handoffs", "scrty_oidc_flows", "scrty_login_attempts", "scrty_login_failure_streaks",
}

// retentionSeed is what the populated case writes before the migration runs.
type retentionSeed struct {
	recentAttempts []time.Time
	oldAttempt     time.Time
	streakNewest   time.Time
	staleNewest    time.Time
	heldNewest     time.Time
}

// TestSecurityStateMigration_HandoffBindingAttemptRetention pins that the
// migration applies to a populated database, leaves every existing attempt with
// a retention of its time plus the longest default window (24 h), every
// existing streak with its newest failure plus the default failure-streak
// retention (30 days), and every existing handoff unbound, gives retain_until a
// default of the same lengths for writers that predate it, indexes the streak
// purge, and that rolling it back removes exactly what it added.
func TestSecurityStateMigration_HandoffBindingAttemptRetention(t *testing.T) {
	t.Parallel()

	const (
		day             = 24 * time.Hour
		streakRetention = 30 * day
	)

	type testCase struct {
		name string
		// seed writes rows before the migration; nil seeds nothing.
		seed func(t *testing.T, db *sql.DB) retentionSeed
		// up applies the migration; down then rolls it back.
		up, down bool
		// afterUp writes rows the migrated schema alone can hold; nil writes
		// nothing.
		afterUp func(t *testing.T, db *sql.DB)
		assert  func(t *testing.T, db *sql.DB, seed retentionSeed, before []string)
	}

	columns := func(t *testing.T, db *sql.DB) []string {
		t.Helper()
		return queryStrings(t, db, `SELECT table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable
			FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = ANY(string_to_array($1, ','))
			ORDER BY 1`, strings.Join(retentionTables, ","))
	}
	exec := func(t *testing.T, db *sql.DB, query string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(t.Context(), query, args...)
		require.NoError(t, err)
	}

	cases := []testCase{
		{
			name: "populated database back-fills retention and leaves handoffs unbound",
			seed: func(t *testing.T, db *sql.DB) retentionSeed {
				now := time.Now().UTC().Truncate(time.Microsecond)
				s := retentionSeed{
					oldAttempt:   now.Add(-48 * time.Hour),
					streakNewest: now.Add(-5 * time.Minute),
					staleNewest:  now.Add(-3 * day),
					heldNewest:   now.Add(-2 * time.Hour),
				}
				for i := range 3 {
					at := now.Add(-time.Hour + time.Duration(i)*time.Minute)
					s.recentAttempts = append(s.recentAttempts, at)
					exec(t, db, `INSERT INTO scrty_login_attempts (id, username, attempted_at)
						VALUES (gen_random_uuid(), 'name:user', $1)`, at)
				}
				exec(t, db, `INSERT INTO scrty_login_attempts (id, username, attempted_at)
					VALUES (gen_random_uuid(), 'name:old', $1)`, s.oldAttempt)
				exec(t, db, `INSERT INTO scrty_login_failure_streaks (id, username, failures, newest_failure_at)
					VALUES (gen_random_uuid(), 'name:user', 3, $1)`, s.streakNewest)
				exec(t, db, `INSERT INTO scrty_login_failure_streaks (id, username, failures, newest_failure_at)
					VALUES (gen_random_uuid(), 'name:stale', 4, $1)`, s.staleNewest)
				exec(t, db, `INSERT INTO scrty_login_failure_streaks (id, username, failures, newest_failure_at, held_at)
					VALUES (gen_random_uuid(), 'name:held', 100, $1, $1)`, s.heldNewest)
				exec(t, db, `INSERT INTO scrty_oidc_handoffs (id, token_id, secret_hash, user_id, expires_at, created_at)
					VALUES (gen_random_uuid(), 'tok', '\x01', 'u-1', now() + interval '1 minute', now())`)
				exec(t, db, `INSERT INTO scrty_oidc_flows (id, handle, provider, state, nonce, verifier, expires_at)
					VALUES (gen_random_uuid(), 'h', 'corp', 's', 'n', 'v', now() + interval '10 minutes')`)
				return s
			},
			up: true,
			assert: func(t *testing.T, db *sql.DB, seed retentionSeed, _ []string) {
				assert.Equal(t, 4, queryCount(t, db, `SELECT count(*) FROM scrty_login_attempts`), "rows are kept")
				assert.Equal(t, 0, queryCount(t, db, `SELECT count(*) FROM scrty_login_attempts
					WHERE retain_until IS NULL OR retain_until <> attempted_at + interval '24 hours'`),
					"every attempt reads attempted_at + 24h")
				var old time.Time
				require.NoError(t, db.QueryRowContext(t.Context(),
					`SELECT retain_until FROM scrty_login_attempts WHERE username = 'name:old'`).Scan(&old))
				assert.True(t, old.Equal(seed.oldAttempt.Add(day)) && old.Before(time.Now()),
					"an attempt older than 24h gets a retention already in the past, got %s", old)

				var retain time.Time
				require.NoError(t, db.QueryRowContext(t.Context(),
					`SELECT retain_until FROM scrty_login_failure_streaks WHERE username = 'name:user'`).Scan(&retain))
				assert.True(t, retain.Equal(seed.streakNewest.Add(streakRetention)),
					"streak retention is newest failure + 30 days, got %s", retain)

				// A streak whose newest failure is older than the attempt window
				// is still counted by a failure-streak limit: back-filled with the
				// 24 h window, the first sweep after the migration would remove
				// it. It must be kept for the streak retention instead.
				var stale time.Time
				require.NoError(t, db.QueryRowContext(t.Context(),
					`SELECT retain_until FROM scrty_login_failure_streaks WHERE username = 'name:stale'`).Scan(&stale))
				assert.True(t, stale.Equal(seed.staleNewest.Add(streakRetention)),
					"a 3-day-old streak is kept until newest failure + 30 days, got %s", stale)
				store, err := sqlstore.NewAttemptStore(db)
				require.NoError(t, err)
				_, err = store.DeleteExpiredStreaks(t.Context(), time.Now())
				require.NoError(t, err)
				assert.Equal(t, 1, queryCount(t, db,
					`SELECT count(*) FROM scrty_login_failure_streaks WHERE username = 'name:stale'`),
					"the first sweep after the migration keeps the 3-day-old streak")

				var held time.Time
				var isHeld bool
				require.NoError(t, db.QueryRowContext(t.Context(),
					`SELECT retain_until, held_at IS NOT NULL FROM scrty_login_failure_streaks WHERE username = 'name:held'`).
					Scan(&held, &isHeld))
				assert.True(t, held.Equal(seed.heldNewest.Add(streakRetention)),
					"a held streak is back-filled newest + 30 days, got %s", held)
				assert.True(t, isHeld, "the held streak stays held")

				assert.Equal(t, 1, queryCount(t, db, `SELECT count(*) FROM scrty_oidc_handoffs
					WHERE binding_kind IS NULL AND binding_digest IS NULL`), "the old handoff is unbound")
				assert.Equal(t, 1, queryCount(t, db, `SELECT count(*) FROM scrty_oidc_flows
					WHERE handoff_challenge IS NULL`), "the old flow carries no handoff challenge")
				assert.True(t, regclassExists(t, db, "scrty_login_attempts_retain_until_idx"), "the attempt index exists")
				assert.True(t, regclassExists(t, db, "scrty_login_failure_streaks_retain_until_idx"), "the streak index exists")
			},
		},
		{
			name: "a writer that omits retain_until gets now plus each table's default retention",
			up:   true,
			assert: func(t *testing.T, db *sql.DB, _ retentionSeed, _ []string) {
				exec(t, db, `INSERT INTO scrty_login_attempts (id, username, attempted_at)
					VALUES (gen_random_uuid(), 'name:x', now())`)
				exec(t, db, `INSERT INTO scrty_login_failure_streaks (id, username, failures, newest_failure_at)
					VALUES (gen_random_uuid(), 'name:x', 1, now())`)
				for table, retention := range map[string]string{
					"scrty_login_attempts":        "24 hours",
					"scrty_login_failure_streaks": "30 days",
				} {
					assert.Equal(t, 1, queryCount(t, db, `SELECT count(*) FROM `+table+`
						WHERE abs(extract(epoch FROM retain_until - (now() + $1::interval))) < 5`, retention),
						"%s: an insert without retain_until reads back now + %s, within five seconds", table, retention)
					assert.Equal(t, []string{"retain_until timestamp with time zone NO true"}, queryStrings(t, db,
						`SELECT column_name || ' ' || data_type || ' ' || is_nullable || ' ' || (column_default IS NOT NULL)::text
						   FROM information_schema.columns
						  WHERE table_schema = current_schema() AND table_name = $1 AND column_name = 'retain_until'`, table),
						"%s: NOT NULL with a default", table)
				}
				_, err := db.ExecContext(t.Context(), `INSERT INTO scrty_login_attempts (id, username, attempted_at, retain_until)
					VALUES (gen_random_uuid(), 'name:y', now(), NULL)`)
				require.Error(t, err, "an explicit NULL is still refused")
			},
		},
		{
			name: "rollback of a populated database drops exactly the added columns and the indexes",
			seed: func(t *testing.T, db *sql.DB) retentionSeed {
				exec(t, db, `INSERT INTO scrty_oidc_flows (id, handle, provider, state, nonce, verifier, expires_at)
					VALUES (gen_random_uuid(), 'h', 'corp', 's', 'n', 'v', now() + interval '10 minutes')`)
				exec(t, db, `INSERT INTO scrty_login_attempts (id, username, attempted_at)
					VALUES (gen_random_uuid(), 'name:user', now())`)
				exec(t, db, `INSERT INTO scrty_login_failure_streaks (id, username, failures, newest_failure_at)
					VALUES (gen_random_uuid(), 'name:user', 2, now() - interval '3 days')`)
				return retentionSeed{}
			},
			up: true, down: true,
			afterUp: func(t *testing.T, db *sql.DB) {
				exec(t, db, `INSERT INTO scrty_oidc_handoffs
					(id, token_id, secret_hash, user_id, expires_at, created_at, binding_kind, binding_digest)
					VALUES (gen_random_uuid(), 'tok-bound', '\x01', 'u-1', now() + interval '1 minute', now(), 'jkt', '\x02')`)
				exec(t, db, `INSERT INTO scrty_oidc_flows (id, handle, provider, state, nonce, verifier, expires_at, handoff_challenge)
					VALUES (gen_random_uuid(), 'h-challenge', 'corp', 's2', 'n2', 'v2', now() + interval '10 minutes', 'challenge')`)
			},
			assert: func(t *testing.T, db *sql.DB, _ retentionSeed, before []string) {
				assert.Equal(t, 1, queryCount(t, db, `SELECT count(*) FROM scrty_oidc_handoffs WHERE token_id = 'tok-bound'`),
					"a bound handoff keeps its row through the rollback")
				assert.Equal(t, 1, queryCount(t, db, `SELECT count(*) FROM scrty_oidc_flows WHERE handle = 'h-challenge'`),
					"a flow with a handoff challenge keeps its row through the rollback")
				assert.Equal(t, 1, queryCount(t, db, `SELECT count(*) FROM scrty_login_attempts`), "the attempt is kept")
				assert.Equal(t, 1, queryCount(t, db, `SELECT count(*) FROM scrty_login_failure_streaks`), "the streak is kept")
				assert.Equal(t, before, columns(t, db), "the columns equal the baseline's set")
				assert.Equal(t, 2, queryCount(t, db, `SELECT count(*) FROM scrty_oidc_flows`),
					"a populated flow table keeps its rows through the rollback")
				assert.False(t, regclassExists(t, db, "scrty_login_attempts_retain_until_idx"), "the attempt index is gone")
				assert.False(t, regclassExists(t, db, "scrty_login_failure_streaks_retain_until_idx"), "the streak index is gone")
				assert.Equal(t, 1, appliedVersionCount(t, db, migrate.SecurityStateVersionTable), "only the baseline stays recorded")
			},
		},
	}

	set := migrate.SecurityState()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			db, p := freshSecurityState(t, set)
			_, err := p.UpTo(t.Context(), versionSecurityStateBaseline)
			require.NoError(t, err, "apply the baseline")

			var seed retentionSeed
			if tc.seed != nil {
				seed = tc.seed(t, db)
			}
			before := columns(t, db)

			if tc.up {
				_, err := p.UpTo(t.Context(), versionHandoffBindingAttemptRetention)
				require.NoError(t, err, "apply the migration")
				assert.NotEqual(t, before, columns(t, db), "the migration changed the columns")
				if tc.afterUp != nil {
					tc.afterUp(t, db)
				}
			}
			if tc.down {
				_, err := p.DownTo(t.Context(), versionSecurityStateBaseline)
				require.NoError(t, err, "roll the migration back")
			}
			tc.assert(t, db, seed, before)
		})
	}
}
