package test

import (
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/store/migrate"
)

// versionHandoffBindingAttemptRetention is the migration that adds the handoff
// binding columns and the login-attempt retention columns.
const versionHandoffBindingAttemptRetention int64 = 20261210000000

// retentionTables are the tables the migration changes.
var retentionTables = []string{"scrty_oidc_handoffs", "scrty_login_attempts", "scrty_login_failure_streaks"}

// TestSecurityStateMigration_HandoffBindingAttemptRetention pins that the
// migration applies to a populated database, leaves every existing attempt and
// streak with a retention equal to its time plus the longest default window and
// every existing handoff unbound, and that rolling it back removes exactly what
// it added.
func TestSecurityStateMigration_HandoffBindingAttemptRetention(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		run  func(t *testing.T, db *sql.DB, up func(), down func())
	}

	const day = 24 * time.Hour
	cols := func(t *testing.T, db *sql.DB) []string {
		t.Helper()
		return queryStrings(t, db, `SELECT table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable
			FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = ANY(string_to_array($1, ','))
			ORDER BY 1`, joinComma(retentionTables))
	}

	cases := []testCase{
		{
			name: "populated database back-fills retention and leaves handoffs unbound",
			run: func(t *testing.T, db *sql.DB, up, _ func()) {
				ctx := t.Context()
				at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
				for i := range 3 {
					_, err := db.ExecContext(ctx, `INSERT INTO scrty_login_attempts (id, username, attempted_at)
						VALUES (gen_random_uuid(), $1, $2)`, "name:user", at.Add(time.Duration(i)*time.Minute))
					require.NoError(t, err)
				}
				newest := at.Add(5 * time.Minute)
				_, err := db.ExecContext(ctx, `INSERT INTO scrty_login_failure_streaks (id, username, failures, newest_failure_at)
					VALUES (gen_random_uuid(), 'name:user', 3, $1)`, newest)
				require.NoError(t, err)
				_, err = db.ExecContext(ctx, `INSERT INTO scrty_oidc_handoffs (id, token_id, secret_hash, user_id, expires_at, created_at)
					VALUES (gen_random_uuid(), 'tok', '\x01', 'u-1', now() + interval '1 minute', now())`)
				require.NoError(t, err)

				up()

				assert.Equal(t, 3, queryCount(t, db, `SELECT count(*) FROM scrty_login_attempts`), "rows are kept")
				assert.Equal(t, 0, queryCount(t, db, `SELECT count(*) FROM scrty_login_attempts
					WHERE retain_until IS NULL OR retain_until <> attempted_at + interval '24 hours'`),
					"every attempt reads attempted_at + 24h")
				var retain time.Time
				require.NoError(t, db.QueryRowContext(ctx,
					`SELECT retain_until FROM scrty_login_failure_streaks`).Scan(&retain))
				assert.True(t, retain.Equal(newest.Add(day)), "streak retention is newest failure + 24h, got %s", retain)
				assert.Equal(t, 1, queryCount(t, db, `SELECT count(*) FROM scrty_oidc_handoffs
					WHERE binding_kind IS NULL AND binding_digest IS NULL`), "the old handoff is unbound")
				assert.Equal(t, []string{"scrty_login_attempts_retain_until_idx"}, queryStrings(t, db,
					`SELECT indexname FROM pg_indexes WHERE schemaname = current_schema()
					   AND indexname = 'scrty_login_attempts_retain_until_idx'`))
			},
		},
		{
			name: "retain_until has no default and refuses NULL",
			run: func(t *testing.T, db *sql.DB, up, _ func()) {
				up()
				assert.Equal(t, []string{"retain_until timestamp with time zone NO "}, queryStrings(t, db,
					`SELECT column_name || ' ' || data_type || ' ' || is_nullable || ' ' || coalesce(column_default, '')
					   FROM information_schema.columns
					  WHERE table_schema = current_schema() AND table_name = 'scrty_login_attempts' AND column_name = 'retain_until'`))
				_, err := db.ExecContext(t.Context(), `INSERT INTO scrty_login_attempts (id, username, attempted_at)
					VALUES (gen_random_uuid(), 'name:x', now())`)
				require.Error(t, err, "a writer that omits retain_until is refused")
			},
		},
		{
			name: "rollback drops exactly the added columns and the index",
			run: func(t *testing.T, db *sql.DB, up, down func()) {
				before := cols(t, db)
				up()
				assert.NotEqual(t, before, cols(t, db), "the migration changed the columns")
				down()
				assert.Equal(t, before, cols(t, db), "the columns equal the baseline's set")
				assert.False(t, regclassExists(t, db, "scrty_login_attempts_retain_until_idx"), "the index is gone")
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

			up := func() {
				t.Helper()
				_, err := p.UpTo(t.Context(), versionHandoffBindingAttemptRetention)
				require.NoError(t, err, "apply the migration")
			}
			down := func() {
				t.Helper()
				_, err := p.DownTo(t.Context(), versionSecurityStateBaseline)
				require.NoError(t, err, "roll the migration back")
			}
			tc.run(t, db, up, down)
		})
	}
}

func joinComma(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ","
		}
		out += v
	}
	return out
}
