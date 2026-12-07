package sqlstore_test

import (
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/pgschema"
)

// TestGuardStatements pins, against a real PostgreSQL, the two statements the
// write guards judge with: the actor's role flag (ActorRoleSuper, in both
// lock modes) and the super-holder check (SuperHoldersExist). Its rows seed
// the identity tables with raw SQL, so a row can store what no store write
// produces (a blank role name, a role whose name differs from another's only
// in case).
//
// The rows share one database and run one after another, each starting from
// emptied tables.
func TestGuardStatements(t *testing.T) {
	conn := migratedIdentityDB(t)

	var noWindow time.Time
	at := lastHolderAt

	// roleResult is what ActorRoleSuper returned: found is false when it
	// returned no row.
	type roleResult struct{ found, super bool }
	type outcome struct {
		role    roleResult
		holders bool
	}

	// roleProbe runs ActorRoleSuper for name in both lock modes, inside a
	// transaction, and requires the modes to agree.
	roleProbe := func(name string) func(t *testing.T, db *sql.DB) outcome {
		return func(t *testing.T, db *sql.DB) outcome {
			t.Helper()

			var first *roleResult
			for _, mode := range []pgschema.LockMode{pgschema.LockShare, pgschema.LockUpdate} {
				tx, err := db.BeginTx(t.Context(), nil)
				require.NoError(t, err)
				var super bool
				err = tx.QueryRowContext(t.Context(), pgschema.ActorRoleSuper(mode), name).Scan(&super)
				got := roleResult{found: err == nil, super: super}
				if err != nil {
					require.ErrorIs(t, err, sql.ErrNoRows)
				}
				require.NoError(t, tx.Rollback())

				if first == nil {
					first = &got
				}
				require.Equal(t, *first, got, "lock modes disagree")
			}

			return outcome{role: *first}
		}
	}
	holdersProbe := func(at time.Time) func(t *testing.T, db *sql.DB) outcome {
		return func(t *testing.T, db *sql.DB) outcome {
			t.Helper()

			var exists bool
			require.NoError(t, db.QueryRowContext(t.Context(), pgschema.SuperHoldersExist(), at).Scan(&exists))

			return outcome{holders: exists}
		}
	}

	type testCase struct {
		name   string
		seed   func(w *holderWorld)
		probe  func(t *testing.T, db *sql.DB) outcome
		assert func(t *testing.T, got outcome)
	}

	isSuper := func(t *testing.T, got outcome) {
		t.Helper()
		assert.Equal(t, roleResult{found: true, super: true}, got.role)
	}
	notSuper := func(t *testing.T, got outcome) {
		t.Helper()
		assert.Equal(t, roleResult{found: true, super: false}, got.role)
	}
	noRow := func(t *testing.T, got outcome) {
		t.Helper()
		assert.Equal(t, roleResult{}, got.role, "a name that is not stored must return no row")
	}
	held := func(t *testing.T, got outcome) {
		t.Helper()
		assert.True(t, got.holders, "a super-role holder exists")
	}
	unheld := func(t *testing.T, got outcome) {
		t.Helper()
		assert.False(t, got.holders, "no super-role holder exists")
	}

	// oneRole seeds the super role "ops" and the plain role "viewer".
	oneRole := func(w *holderWorld) {
		w.role("ops", true)
		w.role("viewer", false)
	}
	// holderOf seeds a user whose only grant is of role, with the given
	// primary flag, assignment-copy super flag and window.
	holderOf := func(role string, super bool, start, end time.Time) func(w *holderWorld) {
		return func(w *holderWorld) {
			oneRole(w)
			if role != "ops" && role != "viewer" {
				w.role(role, true)
			}
			w.user("root", true, false)
			w.grant("root", role, 0, true, super, start, end)
		}
	}

	cases := []testCase{
		{
			name:   "a super role is super",
			seed:   oneRole,
			probe:  roleProbe("ops"),
			assert: isSuper,
		},
		{
			name:   "a role without the flag is not super",
			seed:   oneRole,
			probe:  roleProbe("viewer"),
			assert: notSuper,
		},
		{
			name:   "an unknown role returns no row",
			seed:   oneRole,
			probe:  roleProbe("ghost"),
			assert: noRow,
		},
		{
			name:   "an empty name returns no row",
			seed:   oneRole,
			probe:  roleProbe(""),
			assert: noRow,
		},
		{
			name:   "a letter-case variant does not match the super role",
			seed:   oneRole,
			probe:  roleProbe("OPS"),
			assert: noRow,
		},
		{
			name:   "surrounding whitespace does not match the super role",
			seed:   oneRole,
			probe:  roleProbe(" ops "),
			assert: noRow,
		},
		{
			name:   "a non-ASCII look-alike does not match the super role",
			seed:   oneRole,
			probe:  roleProbe("оps"), // Cyrillic o
			assert: noRow,
		},
		{
			name: "a case variant stored beside the super role is judged by its own flag",
			seed: func(w *holderWorld) {
				oneRole(w)
				w.role("OPS", false)
			},
			probe:  roleProbe("OPS"),
			assert: notSuper,
		},
		{
			name: "the super role beside its case variant is still super",
			seed: func(w *holderWorld) {
				oneRole(w)
				w.role("OPS", false)
			},
			probe:  roleProbe("ops"),
			assert: isSuper,
		},
		{
			name:   "a primary super grant is a holder",
			seed:   holderOf("ops", true, noWindow, noWindow),
			probe:  holdersProbe(at),
			assert: held,
		},
		{
			name: "a super role held only as a non-primary grant is not a holder",
			seed: func(w *holderWorld) {
				oneRole(w)
				w.user("root", true, false)
				w.grant("root", "viewer", 0, true, false, noWindow, noWindow)
				w.grant("root", "ops", 1, false, true, noWindow, noWindow)
			},
			probe:  holdersProbe(at),
			assert: unheld,
		},
		{
			name: "a later primary super grant does not replace the first primary grant",
			seed: func(w *holderWorld) {
				oneRole(w)
				w.user("root", true, false)
				w.grant("root", "viewer", 0, true, false, noWindow, noWindow)
				w.grant("root", "ops", 1, true, true, noWindow, noWindow)
			},
			probe:  holdersProbe(at),
			assert: unheld,
		},
		{
			name: "an expired first primary grant gives way to the next primary grant in force",
			seed: func(w *holderWorld) {
				oneRole(w)
				w.user("root", true, false)
				w.grant("root", "viewer", 0, true, false, noWindow, at.Add(-time.Minute))
				w.grant("root", "ops", 1, true, true, noWindow, noWindow)
			},
			probe:  holdersProbe(at),
			assert: held,
		},
		{
			name:   "a grant that starts after the time is not in force",
			seed:   holderOf("ops", true, at.Add(time.Second), noWindow),
			probe:  holdersProbe(at),
			assert: unheld,
		},
		{
			name:   "a grant that starts exactly at the time is in force",
			seed:   holderOf("ops", true, at, noWindow),
			probe:  holdersProbe(at),
			assert: held,
		},
		{
			name:   "an expired grant is not in force",
			seed:   holderOf("ops", true, noWindow, at.Add(-time.Second)),
			probe:  holdersProbe(at),
			assert: unheld,
		},
		{
			name:   "a grant that expires exactly at the time is no longer in force",
			seed:   holderOf("ops", true, noWindow, at),
			probe:  holdersProbe(at),
			assert: unheld,
		},
		{
			name:   "a grant whose own super flag is unset does not count, whatever its role says",
			seed:   holderOf("ops", false, noWindow, noWindow),
			probe:  holdersProbe(at),
			assert: unheld,
		},
		{
			name: "an inactive user is not a holder",
			seed: func(w *holderWorld) {
				w.role("ops", true)
				w.user("root", false, false)
				w.grant("root", "ops", 0, true, true, noWindow, noWindow)
			},
			probe:  holdersProbe(at),
			assert: unheld,
		},
		{
			name: "a deleted user is not a holder",
			seed: func(w *holderWorld) {
				w.role("ops", true)
				w.user("root", true, true)
				w.grant("root", "ops", 0, true, true, noWindow, noWindow)
			},
			probe:  holdersProbe(at),
			assert: unheld,
		},
		{
			name:   "a blank role name is not a holder, even with the super flag",
			seed:   holderOf(" \t", true, noWindow, noWindow),
			probe:  holdersProbe(at),
			assert: unheld,
		},
		{
			name:   "a role name of only Unicode whitespace is blank",
			seed:   holderOf("　 ", true, noWindow, noWindow),
			probe:  holdersProbe(at),
			assert: unheld,
		},
		{
			name:   "no grant at all means no holder",
			seed:   oneRole,
			probe:  holdersProbe(at),
			assert: unheld,
		},
		{
			name: "one holder among several non-holders is enough",
			seed: func(w *holderWorld) {
				oneRole(w)
				w.user("viewer1", true, false)
				w.grant("viewer1", "viewer", 0, true, false, noWindow, noWindow)
				w.user("gone", true, true)
				w.grant("gone", "ops", 0, true, true, noWindow, noWindow)
				w.user("root", true, false)
				w.grant("root", "ops", 0, true, true, noWindow, noWindow)
			},
			probe:  holdersProbe(at),
			assert: held,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := conn.DB.ExecContext(t.Context(),
				`TRUNCATE scrty_assigned_roles, scrty_resource_privileges, scrty_users, scrty_roles CASCADE`)
			require.NoError(t, err)

			w := &holderWorld{t: t, db: conn.DB, users: map[string]string{}, grants: map[string]string{}}
			tc.seed(w)

			tc.assert(t, tc.probe(t, conn.DB))
		})
	}
}
