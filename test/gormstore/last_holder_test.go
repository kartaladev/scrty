package gormstore_test

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gormdb "gorm.io/gorm"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/store/gormstore"
	"github.com/kartaladev/scrty/test/internal/storefix"
)

// lastHolderAt is the store clock's time in every last-holder case, so the
// assignment-window rows can sit exactly on it.
var lastHolderAt = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// settingsRolesUpdate is the privilege every write case protects unless it
// says otherwise.
var settingsRolesUpdate = admin.ProtectedPrivilege{Group: "settings", Resource: "roles", Privilege: "update"}

// holderWorld seeds and reads the identity tables of one case's database
// with raw SQL, so a case can store what no store write produces (two
// primary grants, a blank role, a scope spelled "ALL").
type holderWorld struct {
	t      *testing.T
	db     *sql.DB
	gdb    *gormdb.DB
	users  map[string]string // username -> user id
	grants map[string]string // "username/role" -> grant id
	// clock is the store's clock, which a case may advance.
	clock *clockwork.FakeClock
}

func (w *holderWorld) exec(query string, args ...any) {
	w.t.Helper()
	_, err := w.db.ExecContext(w.t.Context(), query, args...)
	require.NoError(w.t, err)
}

// role stores a catalogue role.
func (w *holderWorld) role(name string, super bool) {
	w.t.Helper()
	w.exec(`INSERT INTO scrty_roles (id, name, super_role, created_at, updated_at)
VALUES (gen_random_uuid(), $1, $2, $3, $3)`, name, super, lastHolderAt)
}

// privilege stores one privilege row of role.
func (w *holderWorld) privilege(role, group, resource, privilege string, granted bool, scope string) {
	w.t.Helper()
	w.exec(`INSERT INTO scrty_resource_privileges (id, role_name, resource_group, resource, privilege, granted,
  scope, created_at, updated_at)
VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $7)`, role, group, resource, privilege, granted, scope,
		lastHolderAt)
}

// user stores a user, deleted when deleted is true.
func (w *holderWorld) user(name string, active, deleted bool) {
	w.t.Helper()
	var deletedAt any
	if deleted {
		deletedAt = lastHolderAt.Add(-time.Hour)
	}
	var uid string
	require.NoError(w.t, w.db.QueryRowContext(w.t.Context(), `INSERT INTO scrty_users (id, username, password, active,
  created_at, updated_at, deleted_at)
VALUES (gen_random_uuid(), $1, ''::bytea, $2, $3, $3, $4) RETURNING id::text`,
		name, active, lastHolderAt, deletedAt).Scan(&uid))
	w.users[name] = uid
}

// grant stores a grant of role to user; a zero start or end is unbounded.
func (w *holderWorld) grant(user, role string, position int, primary, super bool, start, end time.Time) {
	w.t.Helper()
	var gid string
	require.NoError(w.t, w.db.QueryRowContext(w.t.Context(), `INSERT INTO scrty_assigned_roles (id, user_id,
  role_name, position, is_primary, super_role, start_date, valid_until, created_at, updated_at)
VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8, $8) RETURNING id::text`,
		w.users[user], role, position, primary, super, nullableTime(start), nullableTime(end),
		lastHolderAt).Scan(&gid))
	if _, seen := w.grants[user+"/"+role]; !seen {
		w.grants[user+"/"+role] = gid
	}
}

func nullableTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}

	return t
}

// holder stores user, active and live, whose only grant is a primary grant
// of role.
func (w *holderWorld) holder(user, role string) {
	w.t.Helper()
	w.user(user, true, false)
	w.grant(user, role, 0, true, false, time.Time{}, time.Time{})
}

// beginTx begins a caller's transaction at level, with ctx.
func (w *holderWorld) beginTx(ctx context.Context, level sql.IsolationLevel) *gormdb.DB {
	w.t.Helper()
	tx := w.gdb.WithContext(ctx).Begin(&sql.TxOptions{Isolation: level})
	require.NoError(w.t, tx.Error)

	return tx
}

func (w *holderWorld) ref(user string) identity.UserID { return identity.UserID(w.users[user]) }

// userVersion reads user's version. It fails the world's test, so it is for
// the test goroutine: read the version before starting a goroutine.
func (w *holderWorld) userVersion(ctx context.Context, user string) int64 {
	w.t.Helper()
	var v int64
	require.NoError(w.t, w.db.QueryRowContext(ctx,
		`SELECT version FROM scrty_users WHERE id = $1`, w.users[user]).Scan(&v))

	return v
}

// roleVersion reads role's version, on the test goroutine as userVersion.
func (w *holderWorld) roleVersion(ctx context.Context, role string) int64 {
	w.t.Helper()
	var v int64
	require.NoError(w.t, w.db.QueryRowContext(ctx,
		`SELECT version FROM scrty_roles WHERE name = $1`, role).Scan(&v))

	return v
}

// isActive reports whether user is active and not deleted.
func (w *holderWorld) isActive(user string) bool {
	w.t.Helper()
	var active bool
	require.NoError(w.t, w.db.QueryRowContext(w.t.Context(),
		`SELECT active AND deleted_at IS NULL FROM scrty_users WHERE id = $1`, w.users[user]).Scan(&active))

	return active
}

// grantRows is user's grants as "role:primary" in position order.
func (w *holderWorld) grantRows(user string) []string {
	w.t.Helper()
	rows, err := w.db.QueryContext(w.t.Context(), `SELECT role_name || ':' || is_primary::text
FROM scrty_assigned_roles WHERE user_id = $1 ORDER BY position, id`, w.users[user])
	require.NoError(w.t, err)
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		require.NoError(w.t, rows.Scan(&s))
		out = append(out, s)
	}
	require.NoError(w.t, rows.Err())

	return out
}

// privilegeRows is role's privileges as "group/resource/privilege:granted:scope".
func (w *holderWorld) privilegeRows(role string) []string {
	w.t.Helper()
	rows, err := w.db.QueryContext(w.t.Context(), `SELECT resource_group || '/' || resource || '/' || privilege
  || ':' || granted::text || ':' || scope
FROM scrty_resource_privileges WHERE role_name = $1 ORDER BY 1`, role)
	require.NoError(w.t, err)
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		require.NoError(w.t, rows.Scan(&s))
		out = append(out, s)
	}
	require.NoError(w.t, rows.Err())

	return out
}

// requireLastHolder asserts err is the last-holder refusal naming want and
// carrying no username.
func requireLastHolder(t *testing.T, err error, want string) {
	t.Helper()
	require.ErrorIs(t, err, admin.ErrLastHolder)
	assert.Contains(t, err.Error(), want)
	for _, name := range []string{"root", "ops"} {
		assert.NotContains(t, err.Error(), name)
	}
}

// holdProtection takes, from a transaction of its own, the advisory lock a
// judged write of p takes first. waiting reports whether a session of the
// database waits for it; release rolls the transaction back, and runs at the
// end of the case too.
func (w *holderWorld) holdProtection(ctx context.Context, p admin.ProtectedPrivilege) (waiting func() bool, release func()) {
	w.t.Helper()
	tx, err := w.db.BeginTx(ctx, nil)
	require.NoError(w.t, err)
	release = func() { _ = tx.Rollback() }
	w.t.Cleanup(release)
	_, err = tx.ExecContext(ctx, pgschema.LockProtectedPrivilege,
		pgschema.ProtectedKey(p.Group, p.Resource, p.Privilege))
	require.NoError(w.t, err)
	var pid int
	require.NoError(w.t, tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
	waiting = func() bool {
		var n int
		err := w.db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
WHERE datname = current_database() AND $1::int = ANY(pg_blocking_pids(pid))`, pid).Scan(&n)
		return err == nil && n > 0
	}

	return waiting, release
}

// TestIdentityStore_LastHolder pins the gorm identity store's
// last-holder protection: its configuration, who counts as a holder (as the
// default authorizer would judge them at the store clock's time), every
// judged write, and its behaviour inside a caller's transaction.
//
// The two tables differ in setup: construction needs no database, and every
// write case needs one of its own.
func TestIdentityStore_LastHolder(t *testing.T) {
	t.Parallel()

	t.Run("construction", func(t *testing.T) {
		t.Parallel()

		db := unreachableDB(t)

		type testCase struct {
			name   string
			build  func(opts ...gormstore.Option) (any, error)
			opts   []gormstore.Option
			assert func(t *testing.T, s any, err error)
		}

		identityStore := func(opts ...gormstore.Option) (any, error) {
			s, err := gormstore.NewIdentityStore(db, opts...)
			if s == nil {
				return nil, err
			}

			return s, err
		}
		refused := func(text string) func(t *testing.T, s any, err error) {
			return func(t *testing.T, s any, err error) {
				t.Helper()
				refusedConfig[any](text)(t, s, err)
			}
		}
		accepted := func(t *testing.T, s any, err error) {
			t.Helper()
			storefix.AcceptedConfig[any](t, s, err)
		}

		cases := []testCase{
			{
				name:   "an identity store honours it",
				build:  identityStore,
				opts:   []gormstore.Option{gormstore.WithProtectedPrivileges(settingsRolesUpdate)},
				assert: accepted,
			},
			{
				name:  "spellings equal under the ASCII fold collapse into one",
				build: identityStore,
				opts: []gormstore.Option{
					gormstore.WithProtectedPrivileges(settingsRolesUpdate,
						admin.ProtectedPrivilege{Group: " Settings\t", Resource: "ROLES", Privilege: "Update "}),
					gormstore.WithProtectedPrivileges(settingsRolesUpdate),
				},
				assert: accepted,
			},
			{
				name:   "a blank resource is refused",
				build:  identityStore,
				opts:   []gormstore.Option{gormstore.WithProtectedPrivileges(admin.ProtectedPrivilege{Group: "settings", Resource: " \t", Privilege: "update"})},
				assert: refused("a protected privilege has a blank group, resource or privilege"),
			},
			{
				name:   "a blank group is refused",
				build:  identityStore,
				opts:   []gormstore.Option{gormstore.WithProtectedPrivileges(admin.ProtectedPrivilege{Resource: "roles", Privilege: "update"})},
				assert: refused("a protected privilege has a blank group, resource or privilege"),
			},
			{
				name:   "a blank privilege is refused",
				build:  identityStore,
				opts:   []gormstore.Option{gormstore.WithProtectedPrivileges(admin.ProtectedPrivilege{Group: "settings", Resource: "roles"})},
				assert: refused("a protected privilege has a blank group, resource or privilege"),
			},
			{
				name:  "a name PostgreSQL text cannot hold is refused",
				build: identityStore,
				opts: []gormstore.Option{gormstore.WithProtectedPrivileges(
					admin.ProtectedPrivilege{Group: "settings", Resource: "roles", Privilege: "up\x00date"})},
				assert: refused("a protected privilege holds text that cannot be stored"),
			},
			{
				name:   "naming no privilege is refused",
				build:  identityStore,
				opts:   []gormstore.Option{gormstore.WithProtectedPrivileges()},
				assert: refused("WithProtectedPrivileges names no privilege"),
			},
			{
				name:   "a nil logger is refused",
				build:  identityStore,
				opts:   []gormstore.Option{gormstore.WithLogger(nil)},
				assert: refused("the logger is nil"),
			},
			{
				name: "the session store refuses it",
				build: func(opts ...gormstore.Option) (any, error) {
					s, err := gormstore.NewSessionStore(db, storefix.TestCipher(t), opts...)
					if s == nil {
						return nil, err
					}

					return s, err
				},
				opts:   []gormstore.Option{gormstore.WithProtectedPrivileges(settingsRolesUpdate)},
				assert: refused("WithProtectedPrivileges does not apply to this store"),
			},
			{
				name: "the session store refuses a logger",
				build: func(opts ...gormstore.Option) (any, error) {
					s, err := gormstore.NewSessionStore(db, storefix.TestCipher(t), opts...)
					if s == nil {
						return nil, err
					}

					return s, err
				},
				opts:   []gormstore.Option{gormstore.WithLogger(slog.Default())},
				assert: refused("WithLogger does not apply to this store"),
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				s, err := tc.build(tc.opts...)
				tc.assert(t, s, err)
			})
		}
	})

	t.Run("writes", func(t *testing.T) {
		t.Parallel()

		type testCase struct {
			name string
			// protect is the protected set; nil is settingsRolesUpdate, and
			// unprotected builds the store without the option.
			protect     []admin.ProtectedPrivilege
			unprotected bool
			// seed adds to the base world: role admin granting
			// settings/roles/update with scope all, role viewer granting
			// nothing, and root holding admin as primary and viewer after it.
			seed   func(w *holderWorld)
			act    func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error
			assert func(t *testing.T, w *holderWorld, err error, logged string)
		}

		deactivateRoot := func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
			_, _, err := s.SetActive(ctx, w.ref("root"), w.userVersion(ctx, "root"), false)
			return err
		}
		// holderCounts and holderDoesNotCount judge the extra user a row
		// seeds by deactivating root, the base world's only other holder.
		holderCounts := func(t *testing.T, w *holderWorld, err error, _ string) {
			require.NoError(t, err)
			assert.False(t, w.isActive("root"))
		}
		holderDoesNotCount := func(t *testing.T, w *holderWorld, err error, _ string) {
			requireLastHolder(t, err, "settings/roles/update")
			assert.True(t, w.isActive("root"))
		}
		var noWindow time.Time

		cases := []testCase{
			// Who counts as a holder.
			{
				name:   "the last holder deactivated is refused",
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name:        "with no protection the last holder is deactivated",
				unprotected: true,
				act:         deactivateRoot,
				assert:      holderCounts,
			},
			{
				name: "a super role counts",
				seed: func(w *holderWorld) {
					w.role("sys", true)
					w.user("ops", true, false)
					w.grant("ops", "sys", 0, true, true, noWindow, noWindow)
				},
				act:    deactivateRoot,
				assert: holderCounts,
			},
			{
				name: "scope all on another role counts",
				seed: func(w *holderWorld) {
					w.role("ops", false)
					w.privilege("ops", "settings", "roles", "update", true, "all")
					w.holder("ops", "ops")
				},
				act:    deactivateRoot,
				assert: holderCounts,
			},
			{
				name: "an empty scope counts",
				seed: func(w *holderWorld) {
					w.role("ops", false)
					w.privilege("ops", "settings", "roles", "update", true, "")
					w.holder("ops", "ops")
				},
				act:    deactivateRoot,
				assert: holderCounts,
			},
			{
				name: "scope own does not count",
				seed: func(w *holderWorld) {
					w.role("ops", false)
					w.privilege("ops", "settings", "roles", "update", true, "own")
					w.holder("ops", "ops")
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name: "scope ALL is not scope all",
				seed: func(w *holderWorld) {
					w.role("ops", false)
					w.privilege("ops", "settings", "roles", "update", true, "ALL")
					w.holder("ops", "ops")
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name: "a denied privilege does not count",
				seed: func(w *holderWorld) {
					w.role("ops", false)
					w.privilege("ops", "settings", "roles", "update", false, "all")
					w.holder("ops", "ops")
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name: "a non-primary grant does not count",
				seed: func(w *holderWorld) {
					w.user("ops", true, false)
					w.grant("ops", "viewer", 0, true, false, noWindow, noWindow)
					w.grant("ops", "admin", 1, false, false, noWindow, noWindow)
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name: "of two primary grants the first by position decides: not holding",
				seed: func(w *holderWorld) {
					w.user("ops", true, false)
					w.grant("ops", "admin", 1, true, false, noWindow, noWindow)
					w.grant("ops", "viewer", 0, true, false, noWindow, noWindow)
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name: "of two primary grants the first by position decides: holding",
				seed: func(w *holderWorld) {
					w.user("ops", true, false)
					w.grant("ops", "viewer", 1, true, false, noWindow, noWindow)
					w.grant("ops", "admin", 0, true, false, noWindow, noWindow)
				},
				act:    deactivateRoot,
				assert: holderCounts,
			},
			{
				name: "a blank super role does not count",
				seed: func(w *holderWorld) {
					w.user("ops", true, false)
					w.grant("ops", " \t", 0, true, true, noWindow, noWindow)
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name: "a blank first primary is not passed over for a later one",
				seed: func(w *holderWorld) {
					w.user("ops", true, false)
					w.grant("ops", "\u00a0", 0, true, true, noWindow, noWindow)
					w.grant("ops", "admin", 1, true, false, noWindow, noWindow)
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name: "a grant ending exactly at the change does not count",
				seed: func(w *holderWorld) {
					w.user("ops", true, false)
					w.grant("ops", "admin", 0, true, false, noWindow, lastHolderAt)
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name: "a grant starting exactly at the change counts",
				seed: func(w *holderWorld) {
					w.user("ops", true, false)
					w.grant("ops", "admin", 0, true, false, lastHolderAt, noWindow)
				},
				act:    deactivateRoot,
				assert: holderCounts,
			},
			{
				name: "a grant starting after the change does not count",
				seed: func(w *holderWorld) {
					w.user("ops", true, false)
					w.grant("ops", "admin", 0, true, false, lastHolderAt.Add(time.Microsecond), noWindow)
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name: "an inactive user does not count",
				seed: func(w *holderWorld) {
					w.user("ops", false, false)
					w.grant("ops", "admin", 0, true, false, noWindow, noWindow)
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name: "a deleted user does not count",
				seed: func(w *holderWorld) {
					w.user("ops", true, true)
					w.grant("ops", "admin", 0, true, false, noWindow, noWindow)
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name: "names stored with ASCII whitespace and case count",
				seed: func(w *holderWorld) {
					w.role("ops", false)
					w.privilege("ops", " Settings", "ROLES\n", "Update\t", true, "all")
					w.holder("ops", "ops")
				},
				act:    deactivateRoot,
				assert: holderCounts,
			},
			{
				name: "a non-ASCII look-alike does not count",
				seed: func(w *holderWorld) {
					w.role("ops", false)
					w.privilege("ops", "settings", "roles", "\uff35pdate", true, "all")
					w.holder("ops", "ops")
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name: "the role name is compared exactly",
				seed: func(w *holderWorld) {
					w.user("ops", true, false)
					w.grant("ops", "Admin", 0, true, false, noWindow, noWindow)
				},
				act:    deactivateRoot,
				assert: holderDoesNotCount,
			},
			{
				name:    "the protected privilege is folded as the authorizer folds",
				protect: []admin.ProtectedPrivilege{{Group: " SETTINGS", Resource: "Roles", Privilege: "update\t"}},
				act:     deactivateRoot,
				assert:  holderDoesNotCount,
			},

			// Every judged write.
			{
				name: "grant replacement without the privilege is refused and changes nothing",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					_, err := s.ReplaceGrants(ctx, "admin", w.roleVersion(ctx, "admin"), []admin.ResourceGrants{
						{Group: "settings", Resource: "roles"},
					})
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/roles/update")
					assert.Equal(t, int64(1), w.roleVersion(t.Context(), "admin"))
					assert.Equal(t, []string{"settings/roles/update:true:all"}, w.privilegeRows("admin"))
				},
			},
			{
				name: "grant replacement downgrading the scope to own is refused",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					_, err := s.ReplaceGrants(ctx, "admin", w.roleVersion(ctx, "admin"), []admin.ResourceGrants{
						{Group: "settings", Resource: "roles", Grants: []admin.Grant{
							{Privilege: "update", Granted: true, Scope: identity.ScopeOwn},
						}},
					})
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/roles/update")
					assert.Equal(t, []string{"settings/roles/update:true:all"}, w.privilegeRows("admin"))
				},
			},
			{
				name: "grant replacement re-sending the same grants succeeds",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					_, err := s.ReplaceGrants(ctx, "admin", w.roleVersion(ctx, "admin"), []admin.ResourceGrants{
						{Group: "settings", Resource: "roles", Grants: []admin.Grant{
							{Privilege: "update", Granted: true, Scope: identity.ScopeAll},
						}},
					})
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					require.NoError(t, err)
					assert.Equal(t, int64(2), w.roleVersion(t.Context(), "admin"))
				},
			},
			{
				name: "clearing the super flag of the last holder's role is refused",
				seed: func(w *holderWorld) {
					w.role("sys", true)
					w.holder("ops", "sys")
					w.exec(`UPDATE scrty_assigned_roles SET super_role = true WHERE role_name = 'sys'`)
					// Root no longer holds: ops, through the super role, is
					// the only holder.
					w.exec(`DELETE FROM scrty_resource_privileges WHERE role_name = 'admin'`)
				},
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					no := false
					_, err := s.UpdateRole(ctx, "sys", w.roleVersion(ctx, "sys"), admin.RoleChange{SuperRole: &no})
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/roles/update")
					assert.Equal(t, int64(1), w.roleVersion(t.Context(), "sys"))
				},
			},
			{
				name: "a role update that leaves the super flag is not judged",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					name := "Administrators"
					_, err := s.UpdateRole(ctx, "admin", w.roleVersion(ctx, "admin"), admin.RoleChange{DisplayName: &name})
					return err
				},
				assert: func(t *testing.T, _ *holderWorld, err error, _ string) {
					require.NoError(t, err)
				},
			},
			{
				name: "forced deletion of the last holder's role is refused",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					return s.DeleteRole(ctx, "admin", w.roleVersion(ctx, "admin"), true)
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/roles/update")
					assert.Equal(t, []string{"admin:true", "viewer:false"}, w.grantRows("root"))
				},
			},
			{
				name: "removing the last holder's grant is refused",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					_, err := s.RemoveAssignment(ctx, w.ref("root"), w.userVersion(ctx, "root"), w.grants["root/admin"])
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/roles/update")
					assert.Equal(t, []string{"admin:true", "viewer:false"}, w.grantRows("root"))
				},
			},
			{
				name: "removing a grant that holds nothing succeeds",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					_, err := s.RemoveAssignment(ctx, w.ref("root"), w.userVersion(ctx, "root"), w.grants["root/viewer"])
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					require.NoError(t, err)
					assert.Equal(t, []string{"admin:true"}, w.grantRows("root"))
				},
			},
			{
				name: "marking another grant primary is refused",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					_, err := s.SetPrimary(ctx, w.ref("root"), w.userVersion(ctx, "root"), w.grants["root/viewer"])
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/roles/update")
					assert.Equal(t, []string{"admin:true", "viewer:false"}, w.grantRows("root"))
				},
			},
			{
				name: "adding a primary grant that holds nothing is refused",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					_, err := s.AddAssignment(ctx, w.ref("root"), w.userVersion(ctx, "root"),
						admin.Assignment{Role: "viewer", Primary: true})
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/roles/update")
					assert.Equal(t, []string{"admin:true", "viewer:false"}, w.grantRows("root"))
				},
			},
			{
				name: "adding a non-primary grant succeeds",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					_, err := s.AddAssignment(ctx, w.ref("root"), w.userVersion(ctx, "root"),
						admin.Assignment{Role: "viewer"})
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					require.NoError(t, err)
					assert.Equal(t, []string{"admin:true", "viewer:false", "viewer:false"}, w.grantRows("root"))
				},
			},
			{
				name: "deleting the last holder is refused",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					return s.DeleteUser(ctx, w.ref("root"), w.userVersion(ctx, "root"))
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/roles/update")
					assert.True(t, w.isActive("root"))
				},
			},
			{
				name: "deleting an already inactive last holder succeeds",
				seed: func(w *holderWorld) {
					w.exec(`UPDATE scrty_users SET active = false WHERE username = 'root'`)
				},
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					return s.DeleteUser(ctx, w.ref("root"), w.userVersion(ctx, "root"))
				},
				assert: func(t *testing.T, _ *holderWorld, err error, _ string) {
					require.NoError(t, err)
				},
			},
			{
				name: "reactivating a user is not judged",
				seed: func(w *holderWorld) {
					w.user("ops", false, false)
				},
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					_, _, err := s.SetActive(ctx, w.ref("ops"), w.userVersion(ctx, "ops"), true)
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					require.NoError(t, err)
					assert.True(t, w.isActive("ops"))
				},
			},
			{
				name: "an import writing the last holder inactive is refused",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					_, err := s.ImportUser(ctx, admin.ImportedUser{
						ID: w.ref("root"), Username: "root", Active: false, Roles: []string{"admin", "viewer"},
					}, admin.UsernameRelease{})
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/roles/update")
					assert.True(t, w.isActive("root"))
					assert.Equal(t, int64(1), w.userVersion(t.Context(), "root"))
				},
			},
			{
				name: "an identity-port update naming roles without the holding one is refused",
				act: func(ctx context.Context, s *gormstore.IdentityStore, _ *holderWorld) error {
					_, err := s.Update(ctx, "root", identity.WithUserRoles("viewer"))
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/roles/update")
					assert.Equal(t, []string{"admin:true", "viewer:false"}, w.grantRows("root"))
				},
			},
			{
				name: "an identity-port update keeping the holding role first succeeds",
				act: func(ctx context.Context, s *gormstore.IdentityStore, _ *holderWorld) error {
					_, err := s.Update(ctx, "root", identity.WithUserRoles("admin"))
					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					require.NoError(t, err)
					assert.Equal(t, []string{"admin:true"}, w.grantRows("root"))
				},
			},
			{
				name: "another holder remaining lets the deactivation through",
				seed: func(w *holderWorld) { w.holder("ops", "admin") },
				act:  deactivateRoot,
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					require.NoError(t, err)
					assert.False(t, w.isActive("root"))
				},
			},
			{
				name:    "the second of two protected privileges is named",
				protect: []admin.ProtectedPrivilege{settingsRolesUpdate, {Group: "settings", Resource: "users", Privilege: "read"}},
				seed: func(w *holderWorld) {
					w.privilege("admin", "settings", "users", "read", true, "all")
					w.role("ops", false)
					w.privilege("ops", "settings", "roles", "update", true, "all")
					w.holder("ops", "ops")
				},
				act: deactivateRoot,
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/users/read")
					assert.NotContains(t, err.Error(), "settings/roles/update")
					assert.True(t, w.isActive("root"))
				},
			},
			{
				name:    "a change to an unprotected privilege's last holder succeeds",
				protect: []admin.ProtectedPrivilege{{Group: "settings", Resource: "users", Privilege: "read"}},
				seed: func(w *holderWorld) {
					w.role("ops", false)
					w.privilege("ops", "settings", "users", "read", true, "all")
					w.holder("ops", "ops")
				},
				act:    deactivateRoot,
				assert: holderCounts,
			},
			{
				name: "with no holder before the change nothing is blocked and the privilege is logged",
				seed: func(w *holderWorld) {
					// Root's grant ended before the store clock's time.
					w.exec(`UPDATE scrty_assigned_roles SET valid_until = $1 WHERE id = $2`,
						lastHolderAt.Add(-time.Hour), w.grants["root/admin"])
				},
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					_, err := s.RemoveAssignment(ctx, w.ref("root"), w.userVersion(ctx, "root"), w.grants["root/viewer"])
					if err != nil {
						return err
					}
					// A second judged write logs nothing more: the line is
					// sampled once per privilege.
					_, _, err = s.SetActive(ctx, w.ref("root"), w.userVersion(ctx, "root"), false)
					return err
				},
				assert: func(t *testing.T, _ *holderWorld, err error, logged string) {
					require.NoError(t, err)
					assert.Equal(t, 1, bytes.Count([]byte(logged), []byte("last-holder: protected privilege has no holder")),
						logged)
					assert.Contains(t, logged, "settings/roles/update")
					assert.NotContains(t, logged, "root")
				},
			},

			{
				name: "a write waiting on the protection is judged at the time it holds the lock",
				seed: func(w *holderWorld) {
					// Root holds until an hour after the store clock's time;
					// ops holds from then on.
					w.exec(`UPDATE scrty_assigned_roles SET valid_until = $1 WHERE id = $2`,
						lastHolderAt.Add(time.Hour), w.grants["root/admin"])
					w.user("ops", true, false)
					w.grant("ops", "admin", 0, true, false, lastHolderAt.Add(time.Hour), noWindow)
				},
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					waiting, release := w.holdProtection(ctx, settingsRolesUpdate)
					v := w.userVersion(ctx, "ops")
					done := make(chan error, 1)
					go func() {
						_, _, err := s.SetActive(ctx, w.ref("ops"), v, false)
						done <- err
					}()
					require.Eventually(w.t, waiting, 10*time.Second, 10*time.Millisecond,
						"the judged write must wait for the protection")
					// Root's grant ends while the write waits: once it holds
					// the lock, ops is the last holder.
					w.clock.Advance(2 * time.Hour)
					release()

					return <-done
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/roles/update")
					assert.True(t, w.isActive("ops"), "a refused change must change nothing")
				},
			},
			{
				name: "a privilege that regains a holder and loses it again is logged again",
				seed: func(w *holderWorld) {
					// Root holds only between one and two hours after the
					// store clock's time.
					w.exec(`UPDATE scrty_assigned_roles SET start_date = $1, valid_until = $2 WHERE id = $3`,
						lastHolderAt.Add(time.Hour), lastHolderAt.Add(2*time.Hour), w.grants["root/admin"])
				},
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					// Every replacement re-sends admin's grants: a judged
					// write that changes no holder.
					grants := []admin.ResourceGrants{{
						Group: "settings", Resource: "roles",
						Grants: []admin.Grant{{Privilege: "update", Granted: true, Scope: identity.ScopeAll}},
					}}
					for range 3 {
						if _, err := s.ReplaceGrants(ctx, "admin", w.roleVersion(ctx, "admin"), grants); err != nil {
							return err
						}
						w.clock.Advance(time.Hour)
					}

					return nil
				},
				assert: func(t *testing.T, _ *holderWorld, err error, logged string) {
					require.NoError(t, err)
					// No holder, then root, then no holder again: the second
					// loss is logged too.
					assert.Equal(t, 2, bytes.Count([]byte(logged), []byte("last-holder: protected privilege has no holder")),
						logged)
				},
			},

			// Caller's transactions.
			{
				name: "a judged write in a caller's repeatable-read transaction is refused",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					tx := w.beginTx(ctx, sql.LevelRepeatableRead)
					defer tx.Rollback()

					_, _, err := s.SetActive(gormstore.WithTx(ctx, tx), w.ref("root"), w.userVersion(ctx, "root"), false)

					// The refusal leaves the caller's transaction usable.
					require.NoError(w.t, tx.Exec("SELECT 1").Error)

					return err
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					require.ErrorIs(t, err, gormstore.ErrIsolationTooStrong)
					assert.True(t, w.isActive("root"))
				},
			},
			{
				name: "an unjudged write joins a caller's repeatable-read transaction",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					tx := w.beginTx(ctx, sql.LevelRepeatableRead)
					defer tx.Rollback()

					_, _, err := s.SetActive(gormstore.WithTx(ctx, tx), w.ref("root"), w.userVersion(ctx, "root"), true)
					if err != nil {
						return err
					}

					return tx.Commit().Error
				},
				assert: func(t *testing.T, _ *holderWorld, err error, _ string) {
					require.NoError(t, err)
				},
			},
			{
				name: "a judged write in a caller's read-committed transaction after other statements is judged",
				act: func(ctx context.Context, s *gormstore.IdentityStore, w *holderWorld) error {
					tx := w.beginTx(ctx, sql.LevelReadCommitted)
					defer tx.Rollback()

					require.NoError(w.t, tx.Exec(`UPDATE scrty_users SET name = 'renamed' WHERE id = ?`, w.users["root"]).Error)

					tctx := gormstore.WithTx(ctx, tx)
					_, refused := s.RemoveAssignment(tctx, w.ref("root"), w.userVersion(ctx, "root"), w.grants["root/admin"])

					// The caller's transaction is usable, and its own write
					// commits with it.
					require.NoError(w.t, tx.Commit().Error)

					return refused
				},
				assert: func(t *testing.T, w *holderWorld, err error, _ string) {
					requireLastHolder(t, err, "settings/roles/update")
					assert.Equal(t, []string{"admin:true", "viewer:false"}, w.grantRows("root"))
					var name string
					require.NoError(t, w.db.QueryRowContext(t.Context(),
						`SELECT name FROM scrty_users WHERE id = $1`, w.users["root"]).Scan(&name))
					assert.Equal(t, "renamed", name)
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				conn := migratedIdentityDB(t)
				w := &holderWorld{t: t, db: conn.conn.DB, gdb: conn.db, users: map[string]string{}, grants: map[string]string{}}
				w.role("admin", false)
				w.privilege("admin", "settings", "roles", "update", true, "all")
				w.role("viewer", false)
				w.user("root", true, false)
				w.grant("root", "admin", 0, true, false, noWindow, noWindow)
				w.grant("root", "viewer", 1, false, false, noWindow, noWindow)
				if tc.seed != nil {
					tc.seed(w)
				}

				w.clock = clockwork.NewFakeClockAt(lastHolderAt)
				var logs bytes.Buffer
				opts := []gormstore.Option{
					gormstore.WithClock(w.clock),
					gormstore.WithLogger(slog.New(slog.NewTextHandler(&logs, nil))),
				}
				if !tc.unprotected {
					protect := tc.protect
					if protect == nil {
						protect = []admin.ProtectedPrivilege{settingsRolesUpdate}
					}
					opts = append(opts, gormstore.WithProtectedPrivileges(protect...))
				}
				s := newIdentityStore(t, conn.db, opts...)

				err := tc.act(t.Context(), s, w)
				tc.assert(t, w, err, logs.String())
			})
		}
	})
}
