package pgxstore_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/store/pgxstore"
	admintest "github.com/kartaladev/scrty/test/admin"
	"github.com/kartaladev/scrty/test/internal/adminfix"
	"github.com/kartaladev/scrty/test/internal/idgenmock"
	"github.com/kartaladev/scrty/test/internal/storefix"
)

// adminReasons is every administration reason; a storage failure matches
// none of them.
var adminReasons = []error{
	admin.ErrNotFound, admin.ErrAlreadyExists, admin.ErrStillAssigned, admin.ErrStaleUpdate,
	admin.ErrInvalidInput, admin.ErrNoActor, admin.ErrLastHolder, admin.ErrEscalation,
}

// guardWrite is one write of the administration ports, made with arguments
// that a super actor's call would carry out. prepare reads whatever the call
// needs from the database (versions, fresh identifiers) on the calling
// goroutine, the test's, and returns the write itself, which touches no test
// state and so may run on another goroutine.
type guardWrite struct {
	name    string
	prepare func(w *guardWorld) func(ctx context.Context) error
}

// run makes the write as ctx's actor, preparing it first.
func (g guardWrite) run(ctx context.Context, w *guardWorld) error {
	return g.prepare(w)(ctx)
}

// guardWriteNamed returns the write named name of guardWrites, failing the
// case when there is none.
func guardWriteNamed(t *testing.T, name string) guardWrite {
	t.Helper()

	for _, g := range guardWrites() {
		if g.name == name {
			return g
		}
	}
	require.FailNowf(t, "no such guard write", "guardWrites has no write named %q", name)

	return guardWrite{}
}

func ptr[T any](v T) *T { return &v }

// guardWrites lists every write method of the administration store ports
// (UserStore, ImportStore, RoleStore, GrantStore, AssignmentStore,
// GroupStore, OrganizationStore) but PurgeUsernameReservations.
func guardWrites() []guardWrite {
	return []guardWrite{
		{"CreateUser", func(w *guardWorld) func(context.Context) error {
			nu := admin.NewUser{ID: identity.UserID(freshID(w.t)), Username: "newbie"}
			return func(ctx context.Context) error {
				_, err := w.store.CreateUser(ctx, nu)
				return err
			}
		}},
		{"UpdateUser", func(w *guardWorld) func(context.Context) error {
			v := w.userVersion(w.t.Context(), "carol")
			return func(ctx context.Context) error {
				_, _, err := w.store.UpdateUser(ctx, w.ref("carol"), v,
					admin.UserChange{Name: ptr("Carol C")}, admin.UsernameRelease{})
				return err
			}
		}},
		{"SetActive", func(w *guardWorld) func(context.Context) error {
			v := w.userVersion(w.t.Context(), "carol")
			return func(ctx context.Context) error {
				_, _, err := w.store.SetActive(ctx, w.ref("carol"), v, false)
				return err
			}
		}},
		{"DeleteUser", func(w *guardWorld) func(context.Context) error {
			v := w.userVersion(w.t.Context(), "carol")
			return func(ctx context.Context) error { return w.store.DeleteUser(ctx, w.ref("carol"), v) }
		}},
		{"SetPassword", func(w *guardWorld) func(context.Context) error {
			v := w.userVersion(w.t.Context(), "carol")
			return func(ctx context.Context) error {
				_, err := w.store.SetPassword(ctx, w.ref("carol"), v, []byte("hash"), lastHolderAt)
				return err
			}
		}},
		{"ImportUser", func(w *guardWorld) func(context.Context) error {
			return func(ctx context.Context) error {
				_, err := w.store.ImportUser(ctx, admin.ImportedUser{
					ID: w.ref("carol"), Username: "carol", Name: "Carol C", Active: true, Roles: []string{"help"},
				}, admin.UsernameRelease{})
				return err
			}
		}},
		{"CreateRole", func(w *guardWorld) func(context.Context) error {
			return func(ctx context.Context) error {
				_, err := w.store.CreateRole(ctx, admin.Role{Name: "auditor"})
				return err
			}
		}},
		{"UpdateRole", func(w *guardWorld) func(context.Context) error {
			v := w.roleVersion(w.t.Context(), "help")
			return func(ctx context.Context) error {
				_, err := w.store.UpdateRole(ctx, "help", v, admin.RoleChange{Description: ptr("d")})
				return err
			}
		}},
		{"DeleteRole", func(w *guardWorld) func(context.Context) error {
			v := w.roleVersion(w.t.Context(), "help")
			return func(ctx context.Context) error { return w.store.DeleteRole(ctx, "help", v, true) }
		}},
		{"ReplaceGrants", func(w *guardWorld) func(context.Context) error {
			v := w.roleVersion(w.t.Context(), "help")
			return func(ctx context.Context) error {
				_, err := w.store.ReplaceGrants(ctx, "help", v, []admin.ResourceGrants{{
					Group: "settings", Resource: "users", Grants: []admin.Grant{{Privilege: "read", Granted: true}},
				}})
				return err
			}
		}},
		{"AddAssignment", func(w *guardWorld) func(context.Context) error {
			v := w.userVersion(w.t.Context(), "carol")
			return func(ctx context.Context) error {
				_, err := w.store.AddAssignment(ctx, w.ref("carol"), v, admin.Assignment{Role: "sec"})
				return err
			}
		}},
		{"RemoveAssignment", func(w *guardWorld) func(context.Context) error {
			v := w.userVersion(w.t.Context(), "carol")
			return func(ctx context.Context) error {
				_, err := w.store.RemoveAssignment(ctx, w.ref("carol"), v, w.grants["carol/help"])
				return err
			}
		}},
		{"SetPrimary", func(w *guardWorld) func(context.Context) error {
			v := w.userVersion(w.t.Context(), "carol")
			return func(ctx context.Context) error {
				_, err := w.store.SetPrimary(ctx, w.ref("carol"), v, w.grants["carol/help"])
				return err
			}
		}},
		{"CreateGroup", func(w *guardWorld) func(context.Context) error {
			g := admin.Group{ID: freshID(w.t), Name: "g3"}
			return func(ctx context.Context) error {
				_, err := w.store.CreateGroup(ctx, g)
				return err
			}
		}},
		{"UpdateGroup", func(w *guardWorld) func(context.Context) error {
			return func(ctx context.Context) error {
				_, _, err := w.store.UpdateGroup(ctx, w.groups["g1"], 1, admin.GroupChange{Name: ptr("g1b")})
				return err
			}
		}},
		{"DeleteGroup", func(w *guardWorld) func(context.Context) error {
			return func(ctx context.Context) error { return w.store.DeleteGroup(ctx, w.groups["g2"], 1) }
		}},
		{"CreateOrganization", func(w *guardWorld) func(context.Context) error {
			o := admin.Organization{ID: freshID(w.t), Name: "o3"}
			return func(ctx context.Context) error {
				_, err := w.store.CreateOrganization(ctx, o)
				return err
			}
		}},
		{"UpdateOrganization", func(w *guardWorld) func(context.Context) error {
			return func(ctx context.Context) error {
				_, _, err := w.store.UpdateOrganization(ctx, w.orgs["o1"], 1,
					admin.OrganizationChange{Name: ptr("o1b")})
				return err
			}
		}},
		{"DeleteOrganization", func(w *guardWorld) func(context.Context) error {
			return func(ctx context.Context) error { return w.store.DeleteOrganization(ctx, w.orgs["o2"], 1) }
		}},
	}
}

// TestIdentityStore_WriteGuards pins the pgx identity store's write
// guards against a real PostgreSQL: who may make each write of the
// administration ports, the super-actor and own-record rules, the protection
// of the last super-role holder, the target check, failures while judging,
// and the locks the guards take.
//
// The groups differ in setup: most cases need a database of their own, the
// race cases a world shared by their rounds.
func TestIdentityStore_WriteGuards(t *testing.T) {
	t.Parallel()

	t.Run("every write of the administration ports", testGuardEveryWrite)
	t.Run("rules", testGuardRules)
	t.Run("target check", testGuardTargetCheck)
	t.Run("actor check", testGuardActorCheck)
	t.Run("storage error while reading the actor's role", testGuardStorageError)
	t.Run("storage error from the pool's fault tracer", testGuardTracerFault)
	t.Run("caller's repeatable read transaction", testGuardIsolation)
	t.Run("identifier generator failure", testGuardIDFailure)
	t.Run("role created after the ordered role locks", testGuardLateRole)
	t.Run("holder protection lock", testGuardAdvisoryLock)
}

// testGuardEveryWrite runs every write under five actors. The rows are a
// matrix: each actor row asserts the same outcome for every write.
func testGuardEveryWrite(t *testing.T) {
	t.Parallel()

	type actorCase struct {
		name   string
		ctx    func(ctx context.Context, w *guardWorld) context.Context
		assert func(t *testing.T, w *guardWorld, before string, err error)
	}

	unchanged := func(t *testing.T, w *guardWorld, before string) {
		t.Helper()
		assert.Equal(t, before, w.fingerprint(), "a refused write changed something")
	}
	written := func(t *testing.T, w *guardWorld, before string, err error) {
		t.Helper()
		require.NoError(t, err)
		assert.NotEqual(t, before, w.fingerprint(), "the write changed nothing")
	}

	actors := []actorCase{
		{
			name: "a non-super actor is refused as super-actor and nothing is written",
			ctx: func(ctx context.Context, w *guardWorld) context.Context {
				return w.as(ctx, "alice", "help")
			},
			assert: func(t *testing.T, w *guardWorld, before string, err error) {
				t.Helper()
				requireEscalation(t, err, admin.RuleSuperActor)
				unchanged(t, w, before)
			},
		},
		{
			name: "a call naming no actor is refused and nothing is written",
			assert: func(t *testing.T, w *guardWorld, before string, err error) {
				t.Helper()
				require.ErrorIs(t, err, admin.ErrNoActor)
				unchanged(t, w, before)
			},
		},
		{
			name: "a super actor makes the write",
			ctx: func(ctx context.Context, w *guardWorld) context.Context {
				return w.as(ctx, "root", "ops")
			},
			assert: written,
		},
		{
			name: "a super actor whose context is cancelled gets the cancellation, and nothing is written",
			ctx: func(ctx context.Context, w *guardWorld) context.Context {
				ctx, cancel := context.WithCancel(w.as(ctx, "root", "ops"))
				cancel()
				return ctx
			},
			assert: func(t *testing.T, w *guardWorld, before string, err error) {
				t.Helper()
				require.ErrorIs(t, err, context.Canceled)
				assert.NotErrorIs(t, err, admin.ErrEscalation)
				unchanged(t, w, before)
			},
		},
		{
			name: "a system actor makes the write",
			ctx: func(ctx context.Context, _ *guardWorld) context.Context {
				return admin.WithSystemActor(ctx, "sync")
			},
			assert: written,
		},
	}

	for _, a := range actors {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()

			for _, wr := range guardWrites() {
				t.Run(wr.name, func(t *testing.T) {
					t.Parallel()

					w := newGuardWorld(t, guardOptions{})
					ctx := t.Context()
					if a.ctx != nil {
						ctx = a.ctx(ctx, w)
					}
					before := w.fingerprint()

					a.assert(t, w, before, wr.run(ctx, w))
				})
			}
		})
	}
}

func testGuardRules(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		opts guardOptions
		ctx  func(ctx context.Context, w *guardWorld) context.Context
		call func(ctx context.Context, w *guardWorld) error
		// assert receives the fingerprint taken before the call.
		assert func(t *testing.T, w *guardWorld, before string, err error)
	}

	as := func(user, role string) func(ctx context.Context, w *guardWorld) context.Context {
		return func(ctx context.Context, w *guardWorld) context.Context { return w.as(ctx, user, role) }
	}
	system := func(ctx context.Context, _ *guardWorld) context.Context { return admin.WithSystemActor(ctx, "sync") }
	deactivate := func(user string) func(ctx context.Context, w *guardWorld) error {
		return func(ctx context.Context, w *guardWorld) error {
			_, _, err := w.store.SetActive(ctx, w.ref(user), w.userVersion(ctx, user), false)
			return err
		}
	}
	rename := func(user string) func(ctx context.Context, w *guardWorld) error {
		return func(ctx context.Context, w *guardWorld) error {
			_, _, err := w.store.UpdateUser(ctx, w.ref(user), w.userVersion(ctx, user),
				admin.UserChange{Email: ptr(user + "@example.com")}, admin.UsernameRelease{})
			return err
		}
	}
	refusedAs := func(rule admin.EscalationRule) func(t *testing.T, w *guardWorld, before string, err error) {
		return func(t *testing.T, w *guardWorld, before string, err error) {
			t.Helper()
			requireEscalation(t, err, rule)
			assert.Equal(t, before, w.fingerprint(), "a refused write changed something")
		}
	}
	lastSuper := func(t *testing.T, w *guardWorld, before string, err error) {
		t.Helper()
		requireLastSuper(t, err)
		assert.Equal(t, before, w.fingerprint(), "a refused write changed something")
	}
	retire := func(user string) func(ctx context.Context, w *guardWorld) error {
		return func(ctx context.Context, w *guardWorld) error {
			return w.store.RetirePassword(ctx, w.ref(user), []byte("$2a$10$retired-"+user), 5)
		}
	}
	forget := func(user string) func(ctx context.Context, w *guardWorld) error {
		return func(ctx context.Context, w *guardWorld) error { return w.store.ForgetPasswords(ctx, w.ref(user)) }
	}
	enrol := func(user string) func(ctx context.Context, w *guardWorld) error {
		return func(ctx context.Context, w *guardWorld) error {
			s, err := pgxstore.NewEnrolmentStore(w.pool, storefix.TestCipher(w.t))
			if err != nil {
				return err
			}
			return s.PutPending(ctx, storefix.Pending(w.ref(user), "TOTP-"+user))
		}
	}
	lockoutFailure := func(user string) func(ctx context.Context, w *guardWorld) error {
		return func(ctx context.Context, w *guardWorld) error {
			s, err := pgxstore.NewAttemptStore(w.pool)
			if err != nil {
				return err
			}
			return s.RecordFailure(ctx, user, lastHolderAt)
		}
	}
	succeeds := func(t *testing.T, _ *guardWorld, _ string, err error) {
		t.Helper()
		require.NoError(t, err)
	}
	asRole := func(role *identity.AssignedRole) func(ctx context.Context, w *guardWorld) context.Context {
		return func(ctx context.Context, w *guardWorld) context.Context {
			return identity.WithPrincipal(ctx, &identity.Principal{ID: w.ref("root"), ActiveRole: role})
		}
	}

	cases := []testCase{
		// super-actor
		{name: "a look-alike of the super role is not it", ctx: as("root", "OPS"), call: deactivate("carol"),
			assert: refusedAs(admin.RuleSuperActor)},
		{name: "the super role's name with surrounding whitespace is not it", ctx: as("root", " ops "),
			call: deactivate("carol"), assert: refusedAs(admin.RuleSuperActor)},
		{name: "no active role is refused", ctx: asRole(nil), call: deactivate("carol"),
			assert: refusedAs(admin.RuleSuperActor)},
		{name: "an active role blank after trimming is refused", ctx: asRole(&identity.AssignedRole{Name: " \t"}),
			call: deactivate("carol"), assert: refusedAs(admin.RuleSuperActor)},
		{name: "an active role that is not stored is refused", ctx: as("root", "ghost"), call: deactivate("carol"),
			assert: refusedAs(admin.RuleSuperActor)},
		{name: "a role name with a NUL byte is refused as super-actor, not a storage error",
			ctx: as("root", "op\x00s"), call: deactivate("carol"), assert: refusedAs(admin.RuleSuperActor)},
		{name: "a role name that is not UTF-8 is refused as super-actor, not a storage error",
			ctx: as("root", "op\xffs"), call: deactivate("carol"), assert: refusedAs(admin.RuleSuperActor)},
		{
			name: "a demotion committed before the write is judged as stored",
			opts: guardOptions{seed: func(w *guardWorld) {
				w.exec(`UPDATE scrty_roles SET super_role = false WHERE name = 'ops'`)
			}},
			ctx: as("root", "ops"), call: rename("carol"), assert: refusedAs(admin.RuleSuperActor),
		},
		{
			name: "a non-super actor on a user no one is learns only that they are not super",
			ctx:  as("alice", "help"),
			call: func(ctx context.Context, w *guardWorld) error {
				_, _, err := w.store.SetActive(ctx, identity.UserID(freshID(w.t)), 1, false)
				return err
			},
			assert: refusedAs(admin.RuleSuperActor),
		},
		{
			name: "a non-super actor on a malformed identifier learns only that they are not super",
			ctx:  as("alice", "help"),
			call: func(ctx context.Context, w *guardWorld) error {
				_, _, err := w.store.UpdateUser(ctx, "not-a-uuid", 1, admin.UserChange{}, admin.UsernameRelease{})
				return err
			},
			assert: refusedAs(admin.RuleSuperActor),
		},
		{
			name: "a non-super actor on a role whose name cannot be stored learns only that they are not super",
			ctx:  as("alice", "help"),
			call: func(ctx context.Context, w *guardWorld) error {
				return w.store.DeleteRole(ctx, "he\x00lp", 1, false)
			},
			assert: refusedAs(admin.RuleSuperActor),
		},
		{name: "a non-super actor editing themselves is refused as super-actor first", ctx: as("alice", "help"),
			call: rename("alice"), assert: refusedAs(admin.RuleSuperActor)},
		// self
		{name: "a super actor editing their own record is refused as self", ctx: as("root", "ops"),
			call: rename("root"), assert: refusedAs(admin.RuleSelf)},
		{
			name: "a super actor editing their own record with a stale version is refused as self",
			ctx:  as("root", "ops"),
			call: func(ctx context.Context, w *guardWorld) error {
				_, _, err := w.store.UpdateUser(ctx, w.ref("root"), w.userVersion(ctx, "root")+7,
					admin.UserChange{Email: ptr("root@example.com")}, admin.UsernameRelease{})
				return err
			},
			assert: refusedAs(admin.RuleSelf),
		},
		{name: "a super actor deactivating themselves is refused as self", ctx: as("root", "ops"),
			call: deactivate("root"), assert: refusedAs(admin.RuleSelf)},
		{
			name: "a super actor setting their own password is refused as self",
			ctx:  as("root", "ops"),
			call: func(ctx context.Context, w *guardWorld) error {
				_, err := w.store.SetPassword(ctx, w.ref("root"), w.userVersion(ctx, "root"), []byte("h"), lastHolderAt)
				return err
			},
			assert: refusedAs(admin.RuleSelf),
		},
		{
			name: "a super actor removing their own assignment is refused as self",
			ctx:  as("root", "ops"),
			call: func(ctx context.Context, w *guardWorld) error {
				_, err := w.store.RemoveAssignment(ctx, w.ref("root"), w.userVersion(ctx, "root"), w.grants["root/ops"])
				return err
			},
			assert: refusedAs(admin.RuleSelf),
		},
		{
			name: "a super actor importing their own identifier is refused as self",
			ctx:  as("root", "ops"),
			call: func(ctx context.Context, w *guardWorld) error {
				_, err := w.store.ImportUser(ctx, admin.ImportedUser{
					ID: w.ref("root"), Username: "root", Email: "new@example.com", Active: true, Roles: []string{"ops"},
				}, admin.UsernameRelease{})
				return err
			},
			assert: refusedAs(admin.RuleSelf),
		},
		{
			name: "a super actor importing a new user is not self",
			ctx:  as("root", "ops"),
			call: func(ctx context.Context, w *guardWorld) error {
				outcome, err := w.store.ImportUser(ctx, admin.ImportedUser{
					ID: identity.UserID(freshID(w.t)), Username: "dora", Active: true, Roles: []string{"help"},
				}, admin.UsernameRelease{})
				if err == nil && outcome.Outcome != admin.ImportCreated {
					return errors.New("the import did not create the user")
				}
				return err
			},
			assert: succeeds,
		},
		{
			name: "a super actor updating the role they hold is not self",
			ctx:  as("root", "ops"),
			call: func(ctx context.Context, w *guardWorld) error {
				_, err := w.store.UpdateRole(ctx, "ops", w.roleVersion(ctx, "ops"), admin.RoleChange{Description: ptr("d")})
				return err
			},
			assert: succeeds,
		},
		// last super
		{
			name: "deactivating the last super-role holder is refused with the fixed text",
			opts: guardOptions{seed: func(w *guardWorld) {
				// ed holds ops only as a non-primary grant: he can switch to
				// it and administer, but does not count as a holder.
				w.user("ed", true, false)
				w.grant("ed", "help", 0, true, false, time.Time{}, time.Time{})
				w.grant("ed", "ops", 1, false, true, time.Time{}, time.Time{})
			}},
			ctx: as("ed", "ops"), call: deactivate("root"),
			assert: func(t *testing.T, w *guardWorld, before string, err error) {
				t.Helper()
				lastSuper(t, w, before, err)
				assert.True(t, w.isActive("root"))
			},
		},
		{name: "a system actor cannot remove the last super-role holder either", ctx: system,
			call: deactivate("root"), assert: lastSuper},
		{
			name: "deactivating a super-role holder while another remains is allowed",
			opts: guardOptions{seed: func(w *guardWorld) { w.superHolder("ann", "ops") }},
			ctx:  as("root", "ops"), call: deactivate("ann"),
			assert: func(t *testing.T, w *guardWorld, _ string, err error) {
				t.Helper()
				require.NoError(t, err)
				assert.False(t, w.isActive("ann"))
			},
		},
		{
			name: "clearing the super flag of the last holder's role is refused",
			ctx:  system,
			call: func(ctx context.Context, w *guardWorld) error {
				_, err := w.store.UpdateRole(ctx, "ops", w.roleVersion(ctx, "ops"), admin.RoleChange{SuperRole: ptr(false)})
				return err
			},
			assert: func(t *testing.T, w *guardWorld, before string, err error) {
				t.Helper()
				lastSuper(t, w, before, err)
				assert.True(t, w.roleIsSuper("ops"))
			},
		},
		{
			name: "clearing the super flag of a role nobody holds as primary is allowed",
			ctx:  as("root", "ops"),
			call: func(ctx context.Context, w *guardWorld) error {
				_, err := w.store.UpdateRole(ctx, "sec", w.roleVersion(ctx, "sec"), admin.RoleChange{SuperRole: ptr(false)})
				return err
			},
			assert: func(t *testing.T, w *guardWorld, _ string, err error) {
				t.Helper()
				require.NoError(t, err)
				assert.False(t, w.roleIsSuper("sec"))
			},
		},
		{
			name: "a forced delete of the last holder's role is refused",
			ctx:  system,
			call: func(ctx context.Context, w *guardWorld) error {
				return w.store.DeleteRole(ctx, "ops", w.roleVersion(ctx, "ops"), true)
			},
			assert: lastSuper,
		},
		{
			name: "an installation with no super-role holder is not blocked, and says so",
			opts: guardOptions{bare: true, seed: func(w *guardWorld) { w.holder("carol", "help") }},
			ctx:  system, call: deactivate("carol"),
			assert: func(t *testing.T, w *guardWorld, _ string, err error) {
				t.Helper()
				require.NoError(t, err)
				assert.Contains(t, w.logs.String(), "no super-role holder")
			},
		},
		// outside the super-actor and own-record rules
		{
			name: "an identity-port update is not judged by the super-actor rule",
			ctx:  as("alice", "help"),
			call: func(ctx context.Context, w *guardWorld) error {
				_, err := w.store.Update(ctx, "alice", identity.WithUserName("Alice A"))
				return err
			},
			assert: succeeds,
		},
		{
			name: "an identity-port update needs no actor",
			call: func(ctx context.Context, w *guardWorld) error {
				_, err := w.store.Update(ctx, "carol", identity.WithUserRoles("help", "sec"))
				return err
			},
			assert: succeeds,
		},
		// The credential, MFA and lockout writes are sign-in and self-service
		// (design D2): judged by neither super-actor nor self, under a
		// non-super principal or with no actor at all. The MFA and lockout
		// stores cannot take the guards at all (their constructors refuse
		// WithWriteGuards); these cases run them over the guarded store's
		// database to show that nothing the guards add reaches them.
		{name: "a password retirement under a non-super principal is not judged", ctx: as("alice", "help"),
			call: retire("alice"), assert: succeeds},
		{name: "a password retirement needs no actor", call: retire("carol"), assert: succeeds},
		{name: "forgetting passwords under a non-super principal is not judged", ctx: as("alice", "help"),
			call: forget("alice"), assert: succeeds},
		{name: "forgetting passwords needs no actor", call: forget("carol"), assert: succeeds},
		{name: "an MFA enrolment write under a non-super principal is not judged", ctx: as("alice", "help"),
			call: enrol("alice"), assert: succeeds},
		{name: "an MFA enrolment write needs no actor", call: enrol("carol"), assert: succeeds},
		{name: "a lockout failure record under a non-super principal is not judged", ctx: as("alice", "help"),
			call: lockoutFailure("alice"), assert: succeeds},
		{name: "a lockout failure record needs no actor", call: lockoutFailure("carol"), assert: succeeds},
		{
			name: "an identity-port role sync cannot remove the last super-role holder",
			call: func(ctx context.Context, w *guardWorld) error {
				_, err := w.store.Update(ctx, "root", identity.WithUserRoles("help"))
				return err
			},
			assert: func(t *testing.T, w *guardWorld, before string, err error) {
				t.Helper()
				lastSuper(t, w, before, err)
				assert.Equal(t, []string{"ops:true"}, w.grantRows("root"))
			},
		},
		{
			name: "the purge of ended reservations needs no actor",
			call: func(ctx context.Context, w *guardWorld) error {
				_, err := w.store.PurgeUsernameReservations(ctx, lastHolderAt)
				return err
			},
			assert: succeeds,
		},
		{
			name: "reads are not judged",
			ctx:  as("alice", "help"),
			call: func(ctx context.Context, w *guardWorld) error {
				_, err := w.store.ListUsers(ctx, admin.UserQuery{Limit: 10})
				return err
			},
			assert: succeeds,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newGuardWorld(t, tc.opts)
			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx, w)
			}
			before := w.fingerprint()

			tc.assert(t, w, before, tc.call(ctx, w))
		})
	}
}

func testGuardTargetCheck(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   guardOptions
		ctx    func(ctx context.Context, w *guardWorld) context.Context
		target func(w *guardWorld) identity.UserID
		assert func(t *testing.T, err error)
	}

	as := func(user, role string) func(ctx context.Context, w *guardWorld) context.Context {
		return func(ctx context.Context, w *guardWorld) context.Context { return w.as(ctx, user, role) }
	}
	system := func(ctx context.Context, _ *guardWorld) context.Context { return admin.WithSystemActor(ctx, "sync") }
	user := func(name string) func(w *guardWorld) identity.UserID {
		return func(w *guardWorld) identity.UserID { return w.ref(name) }
	}
	nobody := func(w *guardWorld) identity.UserID { return identity.UserID(freshID(w.t)) }
	allowed := func(t *testing.T, err error) {
		t.Helper()
		require.NoError(t, err)
	}
	refusedAs := func(rule admin.EscalationRule) func(t *testing.T, err error) {
		return func(t *testing.T, err error) {
			t.Helper()
			requireEscalation(t, err, rule)
		}
	}
	notFound := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, admin.ErrNotFound)
		require.NotErrorIs(t, err, admin.ErrEscalation)
	}
	gone := guardOptions{seed: func(w *guardWorld) { w.user("gone", false, true) }}

	cases := []testCase{
		{name: "without the guards every check passes", opts: guardOptions{unguarded: true},
			ctx: as("alice", "help"), target: user("carol"), assert: allowed},
		{name: "no actor is refused", target: user("carol"), assert: func(t *testing.T, err error) {
			t.Helper()
			require.ErrorIs(t, err, admin.ErrNoActor)
		}},
		{name: "a non-super actor is refused as super-actor", ctx: as("alice", "help"), target: user("carol"),
			assert: refusedAs(admin.RuleSuperActor)},
		{name: "a non-super actor on an unknown user is refused as super-actor first", ctx: as("alice", "help"),
			target: nobody, assert: refusedAs(admin.RuleSuperActor)},
		{name: "a look-alike of the super role is not it", ctx: as("root", "OPS"), target: user("carol"),
			assert: refusedAs(admin.RuleSuperActor)},
		{name: "a role name with a NUL byte is refused as super-actor", ctx: as("root", "o\x00ps"),
			target: user("carol"), assert: refusedAs(admin.RuleSuperActor)},
		{name: "a super actor checking themselves is refused as self", ctx: as("root", "ops"), target: user("root"),
			assert: refusedAs(admin.RuleSelf)},
		{name: "a super actor checking another user passes", ctx: as("root", "ops"), target: user("carol"),
			assert: allowed},
		{name: "a super actor checking an unknown user gets not found", ctx: as("root", "ops"), target: nobody,
			assert: notFound},
		{name: "a super actor checking a deleted user gets not found", opts: gone, ctx: as("root", "ops"),
			target: user("gone"), assert: notFound},
		{
			// The store identifies users by canonical lower-case text only,
			// so another spelling of the actor's own id names no user.
			name: "another spelling of the actor's own id names no user", ctx: as("root", "ops"),
			target: func(w *guardWorld) identity.UserID {
				return identity.UserID(strings.ToUpper(string(w.ref("root"))))
			},
			assert: notFound,
		},
		{name: "a system actor checking a user passes", ctx: system, target: user("carol"), assert: allowed},
		{name: "a system actor checking an unknown user gets not found", ctx: system, target: nobody,
			assert: notFound},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newGuardWorld(t, tc.opts)
			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx, w)
			}
			before := w.fingerprint()

			tc.assert(t, w.store.CheckTarget(ctx, tc.target(w)))
			assert.Equal(t, before, w.fingerprint(), "the check wrote something")
		})
	}
}

// testGuardActorCheck pins CheckActor: the actor part of CheckTarget alone,
// reading the stored flag of exactly the principal's active role, writing
// nothing.
func testGuardActorCheck(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   guardOptions
		ctx    func(ctx context.Context, w *guardWorld) context.Context
		assert func(t *testing.T, err error)
	}

	as := func(user, role string) func(ctx context.Context, w *guardWorld) context.Context {
		return func(ctx context.Context, w *guardWorld) context.Context { return w.as(ctx, user, role) }
	}
	allowed := func(t *testing.T, err error) {
		t.Helper()
		require.NoError(t, err)
	}
	superActor := func(t *testing.T, err error) {
		t.Helper()
		requireEscalation(t, err, admin.RuleSuperActor)
	}
	// The flag was cleared after the principal was built: the check reads it
	// as stored, never the principal's claim.
	demoted := guardOptions{seed: func(w *guardWorld) {
		w.exec(`UPDATE scrty_roles SET super_role = false WHERE name = 'sec'`)
	}}

	cases := []testCase{
		{name: "without the guards every check passes", opts: guardOptions{unguarded: true},
			ctx: as("alice", "help"), assert: allowed},
		{name: "no actor is refused", assert: func(t *testing.T, err error) {
			t.Helper()
			require.ErrorIs(t, err, admin.ErrNoActor)
			require.NotErrorIs(t, err, admin.ErrEscalation)
		}},
		{name: "a non-super actor is refused as super-actor", ctx: as("alice", "help"), assert: superActor},
		{name: "a look-alike of the super role is not it", ctx: as("root", "OPS"), assert: superActor},
		{name: "a super role name with surrounding space is not it", ctx: as("root", " ops "), assert: superActor},
		{name: "a role that is not stored is refused as super-actor", ctx: as("root", "nope"), assert: superActor},
		{name: "a role name with a NUL byte is refused as super-actor", ctx: as("root", "o\x00ps"),
			assert: superActor},
		{name: "a role name of invalid UTF-8 is refused as super-actor", ctx: as("root", "o\xffps"),
			assert: superActor},
		{name: "a blank role name is refused as super-actor", ctx: as("root", "  "), assert: superActor},
		{name: "a role whose flag was cleared is refused as super-actor", opts: demoted, ctx: as("root", "sec"),
			assert: superActor},
		{name: "a super actor passes", ctx: as("root", "ops"), assert: allowed},
		{name: "a super actor passes on a super role they do not hold as primary", ctx: as("alice", "sec"),
			assert: allowed},
		{name: "a system actor passes", ctx: func(ctx context.Context, _ *guardWorld) context.Context {
			return admin.WithSystemActor(ctx, "sync")
		}, assert: allowed},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newGuardWorld(t, tc.opts)
			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx, w)
			}
			before := w.fingerprint()

			tc.assert(t, w.store.CheckActor(ctx))
			assert.Equal(t, before, w.fingerprint(), "the check wrote something")
		})
	}
}

// testGuardStorageError makes the statement that reads the actor's role fail
// in PostgreSQL, inside a caller's transaction, and expects the write to fail
// with that storage error, unjudged: neither super nor not super.
func testGuardStorageError(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		call func(ctx context.Context, w *guardWorld) error
	}

	cases := []testCase{
		{name: "a write that can remove a holder", call: func(ctx context.Context, w *guardWorld) error {
			_, _, err := w.store.SetActive(ctx, w.ref("carol"), w.userVersion(ctx, "carol"), false)
			return err
		}},
		{name: "a write that cannot", call: func(ctx context.Context, w *guardWorld) error {
			_, _, err := w.store.UpdateUser(ctx, w.ref("carol"), w.userVersion(ctx, "carol"),
				admin.UserChange{Name: ptr("Carol C")}, admin.UsernameRelease{})
			return err
		}},
		{name: "a role write", call: func(ctx context.Context, w *guardWorld) error {
			_, err := w.store.UpdateRole(ctx, "help", w.roleVersion(ctx, "help"),
				admin.RoleChange{Description: ptr("d")})
			return err
		}},
		{name: "the target check", call: func(ctx context.Context, w *guardWorld) error {
			return w.store.CheckTarget(ctx, w.ref("carol"))
		}},
		{name: "the actor check", call: func(ctx context.Context, w *guardWorld) error {
			return w.store.CheckActor(ctx)
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newGuardWorld(t, guardOptions{})
			before := w.fingerprint()

			tx, err := w.pool.BeginTx(t.Context(), pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
			ctx := pgxstore.WithTx(w.as(t.Context(), "root", "ops"), roleReadFault{tx})

			err = tc.call(ctx, w)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "SQLSTATE 22012")
			for _, reason := range adminReasons {
				assert.NotErrorIs(t, err, reason)
			}

			// The savepoint was rolled back: the caller's transaction is
			// still usable, and committing it commits nothing of the write.
			require.NoError(t, tx.Commit(t.Context()))
			assert.Equal(t, before, w.fingerprint())
		})
	}
}

// testGuardTracerFault pins what the conformance suite's storage-failure case
// relies on: with the role's actor-role read faulted on the tracer pool, the
// write fails with the read's SQLSTATE 25P02 (in failed SQL transaction),
// unjudged, and changes nothing.
func testGuardTracerFault(t *testing.T) {
	t.Parallel()

	w := newGuardWorld(t, guardOptions{})
	pool, faults := openRoleFaultPool(t, w.pool.Config().ConnString(), 2)
	s := newIdentityStore(t, pool, pgxstore.WithWriteGuards())
	faults.add("ops")
	before := w.fingerprint()

	_, _, err := s.SetActive(w.as(t.Context(), "root", "ops"), w.ref("carol"), w.userVersion(t.Context(), "carol"), false)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "SQLSTATE 25P02")
	for _, reason := range adminReasons {
		assert.NotErrorIs(t, err, reason)
	}
	assert.Equal(t, before, w.fingerprint())
}

func testGuardIsolation(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// ctx is the caller's context under the transaction; nil is root
		// acting under the super role ops.
		ctx    func(ctx context.Context, w *guardWorld) context.Context
		call   func(ctx context.Context, w *guardWorld) error
		assert func(t *testing.T, err error)
	}

	tooStrong := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, pgxstore.ErrIsolationTooStrong)
	}
	noActor := func(ctx context.Context, _ *guardWorld) context.Context { return ctx }
	nonSuper := func(ctx context.Context, w *guardWorld) context.Context { return w.as(ctx, "alice", "help") }
	deleteGroup := func(ctx context.Context, w *guardWorld) error {
		g, err := w.store.GetGroup(ctx, w.groups["g2"])
		if err != nil {
			return err
		}
		return w.store.DeleteGroup(ctx, g.ID, g.Version)
	}
	deleteOrganization := func(ctx context.Context, w *guardWorld) error {
		o, err := w.store.GetOrganization(ctx, w.orgs["o2"])
		if err != nil {
			return err
		}
		return w.store.DeleteOrganization(ctx, o.ID, o.Version)
	}

	cases := []testCase{
		{name: "a write that can remove a holder", call: func(ctx context.Context, w *guardWorld) error {
			_, _, err := w.store.SetActive(ctx, w.ref("carol"), w.userVersion(ctx, "carol"), false)
			return err
		}, assert: tooStrong},
		{name: "a write that cannot", call: func(ctx context.Context, w *guardWorld) error {
			_, _, err := w.store.UpdateUser(ctx, w.ref("carol"), w.userVersion(ctx, "carol"),
				admin.UserChange{Name: ptr("Carol C")}, admin.UsernameRelease{})
			return err
		}, assert: tooStrong},
		{name: "a group write", call: func(ctx context.Context, w *guardWorld) error {
			_, err := w.store.CreateGroup(ctx, admin.Group{ID: freshID(w.t), Name: "g3"})
			return err
		}, assert: tooStrong},
		{name: "a group deletion", call: deleteGroup, assert: tooStrong},
		{name: "an organization deletion", call: deleteOrganization, assert: tooStrong},
		{name: "a group deletion naming no actor is refused as no actor first", ctx: noActor, call: deleteGroup,
			assert: func(t *testing.T, err error) {
				t.Helper()
				require.ErrorIs(t, err, admin.ErrNoActor)
				require.NotErrorIs(t, err, pgxstore.ErrIsolationTooStrong)
			}},
		{name: "an organization deletion naming no actor is refused as no actor first", ctx: noActor,
			call: deleteOrganization, assert: func(t *testing.T, err error) {
				t.Helper()
				require.ErrorIs(t, err, admin.ErrNoActor)
				require.NotErrorIs(t, err, pgxstore.ErrIsolationTooStrong)
			}},
		// As for every guarded write: the actor is decided, then the isolation
		// refused, before the actor's role is read.
		{name: "a group deletion by a non-super actor is refused for the isolation, as every write is",
			ctx: nonSuper, call: deleteGroup, assert: tooStrong},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newGuardWorld(t, guardOptions{})
			before := w.fingerprint()

			tx, err := w.pool.BeginTx(t.Context(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()

			actx := w.as(t.Context(), "root", "ops")
			if tc.ctx != nil {
				actx = tc.ctx(t.Context(), w)
			}
			ctx := pgxstore.WithTx(actx, tx)

			tc.assert(t, tc.call(ctx, w))

			require.NoError(t, tx.Commit(t.Context()))
			assert.Equal(t, before, w.fingerprint())
		})
	}
}

// testGuardIDFailure builds the store over a generator that always fails: a
// write minting an identifier judges the actor before it mints, so an actor
// who may not write learns only that, and the failure reaches only an actor
// who may.
func testGuardIDFailure(t *testing.T) {
	t.Parallel()

	errMint := errors.New("the generator is out of identifiers")

	type testCase struct {
		name   string
		ctx    func(ctx context.Context, w *guardWorld) context.Context
		call   func(ctx context.Context, w *guardWorld) error
		assert func(t *testing.T, err error)
	}

	createRole := func(ctx context.Context, w *guardWorld) error {
		_, err := w.store.CreateRole(ctx, admin.Role{Name: "fresh"})
		return err
	}
	addAssignment := func(ctx context.Context, w *guardWorld) error {
		_, err := w.store.AddAssignment(ctx, w.ref("carol"), w.userVersion(ctx, "carol"),
			admin.Assignment{Role: "help"})
		return err
	}
	noActor := func(ctx context.Context, _ *guardWorld) context.Context { return ctx }
	nonSuper := func(ctx context.Context, w *guardWorld) context.Context { return w.as(ctx, "alice", "help") }
	super := func(ctx context.Context, w *guardWorld) context.Context { return w.as(ctx, "root", "ops") }
	refusedNoActor := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, admin.ErrNoActor)
		require.NotErrorIs(t, err, errMint)
	}
	refusedSuperActor := func(t *testing.T, err error) {
		t.Helper()
		requireEscalation(t, err, admin.RuleSuperActor)
		require.NotErrorIs(t, err, errMint)
	}
	mintFailed := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, errMint)
		require.NotErrorIs(t, err, admin.ErrEscalation)
	}

	cases := []testCase{
		{name: "a role creation naming no actor is refused as no actor", ctx: noActor, call: createRole,
			assert: refusedNoActor},
		{name: "a role creation by a non-super actor is refused as super-actor", ctx: nonSuper, call: createRole,
			assert: refusedSuperActor},
		{name: "a role creation by a super actor fails with the generator", ctx: super, call: createRole,
			assert: mintFailed},
		{name: "an assignment naming no actor is refused as no actor", ctx: noActor, call: addAssignment,
			assert: refusedNoActor},
		{name: "an assignment by a non-super actor is refused as super-actor", ctx: nonSuper, call: addAssignment,
			assert: refusedSuperActor},
		{name: "an assignment by a super actor fails with the generator", ctx: super, call: addAssignment,
			assert: mintFailed},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			g := idgenmock.NewMockGenerator(gomock.NewController(t))
			g.EXPECT().NewID().Return(id.Nil, errMint).AnyTimes()
			w := newGuardWorld(t, guardOptions{opts: []pgxstore.Option{pgxstore.WithIDGenerator(g)}})
			before := w.fingerprint()

			tc.assert(t, tc.call(tc.ctx(t.Context(), w), w))
			assert.Equal(t, before, w.fingerprint())
		})
	}
}

// testGuardLateRole makes a role the write names appear between the guard's
// ordered role locks and the write's own lock of it. The role, "aaa-late",
// sorts before the actor's role ops, so the guard passes it, finding nothing
// to lock, then waits for ops, which a controller transaction holds. The
// role is created and committed while the write waits, and ops released.
// The write must treat the role as the guard found it, absent, rather than
// lock it now, out of name order.
func testGuardLateRole(t *testing.T) {
	t.Parallel()

	const late = "aaa-late"

	type testCase struct {
		name    string
		prepare func(w *guardWorld) func(ctx context.Context) error
	}

	cases := []testCase{
		{name: "a role update", prepare: func(w *guardWorld) func(context.Context) error {
			return func(ctx context.Context) error {
				_, err := w.store.UpdateRole(ctx, late, 1, admin.RoleChange{Description: ptr("late")})
				return err
			}
		}},
		{name: "a role deletion", prepare: func(w *guardWorld) func(context.Context) error {
			return func(ctx context.Context) error { return w.store.DeleteRole(ctx, late, 1, false) }
		}},
		{name: "a grant replacement", prepare: func(w *guardWorld) func(context.Context) error {
			return func(ctx context.Context) error {
				_, err := w.store.ReplaceGrants(ctx, late, 1, nil)
				return err
			}
		}},
		{name: "an assignment", prepare: func(w *guardWorld) func(context.Context) error {
			v := w.userVersion(w.t.Context(), "carol")
			return func(ctx context.Context) error {
				_, err := w.store.AddAssignment(ctx, w.ref("carol"), v, admin.Assignment{Role: late})
				return err
			}
		}},
		{name: "an import", prepare: func(w *guardWorld) func(context.Context) error {
			uid := identity.UserID(freshID(w.t))
			return func(ctx context.Context) error {
				_, err := w.store.ImportUser(ctx, admin.ImportedUser{
					ID: uid, Username: "dora", Active: true, Roles: []string{late},
				}, admin.UsernameRelease{})
				return err
			}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newGuardWorld(t, guardOptions{})
			write := tc.prepare(w)
			ctx := w.as(t.Context(), "root", "ops")

			hold, err := adminfix.Fixture{DB: w.db, T: t}.HoldRole(t.Context(), "ops", admintest.RoleLockUpdate)
			require.NoError(t, err)

			done := make(chan error, 1)
			go func() { done <- write(ctx) }()

			w.awaitWaiting(hold, 1)
			w.role(late, false)
			require.NoError(t, hold.Release())

			select {
			case err := <-done:
				require.ErrorIs(t, err, admin.ErrNotFound)
			case <-time.After(raceWait):
				require.FailNow(t, "the write did not return after the role lock was released")
			}
		})
	}
}

// testGuardAdvisoryLock holds the last-super lock from another transaction:
// a write that cannot remove a super-role holder completes meanwhile, and one
// that can queues for it, observed in pg_blocking_pids, and completes once
// the lock is released.
func testGuardAdvisoryLock(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// write is the name of the guardWrites entry the case makes.
		write string
		// assert drives the held lock to the case's outcome: the write
		// completes meanwhile, or queues and completes once released.
		assert func(t *testing.T, w *guardWorld, hold admintest.ProtectionHold, done <-chan error)
	}

	// returned requires the write to return without error, on a budget of its
	// own, not what is left of the one awaitWaiting spent.
	returned := func(t *testing.T, done <-chan error) {
		t.Helper()
		select {
		case err := <-done:
			require.NoError(t, err, "the write failed")
		case <-time.After(raceWait):
			require.FailNow(t, "the write did not return")
		}
	}
	// completes asserts the write returned without the lock being released.
	completes := func(t *testing.T, _ *guardWorld, hold admintest.ProtectionHold, done <-chan error) {
		t.Helper()
		returned(t, done)
		require.NoError(t, hold.Release())
	}
	// waits asserts the write queued behind the held lock, did not return, and
	// completed once the lock was released.
	waits := func(t *testing.T, w *guardWorld, hold admintest.ProtectionHold, done <-chan error) {
		t.Helper()
		w.awaitWaiting(hold, 1)
		select {
		case err := <-done:
			require.FailNow(t, "the write returned while the lock was held", "error: %v", err)
		default:
		}
		require.NoError(t, hold.Release())
		returned(t, done)
	}

	cases := []testCase{
		{name: "an update of another user's name does not wait", write: "UpdateUser", assert: completes},
		{name: "a grant replacement does not wait on the super-holder lock", write: "ReplaceGrants",
			assert: completes},
		{name: "a group creation does not wait", write: "CreateGroup", assert: completes},
		{name: "a deactivation waits", write: "SetActive", assert: waits},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newGuardWorld(t, guardOptions{})
			write := guardWriteNamed(t, tc.write).prepare(w)
			ctx := w.as(t.Context(), "root", "ops")

			hold, err := adminfix.Fixture{DB: w.db, T: t}.HoldLastSuper(t.Context())
			require.NoError(t, err)

			done := make(chan error, 1)
			go func() { done <- write(ctx) }()

			tc.assert(t, w, hold, done)
		})
	}
}
