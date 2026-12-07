package pgxstore_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/store/pgxstore"
	admintest "github.com/kartaladev/scrty/test/admin"
	"github.com/kartaladev/scrty/test/internal/adminfix"
)

// TestAdminUserStore runs the user and import store cases against the pgx
// identity store over one migrated database.
func TestAdminUserStore(t *testing.T) {
	t.Parallel()

	db := migratedIdentity(t)
	store := newIdentityStore(t, db.Pool)

	adminfix.Run(t, adminfix.Harness{Users: store, Imports: store, Assignments: store, Grants: store, DB: db.DB,
		Ambient: adminfix.PgxAmbient(db.Pool, pgxstore.WithTx)})
}

// TestAdminConformance runs the whole administration conformance suite, the
// user, import, role, grant, assignment, group and organization parts, against
// the pgx identity store.
func TestAdminConformance(t *testing.T) {
	t.Parallel()

	db := migratedIdentity(t)
	store := newIdentityStore(t, db.Pool)
	at := func(now time.Time) (adminfix.Store, error) {
		return pgxstore.NewIdentityStore(db.Pool, pgxstore.WithClock(adminfix.FixedClock(now)))
	}
	factory := func(t *testing.T) admintest.Fixture {
		return adminfix.Fixture{Store: store, DB: db.DB, T: t, StoreAt: at}
	}

	admintest.RunConformanceSuite(t, factory)

	// The required-audit part, over a database of its own: its last-holder
	// cases need no super-role holder the parts above leave behind. A failing,
	// panicking or timed-out audit sink undoes the write, with the write
	// guards and last-holder protection on or off.
	t.Run("audit", func(t *testing.T) {
		auditDB := migratedIdentity(t)
		auditStore := newIdentityStore(t, auditDB.Pool)
		guard := func(logger *slog.Logger) (adminfix.Store, error) {
			return pgxstore.NewIdentityStore(auditDB.Pool, pgxstore.WithWriteGuards(), pgxstore.WithLogger(logger))
		}
		protect := func(logger *slog.Logger, ps ...admin.ProtectedPrivilege) (adminfix.Store, error) {
			return pgxstore.NewIdentityStore(auditDB.Pool, pgxstore.WithProtectedPrivileges(ps...), pgxstore.WithLogger(logger))
		}

		admintest.RunAuditSuite(t, func(t *testing.T) admintest.Fixture {
			return adminfix.Fixture{Store: auditStore, DB: auditDB.DB, T: t, Guard: guard, Protect: protect}
		})
	})
}

// TestAdminLastHolderConformance runs the administration conformance suite's
// last-holder part against the pgx identity store, over a database of its
// own: a super-role holder the other parts leave behind would hold every
// privilege its cases protect.
func TestAdminLastHolderConformance(t *testing.T) {
	t.Parallel()

	db := migratedIdentity(t)
	store := newIdentityStore(t, db.Pool)
	protect := func(logger *slog.Logger, ps ...admin.ProtectedPrivilege) (adminfix.Store, error) {
		return pgxstore.NewIdentityStore(db.Pool, pgxstore.WithProtectedPrivileges(ps...), pgxstore.WithLogger(logger))
	}
	factory := func(t *testing.T) admintest.Fixture {
		return adminfix.Fixture{Store: store, DB: db.DB, T: t, Protect: protect}
	}

	admintest.RunLastHolderSuite(t, factory)
}

// TestAdminWriteGuardConformance runs the administration conformance suite's
// write-guard part against the pgx identity store built with
// WithWriteGuards, over a database of its own: whether a super-role holder
// exists is a property of the whole database. The guarded store runs on a
// second pool whose actor-role read can be made to fail, for the suite's
// storage-failure case.
func TestAdminWriteGuardConformance(t *testing.T) {
	t.Parallel()

	db := migratedIdentity(t)
	store := newIdentityStore(t, db.Pool)
	faultPool, faults := openRoleFaultPool(t, db.DSN, poolSize/2)

	guard := func(logger *slog.Logger) (adminfix.Store, error) {
		return pgxstore.NewIdentityStore(faultPool, pgxstore.WithWriteGuards(), pgxstore.WithLogger(logger))
	}

	admintest.RunWriteGuardSuite(t, guardFixture{
		Fixture: adminfix.Fixture{Store: store, DB: db.DB, T: t, Guard: guard},
		faults:  faults,
	})
}

// TestAdminLastHolderWithGuardsConformance runs the last-holder part against
// the pgx identity store built with both WithWriteGuards and
// WithProtectedPrivileges, over a database of its own, so the settled
// last-holder behaviour, "a write that cannot remove a holder does not wait"
// included, is unchanged with the guards on. The principal run makes every
// write under a principal whose active role is a stored super role that no
// user holds: the guards judge it and let it through, take the actor's
// role-row lock, and never make it a super-role holder that would hold every
// privilege the cases protect. The system-actor run takes no actor-role lock.
func TestAdminLastHolderWithGuardsConformance(t *testing.T) {
	t.Parallel()

	db := migratedIdentity(t)
	store := newIdentityStore(t, db.Pool)

	const actorRole = "lh-guard-actor"
	_, err := store.CreateRole(t.Context(), admin.Role{Name: actorRole, SuperRole: true})
	require.NoError(t, err)

	actor := &identity.Principal{
		ID:         identity.UserID(freshID(t)),
		Username:   "lh-guard-actor",
		ActiveRole: &identity.AssignedRole{Name: actorRole, Primary: true, SuperRole: true},
	}

	type testCase struct {
		name string
		act  func(ctx context.Context) context.Context
	}

	cases := []testCase{
		{name: "principal", act: func(ctx context.Context) context.Context { return identity.WithPrincipal(ctx, actor) }},
		{name: "system actor", act: func(ctx context.Context) context.Context {
			return admin.WithSystemActor(ctx, "lh-guard-system")
		}},
	}

	// The two runs share the database, so they run one after the other: a
	// holder one leaves mid-case would hold every privilege the other's case
	// protects.
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			protect := func(logger *slog.Logger, ps ...admin.ProtectedPrivilege) (adminfix.Store, error) {
				s, err := pgxstore.NewIdentityStore(db.Pool, pgxstore.WithProtectedPrivileges(ps...),
					pgxstore.WithWriteGuards(), pgxstore.WithLogger(logger))
				if err != nil {
					return nil, err
				}

				return adminfix.ActingStore{FullStore: s, Act: tc.act}, nil
			}

			admintest.RunLastHolderSuite(t, func(t *testing.T) admintest.Fixture {
				return adminfix.Fixture{Store: store, DB: db.DB, T: t, Protect: protect}
			})
		})
	}
}
