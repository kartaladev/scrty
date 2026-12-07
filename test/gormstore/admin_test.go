package gormstore_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/store/gormstore"
	admintest "github.com/kartaladev/scrty/test/admin"
	"github.com/kartaladev/scrty/test/internal/adminfix"
)

// TestAdminUserStore runs the user and import store cases against the gorm
// identity store over one migrated database.
func TestAdminUserStore(t *testing.T) {
	t.Parallel()

	d := migratedIdentityDB(t)
	store := newIdentityStore(t, d.db)

	adminfix.Run(t, adminfix.Harness{Users: store, Imports: store, DB: d.conn.DB,
		Ambient: adminfix.GormAmbient(d.db, gormstore.WithTx)})
}

// TestAdminConformance runs the whole administration conformance suite, the
// user, import, role, grant, assignment, group and organization parts, against
// the gorm identity store.
func TestAdminConformance(t *testing.T) {
	t.Parallel()

	d := migratedIdentityDB(t)
	store := newIdentityStore(t, d.db)
	factory := func(t *testing.T) admintest.Fixture {
		return adminfix.Fixture{Store: store, DB: d.conn.DB, T: t, StoreAt: func(now time.Time) (adminfix.Store, error) {
			return gormstore.NewIdentityStore(d.db, gormstore.WithClock(adminfix.FixedClock(now)))
		}}
	}

	admintest.RunConformanceSuite(t, factory)

	// The required-audit part, over a database of its own: its last-holder
	// cases need no super-role holder the parts above leave behind. A failing,
	// panicking or timed-out audit sink undoes the write, with the write
	// guards and last-holder protection on or off.
	t.Run("audit", func(t *testing.T) {
		auditDB := migratedIdentityDB(t)
		auditStore := newIdentityStore(t, auditDB.db)
		guard := func(logger *slog.Logger) (adminfix.Store, error) {
			return gormstore.NewIdentityStore(auditDB.db, gormstore.WithWriteGuards(), gormstore.WithLogger(logger))
		}
		protect := func(logger *slog.Logger, ps ...admin.ProtectedPrivilege) (adminfix.Store, error) {
			return gormstore.NewIdentityStore(auditDB.db, gormstore.WithProtectedPrivileges(ps...), gormstore.WithLogger(logger))
		}

		admintest.RunAuditSuite(t, func(t *testing.T) admintest.Fixture {
			return adminfix.Fixture{Store: auditStore, DB: auditDB.conn.DB, T: t, Guard: guard, Protect: protect}
		})
	})
}

// TestAdminLastHolderConformance runs the administration conformance suite's
// last-holder part against the gorm identity store, over a database of its
// own: a super-role holder the other parts leave behind would hold every
// privilege its cases protect.
func TestAdminLastHolderConformance(t *testing.T) {
	t.Parallel()

	d := migratedIdentityDB(t)
	store := newIdentityStore(t, d.db)
	protect := func(logger *slog.Logger, ps ...admin.ProtectedPrivilege) (adminfix.Store, error) {
		return gormstore.NewIdentityStore(d.db, gormstore.WithProtectedPrivileges(ps...), gormstore.WithLogger(logger))
	}
	factory := func(t *testing.T) admintest.Fixture {
		return adminfix.Fixture{Store: store, DB: d.conn.DB, T: t, Protect: protect}
	}

	admintest.RunLastHolderSuite(t, factory)
}

// TestAdminWriteGuardConformance runs the administration conformance suite's
// write-guard part against the gorm identity store built with
// WithWriteGuards, over a database of its own: whether a super-role holder
// exists is a property of the whole database. The guarded store runs on a
// *gorm.DB opened over a second database/sql handle whose actor-role read can
// be made to fail, for the suite's storage-failure case.
func TestAdminWriteGuardConformance(t *testing.T) {
	t.Parallel()

	d := migratedIdentityDB(t)
	store := newIdentityStore(t, d.db)
	faultDB, faults, err := adminfix.OpenRoleFaultDB(t, d.conn.DB, d.conn.DSN, poolSize/2)
	require.NoError(t, err)
	guarded := gormOver(t, faultDB)

	guard := func(logger *slog.Logger) (adminfix.Store, error) {
		return gormstore.NewIdentityStore(guarded, gormstore.WithWriteGuards(), gormstore.WithLogger(logger))
	}

	admintest.RunWriteGuardSuite(t, adminfix.Fixture{Store: store, DB: d.conn.DB, T: t, Guard: guard, RoleFaults: faults})
}

// TestAdminLastHolderWithGuardsConformance runs the last-holder part against
// the gorm identity store built with both WithWriteGuards and
// WithProtectedPrivileges, over a database of its own, so the settled
// last-holder behaviour, "a write that cannot remove a holder does not wait"
// included, is unchanged with the guards on. It runs twice: once with every
// write the suite makes through the protected store under a principal whose
// active role is a stored super role that no user holds (the guards judge it
// and let it through, take the actor's role-row lock, and never make it a
// super-role holder that would hold every privilege the cases protect), and
// once under a system actor, which takes no actor-role lock.
func TestAdminLastHolderWithGuardsConformance(t *testing.T) {
	t.Parallel()

	d := migratedIdentityDB(t)
	store := newIdentityStore(t, d.db)

	const actorRole = "lh-guard-actor"
	_, err := store.CreateRole(t.Context(), admin.Role{Name: actorRole, SuperRole: true})
	require.NoError(t, err)

	actor := &identity.Principal{
		ID:         identity.UserID(freshID(t)),
		Username:   "lh-guard-actor",
		ActiveRole: &identity.AssignedRole{Name: actorRole, Primary: true, SuperRole: true},
	}

	acting := func(act func(context.Context) context.Context) func(*slog.Logger, ...admin.ProtectedPrivilege) (adminfix.Store, error) {
		return func(logger *slog.Logger, ps ...admin.ProtectedPrivilege) (adminfix.Store, error) {
			s, err := gormstore.NewIdentityStore(d.db, gormstore.WithProtectedPrivileges(ps...),
				gormstore.WithWriteGuards(), gormstore.WithLogger(logger))
			if err != nil {
				return nil, err
			}

			return adminfix.ActingStore{FullStore: s, Act: act}, nil
		}
	}

	type testCase struct {
		name string
		act  func(context.Context) context.Context
	}

	cases := []testCase{
		{name: "principal", act: func(ctx context.Context) context.Context { return identity.WithPrincipal(ctx, actor) }},
		{name: "system actor", act: func(ctx context.Context) context.Context {
			return admin.WithSystemActor(ctx, "lh-guard-system")
		}},
	}

	// The two runs share the database, and the suite's cases expect a
	// database no other case writes meanwhile: they run one after another.
	for _, tc := range cases {
		protect := acting(tc.act)
		t.Run(tc.name, func(t *testing.T) {
			admintest.RunLastHolderSuite(t, func(t *testing.T) admintest.Fixture {
				return adminfix.Fixture{Store: store, DB: d.conn.DB, T: t, Protect: protect}
			})
		})
	}
}
