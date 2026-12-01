package gormstore_test

import (
	"log/slog"
	"testing"
	"time"

	"github.com/kartaladev/scrty/admin"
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
