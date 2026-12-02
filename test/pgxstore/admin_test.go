package pgxstore_test

import (
	"log/slog"
	"testing"
	"time"

	"github.com/kartaladev/scrty/admin"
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
