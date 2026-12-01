package pgxstore_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/store/pgxstore"
	"github.com/kartaladev/scrty/test/internal/adminfix"
	"github.com/kartaladev/scrty/test/storetest"
)

// newGroupBackend is the pgx identity store over a migrated database of its
// own, with a way to open a caller's transaction and to see a write blocked on
// a row lock.
func newGroupBackend(t *testing.T) adminfix.GroupBackend {
	t.Helper()

	db := migratedIdentity(t)

	return adminfix.GroupBackend{
		Store: newIdentityStore(t, db.Pool),
		Begin: func(t *testing.T, isolation storetest.Isolation) storetest.CallerTx {
			t.Helper()

			level := pgx.ReadCommitted
			if isolation == storetest.RepeatableRead {
				level = pgx.RepeatableRead
			}
			tx, err := db.Pool.BeginTx(t.Context(), pgx.TxOptions{IsoLevel: level})
			require.NoError(t, err)
			end := context.WithoutCancel(t.Context())
			t.Cleanup(func() { _ = tx.Rollback(end) })

			return storetest.CallerTx{
				Ctx: pgxstore.WithTx(t.Context(), tx),
				Probe: func() error {
					_, err := tx.Exec(t.Context(), "SELECT 1")
					return err
				},
				Commit:   func() error { return tx.Commit(end) },
				Rollback: func() error { return tx.Rollback(end) },
			}
		},
		Raw:     db.DB,
		Refused: pgxstore.ErrIsolationTooStrong,
	}
}

// TestAdminGroupStore runs the backend-specific group and organization store
// cases (adminfix.RunGroupStoreCases) against the pgx identity store.
func TestAdminGroupStore(t *testing.T) {
	t.Parallel()

	adminfix.RunGroupStoreCases(t, newGroupBackend)
}
