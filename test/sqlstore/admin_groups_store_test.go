package sqlstore_test

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/store/sqlstore"
	"github.com/kartaladev/scrty/test/internal/adminfix"
	"github.com/kartaladev/scrty/test/storetest"
)

// newGroupBackend is the database/sql identity store over a migrated database
// of its own, with a way to open a caller's transaction and to see a write
// blocked on a row lock.
func newGroupBackend(t *testing.T) adminfix.GroupBackend {
	t.Helper()

	conn := migratedIdentityDB(t)

	return adminfix.GroupBackend{
		Store: newIdentityStore(t, conn.DB),
		Begin: func(t *testing.T, isolation storetest.Isolation) storetest.CallerTx {
			t.Helper()

			level := sql.LevelReadCommitted
			if isolation == storetest.RepeatableRead {
				level = sql.LevelRepeatableRead
			}
			tx, err := conn.DB.BeginTx(t.Context(), &sql.TxOptions{Isolation: level})
			require.NoError(t, err)
			t.Cleanup(func() { _ = tx.Rollback() })

			return storetest.CallerTx{
				Ctx: sqlstore.WithTx(t.Context(), tx),
				Probe: func() error {
					_, err := tx.ExecContext(t.Context(), "SELECT 1")
					return err
				},
				Commit:   tx.Commit,
				Rollback: tx.Rollback,
			}
		},
		Raw:     conn.DB,
		Refused: sqlstore.ErrIsolationTooStrong,
	}
}

// TestAdminGroupStore runs the backend-specific group and organization store
// cases (adminfix.RunGroupStoreCases) against the database/sql identity store.
func TestAdminGroupStore(t *testing.T) {
	t.Parallel()

	adminfix.RunGroupStoreCases(t, newGroupBackend)
}
