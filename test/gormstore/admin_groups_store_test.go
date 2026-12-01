package gormstore_test

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/store/gormstore"
	"github.com/kartaladev/scrty/test/internal/adminfix"
	"github.com/kartaladev/scrty/test/storetest"
)

// newGroupBackend is the gorm identity store over a migrated database of its
// own, with a way to open a caller's transaction and to see a write blocked on
// a row lock.
func newGroupBackend(t *testing.T) adminfix.GroupBackend {
	t.Helper()

	d := migratedIdentityDB(t)

	return adminfix.GroupBackend{
		Store: newIdentityStore(t, d.db),
		Begin: func(t *testing.T, isolation storetest.Isolation) storetest.CallerTx {
			t.Helper()

			level := sql.LevelReadCommitted
			if isolation == storetest.RepeatableRead {
				level = sql.LevelRepeatableRead
			}
			tx := d.db.WithContext(t.Context()).Begin(&sql.TxOptions{Isolation: level})
			require.NoError(t, tx.Error)
			t.Cleanup(func() { tx.Rollback() })

			return storetest.CallerTx{
				Ctx:      gormstore.WithTx(t.Context(), tx),
				Probe:    func() error { return tx.Exec("SELECT 1").Error },
				Commit:   func() error { return tx.Commit().Error },
				Rollback: func() error { return tx.Rollback().Error },
			}
		},
		Raw:     d.conn.DB,
		Refused: gormstore.ErrIsolationTooStrong,
	}
}

// TestAdminGroupStore runs the backend-specific group and organization store
// cases (adminfix.RunGroupStoreCases) against the gorm identity store.
func TestAdminGroupStore(t *testing.T) {
	t.Parallel()

	adminfix.RunGroupStoreCases(t, newGroupBackend)
}
