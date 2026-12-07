package sqlstore_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/store/sqlstore"
)

// TestIdentityStore_CanOpenAuditedTx pins the store's admin.AuditTxOpener
// answer: it opens its own audited transaction by default, and cannot once a
// TxResolver is configured, since InAuditedTx then refuses a context the
// resolver reports no transaction for.
func TestIdentityStore_CanOpenAuditedTx(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []sqlstore.Option
		assert func(t *testing.T, got bool)
	}

	cases := []testCase{
		{
			name: "default: the store opens its own transaction",
			assert: func(t *testing.T, got bool) {
				assert.True(t, got)
			},
		},
		{
			name: "a transaction resolver: the store cannot",
			opts: []sqlstore.Option{sqlstore.WithTxResolver(func(context.Context) (sqlstore.DBTX, bool) {
				return nil, false
			})},
			assert: func(t *testing.T, got bool) {
				assert.False(t, got)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// A zero *sql.DB is never used: the answer is the configuration's.
			s, err := sqlstore.NewIdentityStore(new(sql.DB), tc.opts...)
			require.NoError(t, err)

			tc.assert(t, s.CanOpenAuditedTx())
		})
	}
}
