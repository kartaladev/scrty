package test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setLimiterRepeatableReadDefault makes REPEATABLE READ the default isolation
// of conn's database, as a consumer's database or role may. It applies to
// sessions opened after it.
func setLimiterRepeatableReadDefault(t *testing.T, conn PostgresConn) {
	t.Helper()

	var stmt string
	require.NoError(t, conn.DB.QueryRowContext(t.Context(),
		`SELECT format('ALTER DATABASE %I SET default_transaction_isolation = %L', current_database(), 'repeatable read')`,
	).Scan(&stmt))
	_, err := conn.DB.ExecContext(t.Context(), stmt)
	require.NoError(t, err)
}

// TestPGLimiter_PruneSucceedsUnderARepeatableReadDefault: the prune runs each
// batch at READ COMMITTED whatever the database's default is. A batch at
// REPEATABLE READ fails with a serialization failure (SQLSTATE 40001) when a
// record updates one of its victims after the batch's snapshot, and the prune
// would then fail on a busy key instead of keeping or removing it.
func TestPGLimiter_PruneSucceedsUnderARepeatableReadDefault(t *testing.T) {
	t.Parallel()

	const (
		keys   = 1500
		rounds = 12
		touch  = 4
	)

	for _, b := range []pgBackend{sqlstoreBackend, pgxBackend} {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			conn := migratedLimiterDB(t)
			// The harness handle was opened before the default changed, so it
			// stays READ COMMITTED: it seeds the keys and plays the records.
			setLimiterRepeatableReadDefault(t, conn)
			fresh, err := sql.Open("pgx", conn.DSN)
			require.NoError(t, err)
			t.Cleanup(func() { _ = fresh.Close() })
			var level string
			require.NoError(t, fresh.QueryRowContext(t.Context(), `SHOW default_transaction_isolation`).Scan(&level))
			require.Equal(t, "repeatable read", level, "the fixture's default isolation did not change")

			f := pruneFactory(t, b, PostgresConn{DB: fresh, DSN: conn.DSN}, pruneFactoryOptions{batch: 100})
			ns := pgScopedNamespace(t, "rr-prune")

			for round := range rounds {
				_, err := conn.DB.ExecContext(t.Context(), `
INSERT INTO scrty_rate_limit_buckets (namespace, key, stamps, newest_at, longest_window_us)
SELECT $1, 'k' || g, ARRAY['2020-01-01T00:00:00Z'::timestamptz], '2020-01-01T00:00:00Z', 60000000
FROM generate_series(1, $2::int) AS g`, ns, keys)
				require.NoError(t, err)

				// Records that touch idle keys while the prune runs: each is a
				// new version of a victim, committed after the batch's snapshot.
				ctx, stop := context.WithCancel(t.Context())
				var wg sync.WaitGroup
				for w := range touch {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for i := w; ctx.Err() == nil; i = (i + touch) % keys {
							_, _ = conn.DB.ExecContext(ctx, `UPDATE scrty_rate_limit_buckets SET newest_at = newest_at
WHERE namespace = $1 AND key = $2`, ns, fmt.Sprintf("k%d", i+1))
						}
					}()
				}

				removed, err := f.Prune(t.Context())
				stop()
				wg.Wait()

				if err != nil {
					var coded interface{ SQLState() string }
					state := "none"
					if errors.As(err, &coded) {
						state = coded.SQLState()
					}
					require.NoError(t, err, "round %d: the prune failed under a REPEATABLE READ default (SQLSTATE %s)", round, state)
				}
				var left int
				require.NoError(t, conn.DB.QueryRowContext(t.Context(),
					`SELECT count(*) FROM scrty_rate_limit_buckets WHERE namespace = $1`, ns).Scan(&left))
				_, err = conn.DB.ExecContext(t.Context(), `DELETE FROM scrty_rate_limit_buckets WHERE namespace = $1`, ns)
				require.NoError(t, err)
				assert.Positive(t, removed, "round %d: the prune removed no key", round)
				assert.Equal(t, keys, removed+left, "round %d: the keys removed and kept do not add up", round)
			}
		})
	}
}
