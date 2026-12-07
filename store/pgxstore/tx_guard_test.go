package pgxstore

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scriptedTx is the transaction a guard wraps in these tests: each statement
// runs the function the case gave it, and every call is counted. The methods
// the guard does not guard are promoted from the nil pgx.Tx and never called.
type scriptedTx struct {
	pgx.Tx

	exec     func(ctx context.Context) error
	queryRow func(ctx context.Context) pgx.Row
	query    func(ctx context.Context) (pgx.Rows, error)

	execs, commits, rollbacks atomic.Int32
	// overlap counts statements that began while another was in flight.
	inFlight, overlap atomic.Int32
	// order records the calls the guard made, in order.
	mu    sync.Mutex
	order []string
}

func (s *scriptedTx) note(call string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.order = append(s.order, call)
}

func (s *scriptedTx) Exec(ctx context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
	s.execs.Add(1)

	if s.inFlight.Add(1) > 1 {
		s.overlap.Add(1)
	}
	defer s.inFlight.Add(-1)

	if s.exec == nil {
		return pgconn.CommandTag{}, nil
	}

	return pgconn.CommandTag{}, s.exec(ctx)
}

func (s *scriptedTx) Query(ctx context.Context, _ string, _ ...any) (pgx.Rows, error) {
	return s.query(ctx)
}

func (s *scriptedTx) QueryRow(ctx context.Context, _ string, _ ...any) pgx.Row {
	return s.queryRow(ctx)
}

func (s *scriptedTx) Commit(context.Context) error {
	s.endsInFlight()
	s.note("commit")
	s.commits.Add(1)

	return nil
}

// endsInFlight counts an end that reached the transaction while a statement
// was still running on it, as an overlap.
func (s *scriptedTx) endsInFlight() {
	if s.inFlight.Load() > 0 {
		s.overlap.Add(1)
	}
}

func (s *scriptedTx) Rollback(context.Context) error {
	s.endsInFlight()
	s.note("rollback")
	s.rollbacks.Add(1)

	return nil
}

// scriptedRows is rows the guard hands back to its caller; Close is counted.
// next and onClose, when set, run on Next and on Close; without next, the
// rows have no row.
type scriptedRows struct {
	pgx.Rows

	closed  atomic.Int32
	err     error
	next    func() bool
	onClose func()
}

func (r *scriptedRows) Close() {
	r.closed.Add(1)

	if r.onClose != nil {
		r.onClose()
	}
}

func (r *scriptedRows) Err() error { return r.err }

func (r *scriptedRows) Next() bool {
	if r.next == nil {
		return false
	}

	return r.next()
}

// scriptedRow is a row the guard hands back to its caller.
type scriptedRow struct{ err error }

func (r scriptedRow) Scan(...any) error { return r.err }

// panickingRow is a row whose Scan panics.
type panickingRow struct{}

func (panickingRow) Scan(...any) error { panic("scan panicked") }

// requireTurnFree requires the transaction's turn to be free: a statement
// runs at once instead of waiting for a turn that was never given back.
func requireTurnFree(t *testing.T, g *guardedTx) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	_, err := g.Exec(ctx, "SELECT 'turn'")
	require.NoError(t, err, "the turn must have been given back")
}

// blockedQuery runs a Query on g with ctx on a goroutine of its own, iterates
// and closes its rows, and returns once the scripted statement signalled
// started.
// The error the Query, or else its rows, ended with arrives on the channel.
func blockedQuery(ctx context.Context, t *testing.T, g *guardedTx, started <-chan struct{}) <-chan error {
	t.Helper()

	result := make(chan error, 1)

	go func() {
		rows, err := g.Query(ctx, "SELECT 1")
		if err != nil {
			result <- err

			return
		}

		for rows.Next() {
		}

		rows.Close()
		result <- rows.Err()
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the statement never started")
	}

	return result
}

// startBlocked runs a statement on g with ctx on a goroutine of its own, and
// returns once the scripted statement has signalled started. The error the
// statement ended with arrives on the returned channel.
func startBlocked(ctx context.Context, t *testing.T, g *guardedTx, started <-chan struct{}) <-chan error {
	t.Helper()

	result := make(chan error, 1)

	go func() {
		_, err := g.Exec(ctx, "SELECT 1")
		result <- err
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the statement never started")
	}

	return result
}

// TestGuardedTx's `run` is a stateful script of in-flight statements, the
// table-test exception to a uniform call shape.
func TestGuardedTx(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// owned is whether the guard is the store's own, which cancels on end.
		owned bool
		run   func(t *testing.T, g *guardedTx, s *scriptedTx)
	}

	cases := []testCase{
		{
			name:  "a statement after Rollback fails with pgx.ErrTxClosed and reaches nothing",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				require.NoError(t, g.Rollback(t.Context()))

				_, err := g.Exec(t.Context(), "SELECT 1")
				require.ErrorIs(t, err, pgx.ErrTxClosed)

				_, err = g.Query(t.Context(), "SELECT 1")
				require.ErrorIs(t, err, pgx.ErrTxClosed)

				require.ErrorIs(t, g.QueryRow(t.Context(), "SELECT 1").Scan(), pgx.ErrTxClosed)
				assert.Zero(t, s.execs.Load(), "a refused statement must not reach the transaction")
			},
		},
		{
			name:  "a statement after Commit fails with pgx.ErrTxClosed",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				require.NoError(t, g.Commit(t.Context()))

				_, err := g.Exec(t.Context(), "SELECT 1")
				require.ErrorIs(t, err, pgx.ErrTxClosed)
				assert.Zero(t, s.execs.Load())
			},
		},
		{
			name:  "Rollback after Commit is passed on, as pgx's own is safe to call",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				require.NoError(t, g.Commit(t.Context()))
				require.NoError(t, g.Rollback(t.Context()))

				assert.Equal(t, []string{"commit", "rollback"}, s.order)
			},
		},
		{
			name:  "ending the store's own transaction cancels the statement in flight and then ends it",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				started := make(chan struct{})
				s.exec = func(ctx context.Context) error {
					close(started)
					<-ctx.Done()

					return ctx.Err()
				}

				result := startBlocked(t.Context(), t, g, started)

				require.NoError(t, g.Rollback(context.WithoutCancel(t.Context())))

				err := <-result
				require.ErrorIs(t, err, pgx.ErrTxClosed, "a statement the end cancelled is told the transaction ended")
				assert.NotErrorIs(t, err, context.Canceled)
				assert.Equal(t, []string{"rollback"}, s.order)
				assert.Zero(t, s.overlap.Load(), "the rollback must wait for the statement to give up the connection")
			},
		},
		{
			name:  "Commit with a statement in flight cancels it, waits for it and then commits",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				started := make(chan struct{})
				s.exec = func(ctx context.Context) error {
					close(started)
					<-ctx.Done()

					return ctx.Err()
				}

				result := startBlocked(t.Context(), t, g, started)

				require.NoError(t, g.Commit(context.WithoutCancel(t.Context())))

				err := <-result
				require.ErrorIs(t, err, pgx.ErrTxClosed, "a statement the commit cancelled is told the transaction ended")
				assert.NotErrorIs(t, err, context.Canceled)
				assert.Equal(t, []string{"commit"}, s.order)
				assert.Zero(t, s.overlap.Load(), "the commit must wait for the statement to give up the connection")
			},
		},
		{
			name:  "a Query the end of the store's own transaction cancels fails with pgx.ErrTxClosed",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				started := make(chan struct{})
				s.query = func(ctx context.Context) (pgx.Rows, error) {
					close(started)
					<-ctx.Done()

					// pgx hands back closed rows holding the error with it.
					return &scriptedRows{err: ctx.Err()}, ctx.Err()
				}

				result := blockedQuery(t.Context(), t, g, started)

				require.NoError(t, g.Rollback(context.WithoutCancel(t.Context())))

				err := <-result
				require.ErrorIs(t, err, pgx.ErrTxClosed, "a Query the end cancelled is told the transaction ended")
				assert.NotErrorIs(t, err, context.Canceled)
				assert.Equal(t, []string{"rollback"}, s.order)
			},
		},
		{
			name:  "a Query the end cancels fails with pgx.ErrTxClosed when it hands back no rows",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				started := make(chan struct{})
				s.query = func(ctx context.Context) (pgx.Rows, error) {
					close(started)
					<-ctx.Done()

					return nil, ctx.Err()
				}

				result := blockedQuery(t.Context(), t, g, started)

				require.NoError(t, g.Rollback(context.WithoutCancel(t.Context())))

				err := <-result
				require.ErrorIs(t, err, pgx.ErrTxClosed)
				assert.NotErrorIs(t, err, context.Canceled)
			},
		},
		{
			name:  "rows the end of the store's own transaction cancels report pgx.ErrTxClosed from Err",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				started := make(chan struct{})
				s.query = func(ctx context.Context) (pgx.Rows, error) {
					rows := &scriptedRows{}
					rows.next = func() bool {
						close(started)
						<-ctx.Done()
						rows.err = ctx.Err()

						return false
					}

					return rows, nil
				}

				result := blockedQuery(t.Context(), t, g, started)

				require.NoError(t, g.Rollback(context.WithoutCancel(t.Context())))

				err := <-result
				require.ErrorIs(t, err, pgx.ErrTxClosed, "an iteration the end cancelled is told the transaction ended")
				assert.NotErrorIs(t, err, context.Canceled)
			},
		},
		{
			name:  "rows that failed on their own keep their error when the transaction ends after they closed",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				boom := &pgconn.PgError{Code: "57014"}
				s.query = func(context.Context) (pgx.Rows, error) { return &scriptedRows{err: boom}, nil }

				rows, err := g.Query(t.Context(), "SELECT 1")
				require.NoError(t, err)
				require.False(t, rows.Next())

				require.NoError(t, g.Rollback(t.Context()))

				err = rows.Err()
				require.ErrorIs(t, err, boom, "the end did not cancel the iteration, so its own failure stands")
				assert.NotErrorIs(t, err, pgx.ErrTxClosed)
			},
		},
		{
			name:  "a Query that panics gives the turn back",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				s.query = func(context.Context) (pgx.Rows, error) { panic("query panicked") }

				require.PanicsWithValue(t, "query panicked", func() { _, _ = g.Query(t.Context(), "SELECT 1") })
				requireTurnFree(t, g)
			},
		},
		{
			name:  "a QueryRow that panics gives the turn back",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				s.queryRow = func(context.Context) pgx.Row { panic("query row panicked") }

				require.PanicsWithValue(t, "query row panicked", func() { g.QueryRow(t.Context(), "SELECT 1") })
				requireTurnFree(t, g)
			},
		},
		{
			name:  "rows whose Close panics give the turn back",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				s.query = func(context.Context) (pgx.Rows, error) {
					return &scriptedRows{onClose: func() { panic("close panicked") }}, nil
				}

				rows, err := g.Query(t.Context(), "SELECT 1")
				require.NoError(t, err)

				require.PanicsWithValue(t, "close panicked", rows.Close)
				requireTurnFree(t, g)
			},
		},
		{
			name:  "a statement cancelled by its own context keeps its own error",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				started := make(chan struct{})
				s.exec = func(ctx context.Context) error {
					close(started)
					<-ctx.Done()

					return ctx.Err()
				}

				ctx, cancel := context.WithCancel(t.Context())
				result := startBlocked(ctx, t, g, started)

				cancel()
				require.ErrorIs(t, <-result, context.Canceled)
				require.NoError(t, g.Rollback(t.Context()))
			},
		},
		{
			name: "retiring a caller's transaction waits for the statement in flight and never cancels it",
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				started := make(chan struct{})
				release := make(chan struct{})
				var cancelled atomic.Bool
				s.exec = func(ctx context.Context) error {
					close(started)
					<-release
					cancelled.Store(ctx.Err() != nil)

					return nil
				}

				result := startBlocked(t.Context(), t, g, started)

				retired := make(chan struct{})
				go func() {
					g.retire()
					close(retired)
				}()

				select {
				case <-retired:
					t.Fatal("retire returned while a statement was in flight")
				case <-time.After(100 * time.Millisecond):
				}

				close(release)
				require.NoError(t, <-result)
				<-retired

				assert.False(t, cancelled.Load(), "the caller's connection must not be cancelled under the statement")
				assert.Zero(t, s.rollbacks.Load()+s.commits.Load(), "retiring leaves the transaction to the caller")

				_, err := g.Exec(t.Context(), "SELECT 1")
				require.ErrorIs(t, err, pgx.ErrTxClosed)
			},
		},
		{
			name:  "a statement waiting for its turn gives up when its context ends",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				started := make(chan struct{})
				release := make(chan struct{})
				s.exec = func(context.Context) error {
					close(started)
					<-release

					return nil
				}

				result := startBlocked(t.Context(), t, g, started)

				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()

				_, err := g.Exec(ctx, "SELECT 2")
				require.ErrorIs(t, err, context.DeadlineExceeded)
				assert.Equal(t, int32(1), s.execs.Load(), "the waiting statement must not reach the transaction")

				close(release)
				require.NoError(t, <-result)
			},
		},
		{
			name:  "a statement waiting for its turn reports both the deadline and the cause of its context",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				started := make(chan struct{})
				release := make(chan struct{})
				s.exec = func(context.Context) error {
					close(started)
					<-release

					return nil
				}

				result := startBlocked(t.Context(), t, g, started)

				errCause := errors.New("the bound passed")
				ctx, cancel := context.WithTimeoutCause(t.Context(), 50*time.Millisecond, errCause)
				defer cancel()

				_, err := g.Exec(ctx, "SELECT 2")
				require.ErrorIs(t, err, context.DeadlineExceeded, "a running statement's error wraps ctx.Err(); a waiting one must too")
				require.ErrorIs(t, err, errCause, "the context's cause must stay visible")
				assert.Equal(t, int32(1), s.execs.Load(), "the waiting statement must not reach the transaction")

				close(release)
				require.NoError(t, <-result)
			},
		},
		{
			name:  "statements from several goroutines never overlap on the transaction",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				s.exec = func(context.Context) error {
					time.Sleep(time.Millisecond)

					return nil
				}

				var wg sync.WaitGroup
				for range 8 {
					wg.Add(1)

					go func() {
						defer wg.Done()

						for range 5 {
							_, err := g.Exec(t.Context(), "SELECT 1")
							assert.NoError(t, err)
						}
					}()
				}
				wg.Wait()

				assert.Equal(t, int32(40), s.execs.Load())
				assert.Zero(t, s.overlap.Load(), "two statements ran on the connection at once")
			},
		},
		{
			name:  "rows keep the turn until they are closed, and Close gives it back once",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				rows := &scriptedRows{}
				s.query = func(context.Context) (pgx.Rows, error) { return rows, nil }

				got, err := g.Query(t.Context(), "SELECT 1")
				require.NoError(t, err)

				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()

				_, err = g.Exec(ctx, "SELECT 2")
				require.ErrorIs(t, err, context.DeadlineExceeded, "a statement must wait for open rows")

				got.Close()
				got.Close()

				_, err = g.Exec(t.Context(), "SELECT 3")
				require.NoError(t, err, "closing the rows must give the turn back, exactly once")
			},
		},
		{
			name:  "rows that end by iteration give the turn back",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				s.query = func(context.Context) (pgx.Rows, error) { return &scriptedRows{}, nil }

				got, err := g.Query(t.Context(), "SELECT 1")
				require.NoError(t, err)
				require.False(t, got.Next())

				_, err = g.Exec(t.Context(), "SELECT 2")
				require.NoError(t, err)
			},
		},
		{
			name:  "a row keeps the turn until it is scanned",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				s.queryRow = func(context.Context) pgx.Row { return scriptedRow{} }

				row := g.QueryRow(t.Context(), "SELECT 1")

				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()

				_, err := g.Exec(ctx, "SELECT 2")
				require.ErrorIs(t, err, context.DeadlineExceeded, "a statement must wait for an unscanned row")

				require.NoError(t, row.Scan())

				_, err = g.Exec(t.Context(), "SELECT 3")
				require.NoError(t, err)
			},
		},
		{
			name:  "a row whose Scan fails keeps its error and gives the turn back",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				boom := &pgconn.PgError{Code: "22P02"}
				s.queryRow = func(context.Context) pgx.Row { return scriptedRow{err: boom} }

				require.ErrorIs(t, g.QueryRow(t.Context(), "SELECT 1").Scan(), boom)
				requireTurnFree(t, g)
			},
		},
		{
			name:  "a row whose Scan panics gives the turn back",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				s.queryRow = func(context.Context) pgx.Row { return panickingRow{} }

				row := g.QueryRow(t.Context(), "SELECT 1")
				require.PanicsWithValue(t, "scan panicked", func() { _ = row.Scan() })
				requireTurnFree(t, g)
			},
		},
		{
			name:  "a failing statement keeps its own error and gives the turn back",
			owned: true,
			run: func(t *testing.T, g *guardedTx, s *scriptedTx) {
				boom := &pgconn.PgError{Code: "23505"}
				s.exec = func(context.Context) error { return boom }

				_, err := g.Exec(t.Context(), "SELECT 1")
				require.ErrorIs(t, err, boom)

				s.exec = nil
				_, err = g.Exec(t.Context(), "SELECT 2")
				require.NoError(t, err)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := &scriptedTx{}
			tc.run(t, newGuardedTx(s, tc.owned), s)
		})
	}
}

// ctxRow is a row whose Scan blocks until the context it was started with
// ends, and then fails with the error the case chose.
type ctxRow struct {
	ctx     context.Context
	started chan struct{}
	fail    error
}

func (r ctxRow) Scan(...any) error {
	close(r.started)
	<-r.ctx.Done()

	return r.fail
}

func TestGuardedTx_EndedTranslation(t *testing.T) {
	t.Parallel()

	// A statement is started on the guard and blocks until its context ends,
	// then fails with fail. The statements differ in where the failure shows.
	type statement func(ctx context.Context, t *testing.T, g *guardedTx, s *scriptedTx, fail error) <-chan error

	execStatement := func(ctx context.Context, t *testing.T, g *guardedTx, s *scriptedTx, fail error) <-chan error {
		started := make(chan struct{})
		s.exec = func(ctx context.Context) error {
			close(started)
			<-ctx.Done()

			return fail
		}

		return startBlocked(ctx, t, g, started)
	}
	queryStatement := func(ctx context.Context, t *testing.T, g *guardedTx, s *scriptedTx, fail error) <-chan error {
		started := make(chan struct{})
		s.query = func(ctx context.Context) (pgx.Rows, error) {
			close(started)
			<-ctx.Done()

			return nil, fail
		}

		return blockedQuery(ctx, t, g, started)
	}
	rowsStatement := func(ctx context.Context, t *testing.T, g *guardedTx, s *scriptedTx, fail error) <-chan error {
		started := make(chan struct{})
		s.query = func(ctx context.Context) (pgx.Rows, error) {
			rows := &scriptedRows{}
			rows.next = func() bool {
				close(started)
				<-ctx.Done()
				rows.err = fail

				return false
			}

			return rows, nil
		}

		return blockedQuery(ctx, t, g, started)
	}
	rowStatement := func(ctx context.Context, t *testing.T, g *guardedTx, s *scriptedTx, fail error) <-chan error {
		started := make(chan struct{})
		s.queryRow = func(ctx context.Context) pgx.Row { return ctxRow{ctx: ctx, started: started, fail: fail} }

		result := make(chan error, 1)
		go func() { result <- g.QueryRow(ctx, "SELECT 1").Scan() }()

		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("the statement never started")
		}

		return result
	}

	unique := &pgconn.PgError{Code: "23505"}

	type testCase struct {
		name      string
		statement statement
		// fail is what the statement fails with once its context ends.
		fail error
		// callerCancels cancels the caller's own context before the
		// transaction ends, instead of letting the end cancel it.
		callerCancels bool
		assert        func(t *testing.T, err error)
	}

	keepsOwn := func(t *testing.T, err error) {
		require.ErrorIs(t, err, unique, "the statement's own failure stands")
		assert.NotErrorIs(t, err, pgx.ErrTxClosed)
	}
	endedUnder := func(t *testing.T, err error) {
		require.ErrorIs(t, err, pgx.ErrTxClosed, "a statement the end cancelled is told the transaction ended")
		assert.NotErrorIs(t, err, context.Canceled)
	}

	cases := []testCase{
		{name: "Exec: own server error arriving after the end keeps its error", statement: execStatement, fail: unique, assert: keepsOwn},
		{name: "Exec: cancellation after the end is pgx.ErrTxClosed", statement: execStatement, fail: context.Canceled, assert: endedUnder},
		{name: "Exec: wrapped cancellation after the end is pgx.ErrTxClosed", statement: execStatement, fail: fmt.Errorf("conn: %w", context.Canceled), assert: endedUnder},
		{
			name: "Exec: the caller's own cancellation before the end stays the caller's cancellation", statement: execStatement,
			fail: context.Canceled, callerCancels: true,
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, context.Canceled)
				assert.NotErrorIs(t, err, pgx.ErrTxClosed)
			},
		},
		{name: "Query: own server error arriving after the end keeps its error", statement: queryStatement, fail: unique, assert: keepsOwn},
		{name: "Query: cancellation after the end is pgx.ErrTxClosed", statement: queryStatement, fail: context.Canceled, assert: endedUnder},
		{name: "Rows.Err: own server error arriving after the end keeps its error", statement: rowsStatement, fail: unique, assert: keepsOwn},
		{name: "Rows.Err: cancellation after the end is pgx.ErrTxClosed", statement: rowsStatement, fail: context.Canceled, assert: endedUnder},
		{name: "Row.Scan: own server error arriving after the end keeps its error", statement: rowStatement, fail: unique, assert: keepsOwn},
		{name: "Row.Scan: cancellation after the end is pgx.ErrTxClosed", statement: rowStatement, fail: context.Canceled, assert: endedUnder},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := &scriptedTx{}
			g := newGuardedTx(s, true)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			result := tc.statement(ctx, t, g, s, tc.fail)

			if tc.callerCancels {
				cancel()
			}

			require.NoError(t, g.Rollback(context.WithoutCancel(t.Context())))

			tc.assert(t, <-result)
		})
	}
}
