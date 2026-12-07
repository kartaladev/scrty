package pgxstore

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// guardedTx lets a pgx transaction be used from more than one goroutine,
// one statement at a time, and refuses every statement once the transaction
// is finished. pgx's own transaction type allows neither: it must be used by
// one goroutine at a time, and a statement racing its Commit or Rollback is a
// data race on the connection, not an error.
//
// The audit hard bound needs it. When the audit timeout passes, the admin
// service stops waiting for its sink and the store rolls the write back, while
// the sink's goroutine lives on and may still run a statement through the
// context it was given. The guard makes that outcome defined: the statement
// in flight either finishes before the transaction ends or is cancelled, and
// a statement started after it ends fails with pgx.ErrTxClosed, as a read
// through any finished pgx transaction does.
//
// The guard serialises on a turn, and an unscanned QueryRow or unclosed Rows
// holds that turn, as it holds the connection in pgx itself: Commit and
// Rollback wait until the row is read or the rows are closed. The store's own
// reads always scan or close, so only a consumer's own code run inside the
// audited call, which does not release its rows, can make the end wait.
//
// The store runs only Exec, Query and QueryRow on a transaction it finds on
// a context; those three are guarded, as are Commit and Rollback. The other
// pgx.Tx methods are promoted from the wrapped transaction unguarded, and the
// store never calls them.
type guardedTx struct {
	pgx.Tx

	// cancelsOnEnd says the transaction is the store's own: ending it cancels
	// the statement in flight, which ends the connection that runs it and so
	// frees the locks the statement waits for. A caller's transaction is not
	// the store's to cancel inside, since that would end the caller's
	// connection; the statement in flight is then waited for.
	cancelsOnEnd bool

	// turn is the statement's turn on the connection: a token a statement
	// takes when it starts and gives back when it ends, a Query's rows
	// included, which end at Close. It is a channel so that a statement
	// waiting for its turn gives up when its context ends.
	turn chan struct{}

	mu     sync.Mutex
	done   bool
	cancel context.CancelCauseFunc
}

// errTxEnded is the cause end cancels the statement in flight with. It tells
// a statement the end cancelled from one whose context ended, or whose turn
// was simply given back.
var errTxEnded = errors.New("pgxstore: the transaction ended under the statement")

// newGuardedTx guards tx. cancelsOnEnd is true for a transaction the store
// began itself.
func newGuardedTx(tx pgx.Tx, cancelsOnEnd bool) *guardedTx {
	return &guardedTx{Tx: tx, cancelsOnEnd: cancelsOnEnd, turn: make(chan struct{}, 1)}
}

// ctxFailure is the error of a statement whose context ended before it ran. It
// wraps ctx.Err(), as a running pgx statement's error does, so that
// errors.Is(err, context.DeadlineExceeded) holds; when the context was ended
// with a cause that differs from ctx.Err(), the cause is wrapped too, so it
// stays visible.
func ctxFailure(ctx context.Context) error {
	err, cause := ctx.Err(), context.Cause(ctx)
	switch {
	case cause == nil:
		return err
	case errors.Is(cause, err):
		// The cause is, or already wraps, ctx.Err().
		return cause
	}

	return fmt.Errorf("%w: %w", err, cause)
}

// admit waits for the statement's turn and returns the context it runs with,
// which ending the transaction cancels when the guard is the store's own. It
// fails with pgx.ErrTxClosed when the transaction has ended, and with the
// context's error, and its cause when that differs, when ctx ends before the
// turn comes.
func (g *guardedTx) admit(ctx context.Context) (opCtx context.Context, err error) {
	select {
	case g.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ctxFailure(ctx)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.done {
		<-g.turn

		return nil, pgx.ErrTxClosed
	}

	opCtx, g.cancel = context.WithCancelCause(ctx)

	return opCtx, nil
}

// ended translates err, the failure of a statement that ran with opCtx, a
// context admit derived from ctx. When the statement failed because ending
// the transaction cancelled it while it held its turn, and not because its own
// context ended, the failure is pgx.ErrTxClosed: the transaction ended under
// the statement, which is what a statement started a moment later is told.
// Only a cancellation is rewritten: a statement's own failure, a server error
// that arrived just before the end cancelled it included, is returned as it
// came, as is any failure read after the turn was given back (release cancels
// opCtx too, but not with errTxEnded, so a transaction that ends later does
// not rewrite the statement's own failure).
func (g *guardedTx) ended(ctx, opCtx context.Context, err error) error {
	if err == nil || ctx.Err() != nil {
		return err
	}

	if errors.Is(err, context.Canceled) && errors.Is(context.Cause(opCtx), errTxEnded) {
		return pgx.ErrTxClosed
	}

	return err
}

// release gives back the statement's turn.
func (g *guardedTx) release() {
	g.mu.Lock()
	cancel := g.cancel
	g.cancel = nil
	g.mu.Unlock()

	if cancel != nil {
		cancel(nil)
	}

	<-g.turn
}

// end marks the transaction finished, so no further statement starts, cancels
// the statement in flight when the guard is the store's own, and waits for
// that statement to give up its turn. The turn is then the caller's, and it
// is given back by the caller's release.
func (g *guardedTx) end() {
	g.mu.Lock()
	g.done = true

	if g.cancelsOnEnd && g.cancel != nil {
		g.cancel(errTxEnded)
	}
	g.mu.Unlock()

	g.turn <- struct{}{}
}

// retire stops the guard of a caller's transaction from admitting statements,
// once the savepoint the audited call ran under is closed, without ending the
// transaction: the caller still owns it. A statement an abandoned sink starts
// later fails with pgx.ErrTxClosed instead of racing the caller's own use. It
// waits for a statement still in flight to finish.
func (g *guardedTx) retire() {
	g.end()
	<-g.turn
}

// Exec runs the statement, once the previous one has ended.
func (g *guardedTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	opCtx, err := g.admit(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	defer g.release()

	tag, err := g.Tx.Exec(opCtx, sql, args...)

	return tag, g.ended(ctx, opCtx, err)
}

// Query runs the statement, once the previous one has ended. The returned
// rows keep the transaction's turn until they are closed. A failure is
// translated as ended describes; a panic in the wrapped Query gives the turn
// back and goes on.
func (g *guardedTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	opCtx, err := g.admit(ctx)
	if err != nil {
		return nil, err
	}

	// handed is whether the rows took the turn over; until they do, it is
	// given back on the way out, a panic included.
	handed := false
	defer func() {
		if !handed {
			g.release()
		}
	}()

	rows, err := g.Tx.Query(opCtx, sql, args...)
	// Translated before the turn is given back, which cancels opCtx too.
	err = g.ended(ctx, opCtx, err)

	if rows == nil {
		return nil, err
	}

	r := &guardedRows{Rows: rows, g: g, ctx: ctx, opCtx: opCtx}
	handed = true

	if err != nil {
		// pgx hands back closed rows holding the error; they have nothing
		// to keep the turn for.
		r.Close()
	}

	return r, err
}

// QueryRow runs the statement, once the previous one has ended. The returned
// row keeps the transaction's turn until it is scanned. A panic in the wrapped
// QueryRow gives the turn back and goes on.
func (g *guardedTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	opCtx, err := g.admit(ctx)
	if err != nil {
		return failedRow{err}
	}

	// handed is whether the row took the turn over; until it does, it is
	// given back on the way out, a panic included.
	handed := false
	defer func() {
		if !handed {
			g.release()
		}
	}()

	row := g.Tx.QueryRow(opCtx, sql, args...)
	handed = true

	return &guardedRow{Row: row, g: g, ctx: ctx, opCtx: opCtx}
}

// Commit ends the guard, as end describes, and commits the transaction.
func (g *guardedTx) Commit(ctx context.Context) error {
	g.end()
	defer g.release()

	return g.Tx.Commit(ctx)
}

// Rollback ends the guard, as end describes, and rolls the transaction back.
// It is safe to call after Commit, as pgx's own is.
func (g *guardedTx) Rollback(ctx context.Context) error {
	g.end()
	defer g.release()

	return g.Tx.Rollback(ctx)
}

var (
	_ pgx.Tx   = (*guardedTx)(nil)
	_ pgx.Rows = (*guardedRows)(nil)
	_ pgx.Row  = (*guardedRow)(nil)
)

// guardedRows gives back the transaction's turn when the rows are closed.
type guardedRows struct {
	pgx.Rows

	g *guardedTx
	// ctx and opCtx belong to the one statement that made the rows, not to a
	// call chain: Err reads them later, after the statement's call returned,
	// to tell its own failure from the transaction ending under it.
	ctx, opCtx context.Context
	once       sync.Once
}

// Err returns the failure that ended the iteration, as guardedTx.ended
// translates it: pgx.ErrTxClosed only when ending the transaction cancelled
// the iteration while the rows held the turn.
func (r *guardedRows) Err() error {
	return r.g.ended(r.ctx, r.opCtx, r.Rows.Err())
}

// Next advances to the next row, and closes the rows after the last, as pgx's
// own do, which gives the turn back.
func (r *guardedRows) Next() bool {
	if r.Rows.Next() {
		return true
	}

	r.Close()

	return false
}

// Close closes the rows and gives the transaction's turn back, once, even
// when closing the rows panics.
func (r *guardedRows) Close() {
	defer r.once.Do(r.g.release)

	r.Rows.Close()
}

// guardedRow gives back the transaction's turn when the row is scanned.
type guardedRow struct {
	pgx.Row

	g *guardedTx
	// ctx and opCtx belong to the one statement that made the row, not to a
	// call chain: Scan reads them after the statement's call returned,
	// to tell its own failure from the transaction ending under it.
	ctx, opCtx context.Context
	once       sync.Once
}

// Scan reads the row, then gives the transaction's turn back, whatever Scan
// returned, a panic included.
func (r *guardedRow) Scan(dest ...any) error {
	defer r.once.Do(r.g.release)

	return r.g.ended(r.ctx, r.opCtx, r.Row.Scan(dest...))
}

// failedRow is the row of a statement the guard refused.
type failedRow struct{ err error }

// Scan returns the refusal.
func (r failedRow) Scan(...any) error { return r.err }
