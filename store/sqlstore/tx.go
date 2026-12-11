package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/internal/storekit"
	"github.com/kartaladev/scrty/store"
)

// DBTX is the subset of *sql.DB and *sql.Tx a store runs its statements on.
// Both satisfy it, as does any consumer handle offering the same three methods,
// which is what a TxResolver returns.
//
//go:generate mockgen -source=tx.go -package=sqlstore -destination=tx_mock_test.go -typed
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// TxResolver reports the transaction a store should run an operation on, given
// the operation's context. It reports false when there is none, and the store
// then uses the *sql.DB it was constructed with.
//
// A resolver that reports true must return a non-nil handle. When it reports
// true with a nil handle, including an interface holding a nil pointer, the
// store runs no statement and returns an error wrapping ErrNilTransaction,
// rather than panicking or falling back to its *sql.DB: the resolver said the
// operation belongs to a transaction, and running it outside one would detach
// it from the caller's commit or rollback.
//
// A consumer whose transaction manager already carries the current transaction
// in the context supplies one with WithTxResolver, so the transaction needs no
// second attachment through WithTx.
//
// A resolver that reports a *sql.DB or a *sql.Conn makes the operation fail
// with an error wrapping ErrNotATransaction, and run no statement. An opaque
// wrapper over a pool is caught by the operations that depend on a transaction
// for their atomicity (the bounded inserts of one-time tokens and passkey
// credentials), which probe it with a savepoint.
type TxResolver func(ctx context.Context) (DBTX, bool)

// txKey is the context key WithTx attaches under. It is unexported and belongs
// to this package alone, so a transaction another backend attaches is never
// seen by these stores, and theirs never sees this one.
type txKey struct{}

// WithTx returns a copy of ctx carrying tx, so that every store in this package
// runs operations made with that context inside tx. The stores never commit or
// roll back tx: its outcome belongs to the caller, and so does the outcome of
// every store write made inside it.
//
// A nil tx attaches nothing: ctx is returned unchanged, so a transaction an
// outer WithTx attached still applies. A store configured with WithTxResolver
// ignores what WithTx attached and asks its resolver instead.
//
// A transaction attached for another backend (the pgx or gorm adapters) is
// invisible to these stores, and this one is invisible to theirs.
//
// Limit: a refusal (an already-consumed token, a duplicate link, a stale save)
// is reported without a failed statement, so it never aborts tx. Any statement
// a store runs inside tx that fails for an unexpected reason does abort it, as
// PostgreSQL defines: a read (for example one cancelled by a statement timeout)
// as much as a write. Every later statement in tx then fails, and tx can only
// be rolled back.
func WithTx(ctx context.Context, tx *sql.Tx) context.Context {
	if tx == nil {
		return ctx
	}

	return context.WithValue(ctx, txKey{}, tx)
}

// conn resolves the handle an operation on ctx runs on: the resolver's
// transaction when a resolver is configured and reports one, otherwise the
// transaction WithTx attached, when no resolver is configured, otherwise the
// base handle. A configured resolver replaces the context lookup entirely, so
// its false means the base handle even with a transaction attached.
//
// ambient reports that the handle is a caller's transaction, whichever way it
// was supplied. tx is that transaction when it is a *sql.Tx, and nil otherwise:
// a resolver may hand back a handle of its own type.
//
// A resolver reporting a transaction with a nil handle yields ErrNilTransaction
// and no handle; the calling store wraps it with its operation name and runs no
// statement. A resolver reporting a *sql.DB or a *sql.Conn yields
// ErrNotATransaction and no handle, on the same terms.
func (c *config) conn(ctx context.Context) (q DBTX, tx *sql.Tx, ambient bool, err error) {
	q, tx, ambient, err = c.resolveConn(ctx)
	if err != nil {
		return nil, nil, false, err
	}

	return c.boundTo(q), tx, ambient, nil
}

// resolveConn is conn's resolution, before the handle is bound to the store's table.
func (c *config) resolveConn(ctx context.Context) (q DBTX, tx *sql.Tx, ambient bool, err error) {
	if c.resolver != nil {
		h, ok := c.resolver(ctx)
		if !ok {
			return c.base, nil, false, nil
		}
		if nilcheck.IsNil(h) {
			return nil, nil, false, ErrNilTransaction
		}

		switch h.(type) {
		case *sql.DB, *sql.Conn:
			return nil, nil, false, ErrNotATransaction
		}

		t, _ := h.(*sql.Tx)

		return h, t, true, nil
	}

	if t, ok := ctx.Value(txKey{}).(*sql.Tx); ok {
		return t, t, true, nil
	}

	return c.base, nil, false, nil
}

// ErrIsolationTooStrong is wrapped by the error an operation returns when it
// is run inside a caller's transaction whose isolation is stronger than READ
// COMMITTED, and its guarantee depends on READ COMMITTED. It is
// store.ErrIsolationTooStrong under this package's name, so errors.Is
// matches either, and the error names the isolation it found. The operation
// writes nothing, and the caller's transaction stays usable. The operations
// that refuse are RecoveryCodeStore.ReplaceSet, AttemptStore.AddStreakFailure,
// OneTimeStore.InsertWithin, PasskeyCredentialStore.InsertWithin, and
// IdentityStore.DeleteGroup and IdentityStore.DeleteOrganization, whose
// reference check must see a reference committed while the deletion waited
// for its row lock. With WithWriteGuards on, every guarded write refuses it
// too: every administration-port write except the reservation purge, and an
// identity-port update naming roles. Every other operation joins a caller's
// transaction at any isolation. There is no option to relax it: a store
// cannot change a transaction's isolation once it has begun, so a consumer
// whose own work needs a stronger isolation runs these operations outside
// that transaction.
var ErrIsolationTooStrong = store.ErrIsolationTooStrong

// beginReadCommitted begins a transaction of the store's own on its *sql.DB
// at READ COMMITTED, whatever the database's or the role's default isolation
// is. The isolation travels in the BEGIN itself (the driver sends BEGIN
// ISOLATION LEVEL READ COMMITTED), so setting it costs no round trip of its
// own. A failure to begin is returned as the driver gave it.
func (c *config) beginReadCommitted(ctx context.Context) (*sql.Tx, error) {
	return beginReadCommitted(ctx, c.base)
}

// beginReadCommitted is config.beginReadCommitted on db, for the limiter,
// which has no store config.
func beginReadCommitted(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	return db.BeginTx(ctx, readCommittedTx)
}

// readCommittedTx are the options every transaction a store begins for
// itself is begun with.
var readCommittedTx = &sql.TxOptions{Isolation: sql.LevelReadCommitted}

// readCommitted runs fn in a READ COMMITTED transaction of the store's own,
// begun by beginReadCommitted, and commits it when fn succeeds. It is rolled
// back on every other way out, a panic in fn included, so the transaction and
// its locks never outlive the call. fn's error is returned as it is; a
// failure to begin or commit as the driver gave it.
func (c *config) readCommitted(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := c.beginReadCommitted(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := fn(tx); err != nil {
		return err
	}

	return tx.Commit()
}

// requireReadCommitted reads the isolation of q, a caller's transaction, and
// refuses one stronger than READ COMMITTED with an error wrapping
// ErrIsolationTooStrong and naming the isolation found. The read is a plain
// SELECT, so a refusal leaves the transaction usable. A failure to read is
// returned as the driver gave it.
func (c *config) requireReadCommitted(ctx context.Context, q DBTX) error {
	var level string
	if err := q.QueryRowContext(ctx, pgschema.CurrentIsolation).Scan(&level); err != nil {
		return err
	}
	if !pgschema.ReadCommittedOrWeaker(level) {
		return fmt.Errorf("%w: it runs at %s", ErrIsolationTooStrong, level)
	}

	return nil
}

// notInTransactionState is the SQLSTATE PostgreSQL reports for a statement that
// is only valid inside a transaction block, such as SAVEPOINT, run outside one.
const notInTransactionState = "25P01"

// noTransaction reports whether err, a failed SAVEPOINT, is PostgreSQL saying
// the handle is in no transaction block (SQLSTATE 25P01), whatever wraps it.
func noTransaction(err error) bool {
	var st storekit.SQLStater

	return errors.As(err, &st) && st.SQLState() == notInTransactionState
}

// requireTransaction refuses a handle that is not a transaction, for the
// operations whose atomicity depends on one: those that take a
// transaction-scoped lock and decide under it. tx is the *sql.Tx conn found,
// which needs no probe. An opaque handle (a consumer's own DBTX) is probed
// with a SAVEPOINT, which PostgreSQL accepts only inside a transaction block,
// and the savepoint is released again. A refusal is ErrNotATransaction; a
// probe that fails for any other reason, a failed release included, is
// returned as the driver gave it, never taken for a refusal.
func requireTransaction(ctx context.Context, q DBTX, tx *sql.Tx) error {
	if tx != nil {
		return nil
	}

	if _, err := q.ExecContext(ctx, "SAVEPOINT scrty_tx_probe"); err != nil {
		if noTransaction(err) {
			return ErrNotATransaction
		}

		return err
	}
	if _, err := q.ExecContext(ctx, "RELEASE SAVEPOINT scrty_tx_probe"); err != nil {
		return err
	}

	return nil
}
