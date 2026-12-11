package gormstore

import (
	"context"
	"database/sql"
	"fmt"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/store"
)

// TxResolver reports the transaction a store should run an operation on, given
// the operation's context. It reports false when there is none, and the store
// then uses the *gorm.DB it was constructed with.
//
// A resolver that reports true must return a non-nil handle. When it reports
// true with a nil handle, the store runs no statement and returns an error
// wrapping ErrNilTransaction, rather than panicking or falling back to its
// *gorm.DB: the resolver said the operation belongs to a transaction, and
// running it outside one would detach it from the caller's commit or rollback.
//
// A consumer whose transaction manager already carries the current transaction
// in the context supplies one with WithTxResolver, so the transaction needs no
// second attachment through WithTx.
//
// A handle the resolver returns that already carries an error, such as a
// transaction whose Begin failed, makes the store operation return that error,
// wrapped with the operation name, and run no statement.
//
// A handle the resolver reports that is not a transaction (a *gorm.DB on a
// pool) makes every store operation fail with an error wrapping
// ErrNotATransaction, and run no statement.
type TxResolver func(ctx context.Context) (*gorm.DB, bool)

// txKey is the context key WithTx attaches under. It is unexported and belongs
// to this package alone, so a transaction another backend attaches is never
// seen by these stores, and theirs never sees this one.
type txKey struct{}

// WithTx returns a copy of ctx carrying tx, a transaction begun on a *gorm.DB
// (db.Begin(), or the handle db.Transaction hands its function), so that every
// store in this package runs operations made with that context inside tx. The
// stores never commit or roll back tx: its outcome belongs to the caller, and
// so does the outcome of every store write made inside it.
//
// The stores run on tx's connection, with tx's handle configuration: its
// gorm.Config, such as DefaultContextTimeout, and its callbacks and plugins.
// Statement state chained on tx (conditions, a model, selected columns) and
// its logger do not carry into their statements.
//
// A nil tx attaches nothing: ctx is returned unchanged, so a transaction an
// outer WithTx attached still applies. A store configured with WithTxResolver
// ignores what WithTx attached and asks its resolver instead.
//
// A transaction attached for another backend (package sqlstore, or the pgx
// adapter) is invisible to these stores, and this one is invisible to theirs.
//
// A tx that already carries an error, such as a transaction whose Begin
// failed, makes the store operation return that error, wrapped with the
// operation name, and run no statement.
//
// Limit: a refusal (an already-consumed token, a duplicate identifier, a stale
// save) is reported without a failed statement, so it never aborts tx. Any
// statement a store runs inside tx that fails for an unexpected reason does
// abort it, as PostgreSQL defines: a read (for example one cancelled by a
// statement timeout) as much as a write. Every later statement in tx then
// fails, and tx can only be rolled back.
func WithTx(ctx context.Context, tx *gorm.DB) context.Context {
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
// was supplied. A resolver reporting a transaction with a nil handle yields
// ErrNilTransaction and no handle; the calling store wraps it with its
// operation name and runs no statement.
//
// A handle that already carries an error, such as a transaction whose Begin
// failed, yields that error and no handle; the calling store wraps it with its
// operation name and runs no statement.
//
// The handle returned is a fresh session on the resolved one's connection
// (see opSession), never the resolved handle itself.
func (c *config) conn(ctx context.Context) (q *gorm.DB, ambient bool, err error) {
	q, ambient, err = c.resolveConn(ctx)
	if err != nil {
		return nil, false, err
	}

	return c.boundTo(q), ambient, nil
}

// ownConn is a session on the store's own *gorm.DB for one operation on ctx,
// bound to the store's table, whatever transaction ctx carries or a resolver
// would report: the handle an operation that must run in a transaction of its
// own begins it on. A *gorm.DB that already carries an error yields that
// error and no handle.
func (c *config) ownConn(ctx context.Context) (*gorm.DB, error) {
	q, _, err := usable(ctx, c.base, false)
	if err != nil {
		return nil, err
	}

	return c.boundTo(q), nil
}

// resolveConn is conn's resolution, before the handle is bound to the store's table.
func (c *config) resolveConn(ctx context.Context) (q *gorm.DB, ambient bool, err error) {
	if c.resolver != nil {
		h, ok := c.resolver(ctx)
		if !ok {
			return usable(ctx, c.base, false)
		}
		if h == nil {
			return nil, false, ErrNilTransaction
		}

		return usable(ctx, h, true)
	}

	if t, ok := ctx.Value(txKey{}).(*gorm.DB); ok {
		return usable(ctx, t, true)
	}

	return usable(ctx, c.base, false)
}

// usable returns a session for one operation on h, tagged with ambient, or h's
// error when h already carries one: gorm skips every statement on such a
// handle, and a row read on it would return no row to scan. An ambient h (one
// supplied as the caller's transaction) whose connection is not a transaction
// is refused with ErrNotATransaction, whichever way it was supplied.
func usable(ctx context.Context, h *gorm.DB, ambient bool) (*gorm.DB, bool, error) {
	if h.Error != nil {
		return nil, false, h.Error
	}
	if ambient {
		if h.Statement == nil {
			return nil, false, ErrNotATransaction
		}
		if _, ok := h.Statement.ConnPool.(gorm.TxCommitter); !ok {
			return nil, false, ErrNotATransaction
		}
	}

	return opSession(ctx, h), ambient, nil
}

// opSession returns a new session on h's connection for one operation on ctx:
//   - with no conditions or other statement state h may carry, so a caller's
//     chained WHERE never narrows a store's statement;
//   - with gorm's logger discarded, because gorm's loggers print statements
//     with their bound values, which here are secrets, digests and user
//     references;
//   - without gorm's default transaction, which would wrap each write in a
//     BEGIN and COMMIT of its own: every operation is one statement, run on
//     the caller's transaction when there is one;
//   - without model hooks, which the store's models do not have and which
//     would otherwise be free to run statements of their own.
func opSession(ctx context.Context, h *gorm.DB) *gorm.DB {
	return h.Session(&gorm.Session{
		NewDB:                  true,
		Context:                ctx,
		Logger:                 logger.Discard,
		SkipDefaultTransaction: true,
		SkipHooks:              true,
	})
}

// ErrIsolationTooStrong is wrapped by the error an operation returns when it
// is run inside a caller's transaction whose isolation is stronger than READ
// COMMITTED, and its guarantee depends on READ COMMITTED. It is
// store.ErrIsolationTooStrong under this package's name, so errors.Is
// matches either, and the error names the isolation it found. The operation
// writes nothing, and the caller's transaction stays usable.
//
// The operations that refuse are RecoveryCodeStore.ReplaceSet,
// AttemptStore.AddStreakFailure, OneTimeStore.InsertWithin,
// PasskeyCredentialStore.InsertWithin, and IdentityStore.DeleteGroup and
// IdentityStore.DeleteOrganization, whose reference check must see a
// reference committed while the deletion waited for its row lock. With
// WithWriteGuards on, every guarded write refuses it too: every
// administration-port write except the reservation purge, and an
// identity-port update naming roles. Every other operation joins a caller's
// transaction at any isolation.
//
// There is no option to relax it: a store cannot change a transaction's
// isolation once it has begun, so a consumer whose own work needs a stronger
// isolation runs these operations outside that transaction.
var ErrIsolationTooStrong = store.ErrIsolationTooStrong

// beginReadCommitted begins a transaction of the store's own on db, a session
// on the store's *gorm.DB carrying the call's context, at READ COMMITTED,
// whatever the database's or the role's default isolation is. The isolation
// travels in the BEGIN itself (the driver sends BEGIN ISOLATION LEVEL READ
// COMMITTED), so setting it costs no round trip of its own. A failure to
// begin is returned as the driver gave it.
func beginReadCommitted(ctx context.Context, db *gorm.DB) (*gorm.DB, error) {
	tx := db.WithContext(ctx).Begin(readCommittedTx)
	if tx.Error != nil {
		return nil, tx.Error
	}

	return tx, nil
}

// readCommittedTx are the options every transaction a store begins for
// itself is begun with.
var readCommittedTx = &sql.TxOptions{Isolation: sql.LevelReadCommitted}

// readCommitted runs fn in a READ COMMITTED transaction of the store's own,
// begun on db by beginReadCommitted, and commits it when fn succeeds. It is
// rolled back on every other way out, a panic in fn included, so the
// transaction and its locks never outlive the call. fn's error is returned as
// it is; a failure to begin or commit as the driver gave it.
func readCommitted(ctx context.Context, db *gorm.DB, fn func(*gorm.DB) error) error {
	tx, err := beginReadCommitted(ctx, db)
	if err != nil {
		return err
	}
	defer func() { tx.Rollback() }()

	if err := fn(tx); err != nil {
		return err
	}

	return tx.Commit().Error
}

// requireReadCommitted reads the isolation of q, a caller's transaction, and
// refuses one stronger than READ COMMITTED with an error wrapping
// ErrIsolationTooStrong and naming the isolation found. The read is a plain
// SELECT, so a refusal leaves the transaction usable. A failure to read is
// returned as the driver gave it.
func requireReadCommitted(ctx context.Context, q *gorm.DB) error {
	var level string
	if err := scanRow(savepointSession(ctx, q).Raw(pgschema.CurrentIsolation), &level); err != nil {
		return err
	}
	if !pgschema.ReadCommittedOrWeaker(level) {
		return fmt.Errorf("%w: it runs at %s", ErrIsolationTooStrong, level)
	}

	return nil
}
