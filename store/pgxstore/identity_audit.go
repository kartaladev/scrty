package pgxstore

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/kartaladev/scrty/admin"
)

var (
	_ admin.AuditInTx     = (*IdentityStore)(nil)
	_ admin.AuditTxOpener = (*IdentityStore)(nil)
)

// opInAuditedTx names InAuditedTx in the errors it returns.
const opInAuditedTx = "InAuditedTx"

// ErrNoAuditTransaction is wrapped by the error InAuditedTx returns when the
// store is configured with a TxResolver and the resolver reports no
// transaction for the context. A store configured with a resolver ignores a
// transaction it would begin and attach itself, so running fn in one would
// leave every store call fn makes outside it: InAuditedTx refuses instead,
// and runs nothing. The consumer opens the transaction through its own
// transaction manager, and the resolver then reports it.
var ErrNoAuditTransaction = errors.New("pgxstore: InAuditedTx needs a transaction the resolver can report")

// InAuditedTx implements admin.AuditInTx: it runs fn, and every store call fn
// makes with the context it is given, as one unit, so that a write, the guards
// that judge it and the audit delivery that follows it commit together or not
// at all.
//
// Without a caller's transaction on ctx, it begins one READ COMMITTED
// transaction of the store's own on its pool, attaches it to the context fn
// receives (WithTx), and commits it when fn returns nil. A store call made with
// that context joins the transaction, so the write guards' advisory and row
// locks and the last-holder protection run inside it. When fn returns an error,
// the transaction is rolled back and fn's error is returned as it is, so
// errors.Is and errors.As see it; a failure of that rollback is not reported,
// since fn's error is the cause the caller needs. When fn panics, the
// transaction is rolled back and the panic goes on. A failure to begin, or to
// commit, is returned wrapped, with the driver's error cut from its chain as
// for any identity store failure.
//
// With a caller's transaction on ctx, attached with WithTx or reported by the
// store's TxResolver, it joins that transaction and opens no second one: fn
// runs under a savepoint of its own, as the identity store's writes do, and the
// commit stays the caller's. When fn returns an error, or panics, the savepoint
// is rolled back, which undoes what fn wrote while leaving the caller's
// transaction usable with its earlier work intact; fn's error is returned as it
// is, unless the statement that rolls the savepoint back, or releases it,
// fails: that failure, its driver error cut from its chain, is then returned
// joined with fn's error, so errors.Is and errors.As see both, and the caller's
// transaction is the caller's to end. A nested call joins the same way. The
// audited write is then as durable as the caller's transaction: a caller who
// commits it commits the write together with the audit delivery fn made.
//
// With a TxResolver configured, the context's transaction is whatever the
// resolver reports. When it reports one, InAuditedTx joins it as above. When it
// reports none, InAuditedTx refuses with an error wrapping
// ErrNoAuditTransaction and runs nothing: a transaction the store began could
// not be seen by the resolver, so fn's writes would run outside it. It never
// runs fn outside a transaction. A resolver that reports a transaction with a
// nil handle gives an error wrapping ErrNilTransaction, as for any operation.
//
// A nil fn is refused with an error and begins nothing. Only the isolation of a
// transaction the store begins is READ COMMITTED; a caller's stronger isolation
// is refused by the guarded writes that depend on it (ErrIsolationTooStrong),
// as for any caller transaction.
//
// Limit, stated: inside a caller's transaction, a sink that detaches the
// context it was given (for instance with context.WithoutCancel) and then
// blocks on a lock through the store keeps the call waiting until that
// statement ends, since the store waits for it rather than break the caller's
// connection; the admin service's audit timeout bounds only a sink that keeps
// the cancellation it was given. In a transaction the store begins itself,
// ending the transaction cancels that statement.
func (s *IdentityStore) InAuditedTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if fn == nil {
		return failed(opInAuditedTx, errors.New("the function to run is nil"))
	}

	q, ambient, err := s.c.conn(ctx)
	if err != nil {
		return failed(opInAuditedTx, err)
	}

	if ambient {
		return s.joinAuditedTx(ctx, q, fn)
	}

	if s.c.resolver != nil {
		return failed(opInAuditedTx, ErrNoAuditTransaction)
	}

	tx, err := s.c.beginReadCommitted(ctx)
	if err != nil {
		return dbFailed(opInAuditedTx, err)
	}
	// Rolled back on every way out but a commit, a panic in fn included, so
	// the transaction and the locks it holds never outlive the call, even
	// when ctx is done. After a commit the rollback does nothing.
	g := newGuardedTx(tx, true)
	defer func() { _ = g.Rollback(context.WithoutCancel(ctx)) }()

	if err := fn(WithTx(ctx, g)); err != nil {
		return err
	}

	if err := g.Commit(ctx); err != nil {
		return dbFailed(opInAuditedTx, err)
	}

	return nil
}

// joinAuditedTx runs fn under a savepoint of q, the caller's transaction.
//
// A transaction attached with WithTx is guarded for the call: fn's context
// carries the guard, the savepoint's own statements run through it, and it
// stops admitting statements when the savepoint is closed. The audit
// timeout's hard bound can leave a sink running after the call has returned,
// and a pgx transaction is not safe for two goroutines at once: without the
// guard the sink's statement and the statement that closes the savepoint
// would race on the caller's connection, and a statement the sink made after
// the call would run on a transaction the caller has gone back to using. With
// it, a statement in flight is waited for, never cancelled, since cancelling
// it would end the caller's connection, and a later one fails with
// pgx.ErrTxClosed.
//
// A transaction a TxResolver reports is the consumer's own handle, and fn's
// context cannot carry a guard in its place, since the resolver is asked
// again for every statement. It runs unguarded, and keeping an abandoned
// sink off it is then the consumer's.
func (s *IdentityStore) joinAuditedTx(ctx context.Context, q DBTX, fn func(ctx context.Context) error) error {
	tx, isTx := q.(pgx.Tx)
	if s.c.resolver != nil || !isTx {
		return s.underSavepoint(ctx, q, opInAuditedTx, func(DBTX) error { return fn(ctx) })
	}

	g, nested := tx.(*guardedTx)
	if !nested {
		// A nested call finds its enclosing call's guard on the context and
		// shares it: one guard serialises every statement of the transaction.
		g = newGuardedTx(tx, false)
		defer g.retire()
	}

	return s.underSavepoint(ctx, g, opInAuditedTx, func(DBTX) error { return fn(WithTx(ctx, g)) })
}

// CanOpenAuditedTx implements admin.AuditTxOpener: it reports whether
// InAuditedTx opens a transaction of the store's own when the context carries
// none of the caller's. It is false when the store is configured with a
// TxResolver, since InAuditedTx then refuses such a call with an error
// wrapping ErrNoAuditTransaction, and true otherwise. An administration
// chain that requires audit refuses a store that answers false at
// construction (httpsec.WithAdminAuditRequired), rather than answer every
// write with an error.
func (s *IdentityStore) CanOpenAuditedTx() bool { return s.c.resolver == nil }
