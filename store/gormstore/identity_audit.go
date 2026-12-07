package gormstore

import (
	"context"
	"errors"

	"gorm.io/gorm"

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
var ErrNoAuditTransaction = errors.New("gormstore: InAuditedTx needs a transaction the resolver can report")

// InAuditedTx implements admin.AuditInTx: it runs fn, and every store call fn
// makes with the context it is given, as one unit, so that a write, the guards
// that judge it and the audit delivery that follows it commit together or not
// at all.
//
// Without a caller's transaction on ctx, it begins one READ COMMITTED
// transaction of the store's own on its *gorm.DB, attaches it to the context fn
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
// Limit, stated: a statement runs on a transaction's one connection, and the
// driver refuses a second while rows of the first are open. Inside a caller's
// transaction, a sink the admin service's audit timeout has abandoned, and that
// is still reading through the context it was given, can therefore make the
// statement that rolls the savepoint back fail. InAuditedTx then returns that
// failure, wrapped, together with fn's error; the savepoint stays open and fn's
// writes stay in the caller's transaction until the caller ends it. Keeping a
// sink within its timeout, or off the store's context after it, is the
// consumer's. A transaction the store begins itself is not affected: ending it
// waits for the statements in flight.
//
// A sink that detaches the context it was given (for instance with
// context.WithoutCancel) and then blocks on a lock through the store keeps the
// call waiting until that statement ends, since ending the transaction, or the
// savepoint, waits for it; the admin service's audit timeout bounds only a sink
// that keeps the cancellation it was given.
func (s *IdentityStore) InAuditedTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if fn == nil {
		return failed(opInAuditedTx, errors.New("the function to run is nil"))
	}

	q, ambient, err := s.c.conn(ctx)
	if err != nil {
		return failed(opInAuditedTx, err)
	}

	if ambient {
		return s.underSavepoint(ctx, q, opInAuditedTx, func(*gorm.DB) error { return fn(ctx) })
	}

	if s.c.resolver != nil {
		return failed(opInAuditedTx, ErrNoAuditTransaction)
	}

	tx, err := beginReadCommitted(ctx, q)
	if err != nil {
		return dbFailed(opInAuditedTx, err)
	}
	// Rolled back on every way out but a commit, a panic in fn included, so
	// the transaction and the locks it holds never outlive the call. After a
	// commit the rollback does nothing. Its error is dropped: after a commit it
	// is the expected done-transaction error, and on any other way out the
	// error fn returned, or its panic, is what the caller is given.
	defer func() { _ = tx.Rollback() }()

	if err := fn(WithTx(ctx, tx)); err != nil {
		return err
	}

	if err := tx.Commit().Error; err != nil {
		return dbFailed(opInAuditedTx, err)
	}

	return nil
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
