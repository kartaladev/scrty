package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/kartaladev/scrty/internal/nilcheck"
)

// Change is one committed administration change, as WithAudit delivers it.
//
// Before and After are values of User, Role, []Grant,
// []identity.AssignedRole, Group or Organization: the administration records, none of which has a
// password hash field, so a hash cannot reach an audit sink. Before is nil for
// a creation and After is nil for a deletion. An import is delivered with no
// Before, since the import store does not return the record it replaced, and
// with the imported values as After, as a User without the hash. After is nil
// too when the record after a grant or assignment change could not be read,
// or was read at a later version than the change wrote; under
// WithAuditRequired such an assignment change is refused and rolled back
// instead, so a required delivery always carries the after record. They are copies: an audit sink
// may keep or change them without touching what the caller received.
type Change struct {
	// Actor is who made the change, as ActorFrom reads it.
	Actor string
	// Action is the event name the change is reported under, such as
	// event.UserUpdated.
	Action string
	// Target is the user's, group's or organization's identifier, or the
	// role's name.
	Target string
	// Before is the record before the change; nil for a creation.
	Before any
	// After is the record after the change; nil for a deletion.
	After any
}

// AuditSink receives each committed change with its before and after records.
// It is called synchronously after the store call and the event, with a
// context from which the caller's cancellation has been removed. Its error,
// and a panic in it, are logged with the action and the target only, and the
// call that made the change still succeeds: the change is committed and an
// audit failure cannot undo it.
//
// Under WithAuditRequired it is called instead inside the write's
// transaction, before the commit and before the event, on a goroutine of its
// own, with the transaction's context bounded by the audit timeout; its
// error, a panic in it, or the timeout passing first rolls the change back
// (ErrAuditFailed), as does a sink that ends its goroutine without returning
// (runtime.Goexit). At the timeout the call stops waiting for it, whether or
// not it heeds its context. It is not called when the caller's context has
// already ended.
type AuditSink func(ctx context.Context, change Change) error

//go:generate mockgen -destination=auditintx_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin AuditInTx

// AuditInTx is the optional store port WithAuditRequired needs: it runs a
// write and its audit delivery in one transaction of the store. scrty's
// stores implement it through their support for a caller's transaction.
//
// Default: a store that does not implement it cannot carry a required audit
// delivery, and WithAuditRequired over it fails construction with ErrConfig.
// Without WithAuditRequired the port is not used.
type AuditInTx interface {
	// InAuditedTx runs fn inside one READ COMMITTED transaction of the
	// store. Every store call fn makes with the ctx it is given joins that
	// transaction. A non-nil error from fn rolls it back and is returned.
	//
	// fn must have returned before InAuditedTx returns: the service reads
	// what fn recorded as soon as InAuditedTx returns, so a store that runs
	// fn on another goroutine and returns early races the service, with an
	// undefined outcome. scrty's stores run fn synchronously, on the
	// calling goroutine.
	InAuditedTx(ctx context.Context, fn func(ctx context.Context) error) error
}

//go:generate mockgen -destination=audittxopener_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin AuditTxOpener

// AuditTxOpener is an optional capability of a store that implements
// AuditInTx. CanOpenAuditedTx reports whether InAuditedTx, called on a
// context that carries no transaction of the caller's, opens a transaction of
// the store's own and runs the write in it. A store that finds its
// transactions only through a transaction manager of the consumer's (such as
// a store configured with a transaction resolver) cannot: it refuses such a
// call and runs nothing, so every write under WithAuditRequired would fail
// unless the caller opened the transaction first. The administration
// endpoints never do, and refuse such a store at construction
// (httpsec.WithAdminAuditRequired).
//
// scrty's stores implement it, answering false when a transaction resolver is
// configured and true otherwise.
//
// Default: a store that does not implement it is taken at its word, as able
// to open its own transaction.
type AuditTxOpener interface {
	// CanOpenAuditedTx reports whether InAuditedTx opens a transaction of
	// the store's own when the context carries none. The answer is fixed at
	// the store's construction.
	CanOpenAuditedTx() bool
}

// opensAuditedTx reports what store answers through AuditTxOpener, and true
// for a store that does not implement it.
func opensAuditedTx(store any) bool {
	o, ok := store.(AuditTxOpener)
	if !ok || nilcheck.IsNil(o) {
		return true
	}

	return o.CanOpenAuditedTx()
}

// writeFn is one service write: the before-read, the store write and the
// after-read, made with the ctx it is given. It returns the change to report,
// and wrote false when the store wrote nothing, which reports nothing.
type writeFn func(ctx context.Context) (r changeReport, wrote bool, err error)

// commit runs w and reports the change it made.
//
// Without required audit, w runs on ctx and the report follows: the event,
// then the audit sink, fail-open. With it, w and the audit delivery run
// inside tx.InAuditedTx, so a failed delivery rolls the write back, and only
// the event follows the commit. The event is reported on ctx, never the
// transaction's context. The constructors give every service built with
// required audit a non-nil tx (auditTx), so tx is not checked here.
func (c *common) commit(ctx context.Context, tx AuditInTx, w writeFn) error {
	if !c.auditRequired {
		r, wrote, err := w(ctx)
		if err != nil || !wrote {
			return err
		}

		c.report(ctx, r)

		return nil
	}

	var (
		r     changeReport
		wrote bool
		ran   bool
		fnErr error
	)

	err := tx.InAuditedTx(ctx, func(txCtx context.Context) error {
		r, wrote, fnErr = w(txCtx)
		if fnErr == nil && wrote {
			fnErr = c.deliverRequired(txCtx, r)
		}

		ran = true

		return fnErr
	})

	switch {
	case fnErr != nil:
		// The change's own error, which InAuditedTx rolled back on. Should a
		// store break its contract and swallow it, the call is still
		// refused: whether it committed cannot be told.
		return fnErr
	case err != nil:
		// The commit itself failed.
		return fmt.Errorf("admin: audited write: %w", err)
	case !ran:
		// The store broke its contract: nothing was written, or nothing that
		// was audited. The call is refused rather than reported.
		return errTxNotRun
	case !wrote:
		return nil
	}

	c.emit(ctx, r)

	return nil
}

// errTxNotRun refuses a write whose store's InAuditedTx returned without
// running it.
var errTxNotRun = errors.New("admin: the store's InAuditedTx returned without running the change")

// msgAuditPanicked is logged for an audit sink that panicked under
// WithAuditRequired. The record carries the action and the target, never the
// panic's value, which may carry the change's values.
const msgAuditPanicked = "admin: the audit sink panicked; the change is rolled back"

// The fixed causes ErrAuditFailed carries. None repeats the sink's error or a
// panic's value, which may carry the change's values.
var (
	errAuditSinkFailed = errors.New("the audit sink returned an error")
	errAuditPanicked   = errors.New("the audit sink panicked")
	// errAuditExited is the cause for a sink that ended its goroutine
	// without returning or panicking: runtime.Goexit, as t.FailNow calls.
	errAuditExited = errors.New("the audit sink exited without returning")
	// errAuditTimedOut is the cause of the audit timeout's context, which
	// tells the timeout apart from the end of the caller's context.
	errAuditTimedOut = errors.New("the audit timeout passed")
)

// sinkResult is what one required audit delivery answered.
type sinkResult struct {
	err      error
	panicked bool
	// exited is a sink that ended its goroutine without returning or
	// panicking.
	exited bool
}

// deliverRequired delivers the change to the audit sink inside the write's
// transaction, and returns an error matching ErrAuditFailed when the sink
// returned an error, panicked, ended its goroutine without returning, or had
// not returned when the audit timeout passed or ctx ended. A ctx that has
// already ended is refused before the sink is started.
//
// The sink runs on its own goroutine, so the bound holds even for a sink that
// ignores its context: at the bound the call stops waiting and the write
// rolls back. The goroutine then lives on until the sink returns; its answer
// goes to a buffered channel nobody reads, and a panic is still recovered and
// logged.
func (c *common) deliverRequired(ctx context.Context, r changeReport) error {
	// The write is rolled back either way: a sink started now would only
	// record a change that is not made.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: the context ended before the audit sink was called: %w", ErrAuditFailed, err)
	}

	change := r.change()

	bounded, cancel := context.WithTimeoutCause(ctx, c.auditTimeout, errAuditTimedOut)
	defer cancel()

	// Buffered: an abandoned sink's answer never blocks its goroutine.
	done := make(chan sinkResult, 1)

	go c.callAuditRequired(bounded, change, done)

	var res sinkResult

	select {
	case res = <-done:
	case <-bounded.Done():
		return c.auditEnded(ctx, bounded)
	}

	switch {
	case res.panicked:
		return fmt.Errorf("%w: %w", ErrAuditFailed, errAuditPanicked)
	case res.exited:
		return fmt.Errorf("%w: %w", ErrAuditFailed, errAuditExited)
	case bounded.Err() != nil:
		// A sink that returned at or after the bound did not deliver within
		// it, whatever it answered.
		return c.auditEnded(ctx, bounded)
	case res.err != nil:
		return fmt.Errorf("%w: %w", ErrAuditFailed, errAuditSinkFailed)
	}

	return nil
}

// auditEnded is the error for a delivery cut short: by the audit timeout, or
// by the end of ctx, the caller's context, which it wraps.
func (c *common) auditEnded(ctx, bounded context.Context) error {
	if errors.Is(context.Cause(bounded), errAuditTimedOut) {
		return fmt.Errorf("%w: the audit sink did not return within %s: %w",
			ErrAuditFailed, c.auditTimeout, context.DeadlineExceeded)
	}

	return fmt.Errorf("%w: the context ended before the audit sink returned: %w", ErrAuditFailed, ctx.Err())
}

// callAuditRequired calls the audit sink and sends its answer to done, which
// must have room for it. Exactly one answer is sent, whichever way the sink
// ends: it returns, panics, or ends its goroutine with runtime.Goexit. A
// panic is answered first and logged after, with the action and the target
// only, so neither a slow log handler nor a panicking one stands between the
// caller and its answer.
func (c *common) callAuditRequired(ctx context.Context, change Change, done chan<- sinkResult) {
	returned := false

	defer func() {
		if returned {
			return
		}

		if recover() == nil {
			// Not a panic, yet the sink did not return: runtime.Goexit.
			done <- sinkResult{exited: true}

			return
		}

		done <- sinkResult{panicked: true}

		c.logAuditPanic(ctx, change)
	}()

	err := c.audit(ctx, change)
	returned = true
	done <- sinkResult{err: err}
}

// logAuditPanic logs a required audit delivery's panic. A panic of the log
// handler is recovered and dropped: this goroutine has no caller to hand it
// to, the caller has its answer already, and letting it go would crash the
// process. It is the one panic dropped on purpose.
func (c *common) logAuditPanic(ctx context.Context, change Change) {
	defer func() { _ = recover() }()

	// The delivery's context is often cancelled by now; a handler that drops
	// records on a done context would lose this one, so log on one that keeps
	// its values but not its cancellation.
	c.logger.LogAttrs(context.WithoutCancel(ctx), slog.LevelError, msgAuditPanicked,
		slog.String("action", change.Action), slog.String("target", change.Target))
}
