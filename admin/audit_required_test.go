package admin_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/errwalk"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/pkg/id"
)

// requiredAuditOption is an option every service under required audit
// accepts: the shared options and the required-audit ones.
type requiredAuditOption interface {
	admin.UsersOption
	admin.RolesOption
	admin.AssignmentsOption
}

// The stores of the required-audit tests: each service's store mock, with
// the transaction port beside it.
type (
	auditedUserStore struct {
		*MockUserStore
		*MockAuditInTx
	}
	auditedRoleStore struct {
		*MockRoleStore
		*MockAuditInTx
	}
	auditedAssignmentStore struct {
		*MockAssignmentStore
		*MockAuditInTx
	}
)

// auditTxKey marks the context the fake transaction hands fn, so a store
// call can be checked to have joined the transaction.
type auditTxKey struct{}

// inAuditTx matches a context the fake transaction handed fn, or one derived
// from it.
func inAuditTx() gomock.Matcher {
	return gomock.Cond(func(ctx context.Context) bool { return ctx.Value(auditTxKey{}) == "tx" })
}

// auditTxRun is what the fake transaction saw.
type auditTxRun struct {
	mu                    sync.Mutex
	committed, rolledBack bool
	// eventBeforeEnd is whether an event arrived before the transaction
	// ended.
	eventBeforeEnd bool
	ended          bool
}

func (r *auditTxRun) end(committed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.ended = true
	r.committed, r.rolledBack = committed, !committed
}

func (r *auditTxRun) sawEvent() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.ended {
		r.eventBeforeEnd = true
	}
}

// auditKit builds one service over a store with or without the transaction
// port, and makes one write through it.
type auditKit struct {
	name string
	// expect returns the kit's store mock with the store calls of the
	// write, made with contexts ctxM matches; a nil ctxM expects no call. A
	// non-nil writeErr is the store write's answer, and nothing follows it.
	expect func(ctrl *gomock.Controller, ctxM gomock.Matcher, writeErr error) (store any)
	// build constructs the service over store.
	build func(store any, opts []requiredAuditOption) (service, error)
}

// service is what the tests need of Users, Roles and Assignments.
type service interface {
	AuditRequired() bool
}

func auditKits() []auditKit {
	const editor = "editor"

	return []auditKit{
		{
			name: "users",
			expect: func(ctrl *gomock.Controller, ctxM gomock.Matcher, writeErr error) any {
				s := NewMockUserStore(ctrl)
				if ctxM == nil {
					return s
				}

				s.EXPECT().GetUser(ctxM, ada).Return(adaActive, nil).AnyTimes()

				if writeErr != nil {
					s.EXPECT().SetActive(ctxM, ada, int64(4), false).Return(admin.User{}, false, writeErr).Times(1)

					return s
				}

				s.EXPECT().SetActive(ctxM, ada, int64(4), false).Return(adaInactive, true, nil).AnyTimes()

				return s
			},
			build: func(store any, opts []requiredAuditOption) (service, error) {
				o := make([]admin.UsersOption, 0, len(opts))
				for _, opt := range opts {
					o = append(o, opt)
				}

				return admin.NewUsers(store.(admin.UserStore), o...) //nolint:forcetypeassert // the kit's own store
			},
		},
		{
			name: "roles",
			expect: func(ctrl *gomock.Controller, ctxM gomock.Matcher, writeErr error) any {
				s := NewMockRoleStore(ctrl)
				if ctxM == nil {
					return s
				}

				s.EXPECT().GetRole(ctxM, editor).Return(admin.Role{Name: editor, Version: 3}, nil).AnyTimes()

				if writeErr != nil {
					s.EXPECT().UpdateRole(ctxM, editor, int64(3), gomock.Any()).Return(admin.Role{}, writeErr).Times(1)

					return s
				}

				s.EXPECT().UpdateRole(ctxM, editor, int64(3), gomock.Any()).
					Return(admin.Role{Name: editor, DisplayName: "Editor", Version: 4}, nil).AnyTimes()

				return s
			},
			build: func(store any, opts []requiredAuditOption) (service, error) {
				o := make([]admin.RolesOption, 0, len(opts))
				for _, opt := range opts {
					o = append(o, opt)
				}

				return admin.NewRoles(store.(admin.RoleStore), o...) //nolint:forcetypeassert // the kit's own store
			},
		},
		{
			name: "assignments",
			expect: func(ctrl *gomock.Controller, ctxM gomock.Matcher, writeErr error) any {
				s := NewMockAssignmentStore(ctrl)
				if ctxM == nil {
					return s
				}

				if writeErr != nil {
					gomock.InOrder(
						s.EXPECT().ListAssignments(ctxM, ada).Return(nil, int64(4), nil),
						s.EXPECT().AddAssignment(ctxM, ada, int64(4), gomock.Any()).Return(int64(0), writeErr),
					)

					return s
				}

				gomock.InOrder(
					s.EXPECT().ListAssignments(ctxM, ada).Return(nil, int64(4), nil),
					s.EXPECT().AddAssignment(ctxM, ada, int64(4), gomock.Any()).Return(int64(5), nil),
					s.EXPECT().ListAssignments(ctxM, ada).
						Return([]*identity.AssignedRole{{ID: "g-1", Name: editor}}, int64(5), nil),
				)

				return s
			},
			build: func(store any, opts []requiredAuditOption) (service, error) {
				o := make([]admin.AssignmentsOption, 0, len(opts))
				for _, opt := range opts {
					o = append(o, opt)
				}

				return admin.NewAssignments(store.(admin.AssignmentStore), o...) //nolint:forcetypeassert // the kit's own store
			},
		},
	}
}

// auditWrite makes the kit's write through svc.
func auditWrite(ctx context.Context, svc service) error {
	switch s := svc.(type) {
	case *admin.Users:
		_, err := s.Deactivate(ctx, ada, 4)
		return err
	case *admin.Roles:
		_, err := s.Update(ctx, "editor", 3, admin.RoleChange{DisplayName: ptr("Editor")})
		return err
	case *admin.Assignments:
		_, err := s.Add(ctx, ada, 4, admin.Assignment{Role: "editor"})
		return err
	default:
		panic("unknown service")
	}
}

// withPort wraps a kit's store with the transaction port.
func withPort(store any, tx *MockAuditInTx) any {
	switch s := store.(type) {
	case *MockUserStore:
		return auditedUserStore{s, tx}
	case *MockRoleStore:
		return auditedRoleStore{s, tx}
	case *MockAssignmentStore:
		return auditedAssignmentStore{s, tx}
	default:
		panic("unknown store")
	}
}

// fakeTx makes tx run fn in a marked context, roll back on fn's error, and
// otherwise commit and answer commitErr.
func fakeTx(tx *MockAuditInTx, run *auditTxRun, commitErr error) {
	fakeTxAnswering(tx, run, commitErr, nil)
}

// fakeTxAnswering is fakeTx with the answer to an fn that failed chosen by
// the store: answer receives fn's error and returns what InAuditedTx
// returns, as a store whose rollback also failed does. A nil answer returns
// fn's error as it is.
func fakeTxAnswering(tx *MockAuditInTx, run *auditTxRun, commitErr error, answer func(fnErr error) error) {
	tx.EXPECT().InAuditedTx(gomock.Any(), gomock.Any()).
		DoAndReturn(func(ctx context.Context, fn func(context.Context) error) error {
			if err := fn(context.WithValue(ctx, auditTxKey{}, "tx")); err != nil {
				run.end(false)

				if answer != nil {
					return answer(err)
				}

				return err
			}

			run.end(commitErr == nil)

			return commitErr
		}).Times(1)
}

// skippingTx makes tx break its contract: it returns nil without running fn.
func skippingTx(tx *MockAuditInTx) {
	tx.EXPECT().InAuditedTx(gomock.Any(), gomock.Any()).Return(nil).Times(1)
}

// hostileText is in the text of the hostile errors; it must not reach a caller.
const hostileText = "hostile store error"

// cyclingErr is a store error whose Unwrap returns itself.
type cyclingErr struct{}

func (e *cyclingErr) Error() string { return hostileText }
func (e *cyclingErr) Unwrap() error { return e }

// panickingUnwrapErr is a store error whose Unwrap panics.
type panickingUnwrapErr struct{}

func (*panickingUnwrapErr) Error() string { return hostileText }
func (*panickingUnwrapErr) Unwrap() error { panic("unwrap boom") }

// The values the hostile errors panic with; none may reach a caller or a log.
const (
	panicValueIs    = "is boom"
	panicValueNilIs = "nil is boom"
)

// hostilePanicValues are every text a hostile store error panics with, or
// carries in its message.
var hostilePanicValues = []string{hostileText, "unwrap boom", panicValueIs, panicValueNilIs}

// claimingErr is a store error whose Is answers true for one target only,
// the error it was built to claim, and whose chain holds nothing.
type claimingErr struct{ claims error }

func (*claimingErr) Error() string          { return "the store's own failure" }
func (e *claimingErr) Is(target error) bool { return target == e.claims }

// panickingIsOnTargetErr is a store error whose Is panics only when asked
// about one target, and answers false for any other.
type panickingIsOnTargetErr struct{ target error }

func (*panickingIsOnTargetErr) Error() string { return hostileText }
func (e *panickingIsOnTargetErr) Is(target error) bool {
	if target == e.target {
		panic(panicValueIs)
	}

	return false
}

// nilIsErr is a store error whose Is panics. A typed nil of it has an empty
// walked chain, yet a later errors.Is that reached it would panic.
type nilIsErr struct{}

func (*nilIsErr) Error() string { return hostileText }
func (*nilIsErr) Is(error) bool { panic(panicValueNilIs) }

// boundedWrite makes the write on its own goroutine, so a regression that
// loops or panics fails the test instead of hanging or crashing the binary.
func boundedWrite(ctx context.Context, t *testing.T, svc service) error {
	t.Helper()

	type answer struct {
		err      error
		panicked any
	}

	done := make(chan answer, 1)

	go func() {
		var a answer

		defer func() {
			if a.panicked == nil {
				a.panicked = recover()
			}

			done <- a
		}()

		a.err = auditWrite(ctx, svc)
	}()

	select {
	case a := <-done:
		require.Nil(t, a.panicked, "the write panicked")

		return a.err
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the write did not return: a store error was followed without bound")

		return nil
	}
}

// auditOutcome is what one case observed.
type auditOutcome struct {
	buildErr, err error
	required      bool
	run           *auditTxRun
	events        []event.Event
	audits        int
	// sinkInTx is whether the audit sink's context had joined the
	// transaction.
	sinkInTx bool
	logs     string
	// elapsed is how long the write took on the bubble's clock.
	elapsed time.Duration
}

// TestAuditRequired pins WithAuditRequired on each of Users, Roles and
// Assignments: construction refuses it without an audit sink or over a store
// without AuditInTx; under it the before-read, the write, the after-read and
// the audit sink run inside InAuditedTx, with the sink bounded by the audit
// timeout; a sink that fails, times out, ignores its context or panics rolls
// the change back and returns ErrAuditFailed with a fixed cause and no event,
// at the timeout at the latest; a caller's cancellation is told apart from
// the timeout; a store error passes through untouched, with the sink not
// called; a store that does not run the change is refused; a sink that
// succeeds commits and the event follows the commit. Without the option the
// sink stays fail-open.
func TestAuditRequired(t *testing.T) {
	t.Parallel()

	errSink := errors.New("audit store unavailable")
	// errProbe is a target the answer does not match; asking for it walks the
	// whole answer.
	errProbe := errors.New("probe")
	errCommit := errors.New("commit failed")
	errRollback := errors.New("rollback to savepoint failed")
	// errSinkStale repeats a change's value and matches other admin
	// sentinels: neither may reach the caller.
	errSinkStale := fmt.Errorf("rejected %s: %w %w", "ada", admin.ErrStaleUpdate, admin.ErrNotFound)

	type sinkKind int

	const (
		sinkOK sinkKind = iota + 1
		sinkFails
		sinkBlocks
		sinkLate
		sinkPanics
		// sinkHangs ignores its context and returns an hour later.
		sinkHangs
		// sinkInBound returns nil just before the one-second timeout passes.
		sinkInBound
		// sinkPanicsLate panics after the one-second timeout has passed.
		sinkPanicsLate
		sinkStale
		// sinkGoexits ends its goroutine with runtime.Goexit, as t.FailNow
		// in a test's sink does, and so never returns.
		sinkGoexits
		noSink
	)

	type testCase struct {
		name string
		// port gives the store AuditInTx; tx expects one InAuditedTx call.
		port, tx bool
		// writes expects the write's store calls, inside the transaction when
		// tx is set; writeErr is the store write's answer.
		writes   bool
		writeErr error
		// txSkips makes InAuditedTx return nil without running the change.
		txSkips bool
		// txAnswers is what the store returns when the change failed, given
		// the change's error; nil returns the change's error as it is.
		txAnswers func(fnErr error) error
		sink      sinkKind
		commitErr error
		// realTime runs the case outside the synctest bubble, whose clock
		// stands still while a goroutine spins: a store error that sends
		// the code into a loop is only bounded by the real clock.
		realTime bool
		opts     []requiredAuditOption
		// logHandler replaces the handler of the service's logger; nil
		// writes text to the outcome's logs.
		logHandler slog.Handler
		// logDropsEndedCtx wraps the text handler in one that drops records
		// logged on a context that has ended.
		logDropsEndedCtx bool
		// ctx modifies the caller's context; nil leaves it as it is.
		ctx    func(ctx context.Context) context.Context
		assert func(t *testing.T, o auditOutcome)
	}

	required := []requiredAuditOption{admin.WithAuditRequired()}

	// hostileStoreError checks the answer to a store error that cannot be
	// walked: the write's own cause stays, the hostile error does not reach
	// the caller, and one abort record is logged.
	hostileStoreError := func(cause error) func(t *testing.T, o auditOutcome) {
		return func(t *testing.T, o auditOutcome) {
			t.Helper()

			require.NoError(t, o.buildErr)
			require.Error(t, o.err)
			// The caller's own later inspection of the answer must be safe.
			require.NotPanics(t, func() {
				_ = errors.Is(o.err, errProbe)
				_ = errors.Is(o.err, cause)
			})
			require.ErrorIs(t, o.err, cause)
			assert.ErrorIs(t, o.err, porterr.ErrUnwalkable)
			assert.NotContains(t, o.err.Error(), hostileText)
			for _, v := range hostilePanicValues {
				assert.NotContains(t, o.logs, v, "the logs repeat the hostile error's text or panic value")
			}

			assert.Equal(t, 1, strings.Count(o.logs, porterr.MsgClassificationAborted), "one abort record")
			assert.True(t, o.run.rolledBack)
			assert.Empty(t, o.events)
		}
	}

	rolledBack := func(t *testing.T, o auditOutcome, cause error) {
		t.Helper()

		require.NoError(t, o.buildErr)
		require.ErrorIs(t, o.err, admin.ErrAuditFailed)

		if cause != nil {
			require.ErrorIs(t, o.err, cause)
		}

		assert.True(t, o.run.rolledBack, "the transaction is rolled back")
		assert.False(t, o.run.committed)
		assert.Empty(t, o.events, "no event for a change rolled back")
	}

	// storeRefused checks a store error under required audit: it passes
	// through as it came, is no audit failure, and the sink never ran.
	storeRefused := func(t *testing.T, o auditOutcome, want error) {
		t.Helper()

		require.NoError(t, o.buildErr)
		require.ErrorIs(t, o.err, want)
		assert.NotErrorIs(t, o.err, admin.ErrAuditFailed)
		assert.Zero(t, o.audits, "the sink is not called for a write the store refused")
		assert.True(t, o.run.rolledBack, "the transaction is rolled back")
		assert.Empty(t, o.events)
	}

	cases := []testCase{
		{
			name: "no audit sink fails construction", port: true, sink: noSink, opts: required,
			assert: func(t *testing.T, o auditOutcome) {
				require.ErrorIs(t, o.buildErr, admin.ErrConfig)
			},
		},
		{
			name: "store without the port fails construction", sink: sinkOK, opts: required,
			assert: func(t *testing.T, o auditOutcome) {
				require.ErrorIs(t, o.buildErr, admin.ErrConfig)
			},
		},
		{
			name: "timeout below one second fails construction", port: true, sink: sinkOK,
			opts: []requiredAuditOption{admin.WithAuditRequired(), admin.WithAuditTimeout(999 * time.Millisecond)},
			assert: func(t *testing.T, o auditOutcome) {
				require.ErrorIs(t, o.buildErr, admin.ErrConfig)
			},
		},
		{
			name: "timeout given twice fails construction", port: true, sink: sinkOK,
			opts: []requiredAuditOption{
				admin.WithAuditRequired(), admin.WithAuditTimeout(2 * time.Second), admin.WithAuditTimeout(3 * time.Second),
			},
			assert: func(t *testing.T, o auditOutcome) {
				require.ErrorIs(t, o.buildErr, admin.ErrConfig)
			},
		},
		{
			name: "a nil required-audit option is ignored", port: true, writes: true, sink: sinkOK,
			opts: []requiredAuditOption{admin.RequiredAuditOption(nil)},
			assert: func(t *testing.T, o auditOutcome) {
				require.NoError(t, o.buildErr)
				require.NoError(t, o.err)
				assert.False(t, o.required)
			},
		},
		{
			name: "timeout without required audit fails construction", port: true, sink: sinkOK,
			opts: []requiredAuditOption{admin.WithAuditTimeout(2 * time.Second)},
			assert: func(t *testing.T, o auditOutcome) {
				require.ErrorIs(t, o.buildErr, admin.ErrConfig)
			},
		},
		{
			name: "sink succeeds: committed, delivered in the transaction, event after commit",
			port: true, tx: true, writes: true, sink: sinkOK, opts: required,
			assert: func(t *testing.T, o auditOutcome) {
				require.NoError(t, o.buildErr)
				require.NoError(t, o.err)
				assert.True(t, o.required)
				assert.True(t, o.run.committed)
				assert.True(t, o.sinkInTx, "the sink's context joined the transaction")
				assert.Equal(t, 1, o.audits)
				assert.Len(t, o.events, 1)
				assert.False(t, o.run.eventBeforeEnd, "the event follows the commit")
			},
		},
		{
			name: "sink fails: rolled back, no event, the sink's error not wrapped", port: true, tx: true, writes: true,
			sink: sinkFails, opts: required,
			assert: func(t *testing.T, o auditOutcome) {
				rolledBack(t, o, nil)
				assert.NotErrorIs(t, o.err, errSink, "the sink's error is not wrapped")
				assert.NotContains(t, o.err.Error(), errSink.Error())
			},
		},
		{
			name: "sink error repeating a value and matching other sentinels: fixed cause only", port: true, tx: true,
			writes: true, sink: sinkStale, opts: required,
			assert: func(t *testing.T, o auditOutcome) {
				rolledBack(t, o, nil)
				assert.NotContains(t, o.err.Error(), "ada", "the sink's text is not repeated")
				assert.NotErrorIs(t, o.err, admin.ErrStaleUpdate)
				assert.NotErrorIs(t, o.err, admin.ErrNotFound)
			},
		},
		{
			name: "sink exceeds the timeout: rolled back", port: true, tx: true, writes: true, sink: sinkBlocks,
			opts:   []requiredAuditOption{admin.WithAuditRequired(), admin.WithAuditTimeout(time.Second)},
			assert: func(t *testing.T, o auditOutcome) { rolledBack(t, o, context.DeadlineExceeded) },
		},
		{
			name: "sink ignores its context: the call returns at the timeout, rolled back", port: true, tx: true,
			writes: true, sink: sinkHangs,
			opts: []requiredAuditOption{admin.WithAuditRequired(), admin.WithAuditTimeout(time.Second)},
			assert: func(t *testing.T, o auditOutcome) {
				rolledBack(t, o, context.DeadlineExceeded)
				assert.Equal(t, time.Second, o.elapsed, "the call stops waiting at the timeout")
				assert.ErrorContains(t, o.err, "did not return within 1s")
				assert.Equal(t, 1, o.audits)
			},
		},
		{
			name: "sink returns just inside the timeout: committed", port: true, tx: true, writes: true,
			sink: sinkInBound,
			opts: []requiredAuditOption{admin.WithAuditRequired(), admin.WithAuditTimeout(time.Second)},
			assert: func(t *testing.T, o auditOutcome) {
				require.NoError(t, o.err)
				assert.True(t, o.run.committed)
				assert.Len(t, o.events, 1)
			},
		},
		{
			name: "sink panics after the timeout: rolled back, the late panic recovered and logged without the value",
			port: true, tx: true, writes: true, sink: sinkPanicsLate,
			opts: []requiredAuditOption{admin.WithAuditRequired(), admin.WithAuditTimeout(time.Second)},
			assert: func(t *testing.T, o auditOutcome) {
				rolledBack(t, o, context.DeadlineExceeded)
				assert.Equal(t, time.Second, o.elapsed)
				assert.Contains(t, o.logs, "audit sink panicked")
				assert.NotContains(t, o.logs, "secret-value")
			},
		},
		{
			name: "sink panics after the timeout and the handler drops records on an ended context: still logged",
			port: true, tx: true, writes: true, sink: sinkPanicsLate, logDropsEndedCtx: true,
			opts: []requiredAuditOption{admin.WithAuditRequired(), admin.WithAuditTimeout(time.Second)},
			assert: func(t *testing.T, o auditOutcome) {
				rolledBack(t, o, context.DeadlineExceeded)
				assert.Contains(t, o.logs, "audit sink panicked")
			},
		},
		{
			name: "caller cancels while the sink runs: no timeout claimed, rolled back", port: true, tx: true,
			writes: true, sink: sinkHangs, opts: required,
			ctx: func(ctx context.Context) context.Context {
				ctx, cancel := context.WithCancel(ctx)
				// The sink is running by then: the bubble's clock moves only
				// once every goroutine is blocked.
				time.AfterFunc(time.Second, cancel)

				return ctx
			},
			assert: func(t *testing.T, o auditOutcome) {
				rolledBack(t, o, context.Canceled)
				assert.NotErrorIs(t, o.err, context.DeadlineExceeded)
				assert.NotContains(t, o.err.Error(), "did not return within")
				assert.Equal(t, time.Second, o.elapsed, "the call stops waiting at the cancellation")
			},
		},
		{
			name: "caller's context already ended: rolled back, the sink never called", port: true, tx: true,
			writes: true, sink: sinkOK, opts: required,
			ctx: func(ctx context.Context) context.Context {
				ctx, cancel := context.WithCancel(ctx)
				cancel()

				return ctx
			},
			assert: func(t *testing.T, o auditOutcome) {
				rolledBack(t, o, context.Canceled)
				assert.NotErrorIs(t, o.err, context.DeadlineExceeded)
				assert.Zero(t, o.audits, "the sink is not started on an ended context")
				assert.Zero(t, o.elapsed)
			},
		},
		{
			name: "sink exits its goroutine without returning: answered at once, rolled back", port: true, tx: true,
			writes: true, sink: sinkGoexits, opts: required,
			assert: func(t *testing.T, o auditOutcome) {
				rolledBack(t, o, nil)
				assert.NotErrorIs(t, o.err, context.DeadlineExceeded)
				assert.ErrorContains(t, o.err, "exited without returning")
				assert.Zero(t, o.elapsed, "the call does not wait for the timeout")
				assert.Equal(t, 1, o.audits)
			},
		},
		{
			name: "sink panics and the log handler panics: no crash, rolled back", port: true, tx: true,
			writes: true, sink: sinkPanics, opts: required, logHandler: panickingHandler{},
			assert: func(t *testing.T, o auditOutcome) {
				rolledBack(t, o, nil)
				assert.ErrorContains(t, o.err, "audit sink panicked")
			},
		},
		{
			name: "sink panics and the log handler is slow: answered before the log is written", port: true,
			tx: true, writes: true, sink: sinkPanics, opts: required, logHandler: slowHandler{},
			assert: func(t *testing.T, o auditOutcome) {
				rolledBack(t, o, nil)
				assert.ErrorContains(t, o.err, "audit sink panicked")
				assert.NotErrorIs(t, o.err, context.DeadlineExceeded)
				assert.Zero(t, o.elapsed, "the caller does not wait for the log")
			},
		},
		{
			name: "sink returns nil after the default timeout: rolled back", port: true, tx: true, writes: true,
			sink: sinkLate, opts: required,
			assert: func(t *testing.T, o auditOutcome) { rolledBack(t, o, context.DeadlineExceeded) },
		},
		{
			name: "sink panics: rolled back and logged without the value", port: true, tx: true, writes: true,
			sink: sinkPanics, opts: required,
			assert: func(t *testing.T, o auditOutcome) {
				rolledBack(t, o, nil)
				assert.Contains(t, o.logs, "audit sink panicked")
				assert.NotContains(t, o.logs, "secret-value")
				assert.NotContains(t, o.err.Error(), "secret-value")
			},
		},
		{
			name: "store's stale-update error passes through, sink not called", port: true, tx: true, writes: true,
			writeErr: admin.ErrStaleUpdate, sink: sinkOK, opts: required,
			assert: func(t *testing.T, o auditOutcome) { storeRefused(t, o, admin.ErrStaleUpdate) },
		},
		{
			name: "store's escalation error passes through, sink not called", port: true, tx: true, writes: true,
			writeErr: admin.EscalationError{Rule: admin.RuleSelf}, sink: sinkOK, opts: required,
			assert: func(t *testing.T, o auditOutcome) {
				storeRefused(t, o, admin.ErrEscalation)

				var esc admin.EscalationError
				require.ErrorAs(t, o.err, &esc)
				assert.Equal(t, admin.RuleSelf, esc.Rule)
			},
		},
		{
			name: "store's last-holder error passes through, sink not called", port: true, tx: true, writes: true,
			writeErr: admin.ErrLastHolder, sink: sinkOK, opts: required,
			assert: func(t *testing.T, o auditOutcome) { storeRefused(t, o, admin.ErrLastHolder) },
		},
		{
			name: "rollback fails beside the store's refusal: both causes reach the caller", port: true, tx: true,
			writes: true, writeErr: admin.ErrStaleUpdate, sink: sinkOK, opts: required,
			txAnswers: func(fnErr error) error { return errors.Join(fnErr, errRollback) },
			assert: func(t *testing.T, o auditOutcome) {
				require.NoError(t, o.buildErr)
				require.ErrorIs(t, o.err, admin.ErrStaleUpdate)
				require.ErrorIs(t, o.err, errRollback)
				assert.NotErrorIs(t, o.err, admin.ErrAuditFailed)
				assert.Equal(t, 1, strings.Count(o.err.Error(), admin.ErrStaleUpdate.Error()),
					"the change's error is not repeated when the store's already carries it")
				assert.Empty(t, o.events)
			},
		},
		{
			name: "rollback fails beside a failed audit: ErrAuditFailed and the rollback failure", port: true,
			tx: true, writes: true, sink: sinkFails, opts: required,
			txAnswers: func(fnErr error) error { return errors.Join(fnErr, errRollback) },
			assert: func(t *testing.T, o auditOutcome) {
				require.NoError(t, o.buildErr)
				require.ErrorIs(t, o.err, admin.ErrAuditFailed)
				require.ErrorIs(t, o.err, errRollback)
				assert.NotContains(t, o.err.Error(), errSink.Error())
				assert.Empty(t, o.events)
			},
		},
		{
			name: "store answers with its own failure, not wrapping the change's error: both causes reach the caller",
			port: true, tx: true, writes: true, writeErr: admin.ErrLastHolder, sink: sinkOK, opts: required,
			txAnswers: func(error) error { return errRollback },
			assert: func(t *testing.T, o auditOutcome) {
				require.NoError(t, o.buildErr)
				require.ErrorIs(t, o.err, admin.ErrLastHolder)
				require.ErrorIs(t, o.err, errRollback)
				assert.Empty(t, o.events)
			},
		},
		{
			name: "store wraps the change's error: it is not repeated", port: true, tx: true, writes: true,
			writeErr: admin.ErrLastHolder, sink: sinkOK, opts: required,
			txAnswers: func(fnErr error) error { return fmt.Errorf("store: %w", fnErr) },
			assert: func(t *testing.T, o auditOutcome) {
				require.ErrorIs(t, o.err, admin.ErrLastHolder)
				assert.Equal(t, 1, strings.Count(o.err.Error(), admin.ErrLastHolder.Error()))
			},
		},
		{
			name: "store's error unwraps to itself beside a failed audit: bounded, sanitised, ErrAuditFailed kept",
			port: true, tx: true, writes: true, sink: sinkFails, opts: required, realTime: true,
			txAnswers: func(error) error { return &cyclingErr{} },
			assert:    hostileStoreError(admin.ErrAuditFailed),
		},
		{
			name: "store's error unwraps to itself beside a store refusal: bounded, sanitised, the refusal kept",
			port: true, tx: true, writes: true, writeErr: admin.ErrLastHolder, sink: sinkOK, opts: required,
			realTime:  true,
			txAnswers: func(error) error { return &cyclingErr{} },
			assert:    hostileStoreError(admin.ErrLastHolder),
		},
		{
			name: "store's error panics in Unwrap beside a failed audit: no panic, sanitised, ErrAuditFailed kept",
			port: true, tx: true, writes: true, sink: sinkFails, opts: required, realTime: true,
			txAnswers: func(error) error { return &panickingUnwrapErr{} },
			assert:    hostileStoreError(admin.ErrAuditFailed),
		},
		{
			name: "store's error panics in Unwrap beside a store refusal: no panic, sanitised, the refusal kept",
			port: true, tx: true, writes: true, writeErr: admin.ErrLastHolder, sink: sinkOK, opts: required,
			realTime:  true,
			txAnswers: func(error) error { return &panickingUnwrapErr{} },
			assert:    hostileStoreError(admin.ErrLastHolder),
		},
		{
			name: "store's error claims the change's error through Is alone: the change's cause is kept",
			port: true, tx: true, writes: true, writeErr: fmt.Errorf("wrapped: %w", admin.ErrLastHolder),
			sink: sinkOK, opts: required, realTime: true,
			txAnswers: func(fnErr error) error { return &claimingErr{claims: fnErr} },
			assert: func(t *testing.T, o auditOutcome) {
				require.NoError(t, o.buildErr)
				require.Error(t, o.err)
				assert.ErrorIs(t, o.err, admin.ErrLastHolder, "a store error's Is must not stand in for fn's error")
				assert.NotErrorIs(t, o.err, porterr.ErrUnwalkable)
				assert.Zero(t, strings.Count(o.logs, porterr.MsgClassificationAborted))
				assert.True(t, o.run.rolledBack)
				assert.Empty(t, o.events)
			},
		},
		{
			name: "store's error panics in Is only when asked about the change's error: the cause is kept, the answer is safe to inspect",
			port: true, tx: true, writes: true, writeErr: admin.ErrLastHolder, sink: sinkOK, opts: required,
			realTime:  true,
			txAnswers: func(fnErr error) error { return &panickingIsOnTargetErr{target: fnErr} },
			assert: func(t *testing.T, o auditOutcome) {
				require.NoError(t, o.buildErr)
				require.Error(t, o.err)
				assert.NotPanics(t, func() {
					assert.ErrorIs(t, o.err, admin.ErrLastHolder)
					assert.NotErrorIs(t, o.err, errProbe)
				})
				assert.NotContains(t, o.logs, panicValueIs)
				assert.True(t, o.run.rolledBack)
				assert.Empty(t, o.events)
			},
		},
		{
			name: "store's typed nil error beside a store refusal: sanitised, the refusal kept, safe to inspect",
			port: true, tx: true, writes: true, writeErr: admin.ErrLastHolder, sink: sinkOK, opts: required,
			realTime:  true,
			txAnswers: func(error) error { return (*nilIsErr)(nil) },
			assert:    hostileStoreError(admin.ErrLastHolder),
		},
		{
			name: "store's error fans out past the walk budget beside a store refusal: sanitised, the refusal kept",
			port: true, tx: true, writes: true, writeErr: admin.ErrLastHolder, sink: sinkOK, opts: required,
			realTime: true,
			txAnswers: func(error) error {
				kids := make([]error, errwalk.Budget+1)
				for i := range kids {
					kids[i] = errors.New(hostileText)
				}

				return errors.Join(kids...)
			},
			assert: hostileStoreError(admin.ErrLastHolder),
		},
		{
			name: "store returns without running the change: refused, nothing delivered", port: true, tx: true,
			txSkips: true, sink: sinkOK, opts: required,
			assert: func(t *testing.T, o auditOutcome) {
				require.NoError(t, o.buildErr)
				require.Error(t, o.err)
				assert.ErrorContains(t, o.err, "returned without running the change")
				assert.NotErrorIs(t, o.err, admin.ErrAuditFailed)
				assert.Zero(t, o.audits)
				assert.Empty(t, o.events)
			},
		},
		{
			name: "commit fails: the store's error, no event", port: true, tx: true, writes: true, sink: sinkOK,
			commitErr: errCommit, opts: required,
			assert: func(t *testing.T, o auditOutcome) {
				require.NoError(t, o.buildErr)
				require.ErrorIs(t, o.err, errCommit)
				assert.NotErrorIs(t, o.err, admin.ErrAuditFailed)
				assert.Empty(t, o.events)
			},
		},
		{
			name: "option absent keeps the fail-open rule", writes: true, sink: sinkFails,
			assert: func(t *testing.T, o auditOutcome) {
				require.NoError(t, o.buildErr)
				require.NoError(t, o.err)
				assert.False(t, o.required)
				assert.Equal(t, 1, o.audits)
				assert.Len(t, o.events, 1)
				assert.Contains(t, o.logs, "the change is committed")
			},
		},
	}

	for _, kit := range auditKits() {
		for _, tc := range cases {
			t.Run(kit.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				// The bubble's clock is virtual, so the timeouts pass at once.
				body := func(t *testing.T) {
					ctrl := gomock.NewController(t)
					run := &auditTxRun{}

					ctxM := gomock.Any()
					if tc.tx {
						ctxM = inAuditTx()
					}

					if !tc.writes {
						ctxM = nil
					}

					store := kit.expect(ctrl, ctxM, tc.writeErr)

					if tc.port {
						tx := NewMockAuditInTx(ctrl)

						switch {
						case tc.txSkips:
							skippingTx(tx)
						case tc.tx:
							fakeTxAnswering(tx, run, tc.commitErr, tc.txAnswers)
						}

						store = withPort(store, tx)
					}

					var (
						mu       sync.Mutex
						audits   int
						sinkInTx bool
					)

					sink := func(ctx context.Context, _ admin.Change) error {
						mu.Lock()
						audits++
						sinkInTx = ctx.Value(auditTxKey{}) == "tx"
						mu.Unlock()

						switch tc.sink {
						case sinkFails:
							return errSink
						case sinkStale:
							return errSinkStale
						case sinkInBound:
							time.Sleep(time.Second - time.Millisecond)

							return nil
						case sinkPanicsLate:
							time.Sleep(2 * time.Second)
							panic("secret-value")
						case sinkHangs:
							// Fake time: the bubble drains it once the test is done.
							time.Sleep(time.Hour)

							return nil
						case sinkBlocks:
							<-ctx.Done()

							return ctx.Err()
						case sinkLate:
							time.Sleep(admin.DefaultAuditTimeout + time.Second)

							return nil
						case sinkPanics:
							panic("secret-value")
						case sinkGoexits:
							runtime.Goexit()

							return nil
						default:
							return nil
						}
					}

					events := &eventRecorder{}
					var logs bytes.Buffer

					var handler slog.Handler = slog.NewTextHandler(&logs, nil)
					if tc.logHandler != nil {
						handler = tc.logHandler
					}

					if tc.logDropsEndedCtx {
						handler = dropsEndedCtxHandler{handler}
					}

					opts := []requiredAuditOption{
						admin.WithEventSink(func(ctx context.Context, e event.Event) {
							run.sawEvent()
							events.sink(ctx, e)
						}),
						admin.WithLogger(slog.New(handler)),
					}
					if tc.sink != noSink {
						opts = append(opts, admin.WithAudit(sink))
					}

					opts = append(opts, tc.opts...)

					o := auditOutcome{run: run}

					svc, err := kit.build(store, opts)
					o.buildErr = err

					if err == nil {
						o.required = svc.AuditRequired()

						ctx := principalCtx(t, root)
						if tc.ctx != nil {
							ctx = tc.ctx(ctx)
						}

						start := time.Now()
						o.err = boundedWrite(ctx, t, svc)
						o.elapsed = time.Since(start)

						if !tc.realTime {
							// A sink the call abandoned returns later on its
							// own goroutine: let it, so what it does then is
							// seen and the bubble does not report the
							// goroutine as leaked.
							time.Sleep(2 * time.Hour)
							synctest.Wait()
						}
					}

					mu.Lock()
					o.audits = audits
					o.sinkInTx = sinkInTx
					mu.Unlock()

					o.events = events.all()
					o.logs = logs.String()

					tc.assert(t, o)
				}

				if tc.realTime {
					body(t)

					return
				}

				synctest.Test(t, body)
			})
		}
	}
}

// panickingHandler is a slog.Handler whose Handle panics.
type panickingHandler struct{}

func (panickingHandler) Enabled(context.Context, slog.Level) bool  { return true }
func (panickingHandler) Handle(context.Context, slog.Record) error { panic("handler boom") }
func (h panickingHandler) WithAttrs([]slog.Attr) slog.Handler      { return h }
func (h panickingHandler) WithGroup(string) slog.Handler           { return h }

// dropsEndedCtxHandler is a slog.Handler that drops a record logged on a
// context that has ended, as some handlers do.
type dropsEndedCtxHandler struct{ slog.Handler }

func (h dropsEndedCtxHandler) Handle(ctx context.Context, r slog.Record) error {
	if ctx.Err() == nil {
		return h.Handler.Handle(ctx, r)
	}

	// The context has ended: the record is dropped, as the type's doc says.
	return nil
}

func (h dropsEndedCtxHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return dropsEndedCtxHandler{h.Handler.WithAttrs(as)}
}

func (h dropsEndedCtxHandler) WithGroup(n string) slog.Handler {
	return dropsEndedCtxHandler{h.Handler.WithGroup(n)}
}

// slowHandler is a slog.Handler whose Handle takes an hour of the bubble's
// clock.
type slowHandler struct{}

func (slowHandler) Enabled(context.Context, slog.Level) bool { return true }
func (slowHandler) Handle(context.Context, slog.Record) error {
	time.Sleep(time.Hour)

	return nil
}
func (h slowHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h slowHandler) WithGroup(string) slog.Handler      { return h }

// everyWriteOutcome is what one write of TestAuditRequired_EveryWrite made.
type everyWriteOutcome struct {
	run    *auditTxRun
	audits int
	events []event.Event
}

// TestAuditRequired_EveryWrite pins that, under WithAuditRequired, every write
// of Users, Roles and Assignments runs inside one InAuditedTx: each store
// call joins the transaction, the sink receives the change inside it, and the
// event follows the commit. A deactivation of a user already inactive writes
// nothing, delivers nothing and reports nothing, and still revokes after the
// commit (decision E).
func TestAuditRequired_EveryWrite(t *testing.T) {
	t.Parallel()

	const editor = "editor"

	adaUID := id.MustParse(groupID)
	adaNew := identity.UserID(adaUID.String())

	type testCase struct {
		name string
		// call builds the service over a store with the transaction port
		// and makes the write; the store's expectations use inTx.
		call   func(t *testing.T, ctrl *gomock.Controller, tx *MockAuditInTx, opts []requiredAuditOption) error
		assert func(t *testing.T, err error, o everyWriteOutcome)
	}

	inTx := inAuditTx()

	// committed checks a write that committed, with the deliveries and
	// events it made, every event after the commit.
	committed := func(audits, events int) func(*testing.T, error, everyWriteOutcome) {
		return func(t *testing.T, err error, o everyWriteOutcome) {
			t.Helper()

			require.NoError(t, err)
			assert.True(t, o.run.committed)
			assert.Equal(t, audits, o.audits)
			assert.Len(t, o.events, events)
			assert.False(t, o.run.eventBeforeEnd, "the event follows the commit")
		}
	}

	users := func(setup func(s *MockUserStore), write func(ctx context.Context, u *admin.Users) error) func(
		*testing.T, *gomock.Controller, *MockAuditInTx, []requiredAuditOption) error {
		return func(t *testing.T, ctrl *gomock.Controller, tx *MockAuditInTx, opts []requiredAuditOption) error {
			s := NewMockUserStore(ctrl)
			setup(s)

			o := []admin.UsersOption{admin.WithIDGenerator(fixedIDs(t, adaUID))}
			for _, opt := range opts {
				o = append(o, opt)
			}

			u, err := admin.NewUsers(auditedUserStore{s, tx}, o...)
			require.NoError(t, err)

			return write(principalCtx(t, root), u)
		}
	}

	roles := func(setup func(s *MockRoleStore), write func(ctx context.Context, r *admin.Roles) error) func(
		*testing.T, *gomock.Controller, *MockAuditInTx, []requiredAuditOption) error {
		return func(t *testing.T, ctrl *gomock.Controller, tx *MockAuditInTx, opts []requiredAuditOption) error {
			s := NewMockRoleStore(ctrl)
			setup(s)

			o := make([]admin.RolesOption, 0, len(opts))
			for _, opt := range opts {
				o = append(o, opt)
			}

			r, err := admin.NewRoles(auditedRoleStore{s, tx}, o...)
			require.NoError(t, err)

			return write(principalCtx(t, root), r)
		}
	}

	assignments := func(setup func(s *MockAssignmentStore), write func(ctx context.Context, a *admin.Assignments) error) func(
		*testing.T, *gomock.Controller, *MockAuditInTx, []requiredAuditOption) error {
		return func(t *testing.T, ctrl *gomock.Controller, tx *MockAuditInTx, opts []requiredAuditOption) error {
			s := NewMockAssignmentStore(ctrl)
			setup(s)

			o := make([]admin.AssignmentsOption, 0, len(opts))
			for _, opt := range opts {
				o = append(o, opt)
			}

			a, err := admin.NewAssignments(auditedAssignmentStore{s, tx}, o...)
			require.NoError(t, err)

			return write(principalCtx(t, root), a)
		}
	}

	assignmentRead := func(s *MockAssignmentStore, write func() *gomock.Call) {
		gomock.InOrder(
			s.EXPECT().ListAssignments(inTx, ada).Return(nil, int64(4), nil),
			write(),
			s.EXPECT().ListAssignments(inTx, ada).Return(nil, int64(5), nil),
		)
	}

	role := admin.Role{Name: editor, Version: 3}

	cases := []testCase{
		{
			name: "users: create", assert: committed(1, 1),
			call: users(func(s *MockUserStore) {
				s.EXPECT().CreateUser(inTx, gomock.Any()).Return(admin.User{ID: adaNew, Username: "ada", Version: 1}, nil)
			}, func(ctx context.Context, u *admin.Users) error {
				_, err := u.Create(ctx, admin.NewUser{Username: "ada"})
				return err
			}),
		},
		{
			name: "users: update", assert: committed(1, 1),
			call: users(func(s *MockUserStore) {
				s.EXPECT().GetUser(inTx, ada).Return(adaActive, nil)
				s.EXPECT().UpdateUser(inTx, ada, int64(4), gomock.Any(), admin.UsernameRelease{}).Return(adaInactive, false, nil)
			}, func(ctx context.Context, u *admin.Users) error {
				_, err := u.Update(ctx, ada, 4, admin.UserChange{Name: ptr("Ada")})
				return err
			}),
		},
		{
			name: "users: reactivate", assert: committed(1, 1),
			call: users(func(s *MockUserStore) {
				s.EXPECT().GetUser(inTx, ada).Return(adaInactive, nil)
				s.EXPECT().SetActive(inTx, ada, int64(5), true).Return(adaActive, true, nil)
			}, func(ctx context.Context, u *admin.Users) error {
				_, err := u.Reactivate(ctx, ada, 5)
				return err
			}),
		},
		{
			name: "users: deactivate of an inactive user delivers and reports nothing, then revokes", assert: committed(0, 0),
			call: func(t *testing.T, ctrl *gomock.Controller, tx *MockAuditInTx, opts []requiredAuditOption) error {
				revoker := NewMockSessionRevoker(ctrl)
				// The revocation follows the transaction, on a context outside it.
				revoker.EXPECT().DeleteByUser(gomock.Not(inTx), ada).Return(nil).Times(1)

				s := NewMockUserStore(ctrl)
				s.EXPECT().GetUser(inTx, ada).Return(adaInactive, nil)
				s.EXPECT().SetActive(inTx, ada, int64(5), false).Return(adaInactive, false, nil)

				o := []admin.UsersOption{admin.WithSessionRevocation(revoker)}
				for _, opt := range opts {
					o = append(o, opt)
				}

				u, err := admin.NewUsers(auditedUserStore{s, tx}, o...)
				require.NoError(t, err)

				got, err := u.Deactivate(principalCtx(t, root), ada, 5)
				assert.Equal(t, adaInactive, got, "the stored record, at its current version")

				return err
			},
		},
		{
			name: "users: delete", assert: committed(1, 1),
			call: users(func(s *MockUserStore) {
				s.EXPECT().GetUser(inTx, ada).Return(adaActive, nil)
				s.EXPECT().DeleteUser(inTx, ada, int64(4)).Return(nil)
			}, func(ctx context.Context, u *admin.Users) error {
				return u.Delete(ctx, ada, 4)
			}),
		},
		{
			name: "users: set password", assert: committed(1, 1),
			call: users(func(s *MockUserStore) {
				s.EXPECT().GetUser(inTx, ada).Return(adaActive, nil)
				s.EXPECT().CurrentPasswordHash(inTx, ada).Return(nil, nil)
				s.EXPECT().SetPassword(inTx, ada, int64(4), gomock.Any(), gomock.Any()).Return(adaInactive, nil)
			}, func(ctx context.Context, u *admin.Users) error {
				_, err := u.SetPassword(ctx, ada, 4, []byte(goodPassword))
				return err
			}),
		},
		{
			name: "roles: create", assert: committed(1, 1),
			call: roles(func(s *MockRoleStore) {
				s.EXPECT().CreateRole(inTx, gomock.Any()).Return(admin.Role{Name: editor, Version: 1}, nil)
			}, func(ctx context.Context, r *admin.Roles) error {
				_, err := r.Create(ctx, admin.Role{Name: editor})
				return err
			}),
		},
		{
			name: "roles: delete", assert: committed(1, 1),
			call: roles(func(s *MockRoleStore) {
				s.EXPECT().GetRole(inTx, editor).Return(role, nil)
				s.EXPECT().DeleteRole(inTx, editor, int64(3), true).Return(nil)
			}, func(ctx context.Context, r *admin.Roles) error {
				return r.Delete(ctx, editor, 3, true)
			}),
		},
		{
			name: "assignments: remove", assert: committed(1, 1),
			call: assignments(func(s *MockAssignmentStore) {
				assignmentRead(s, func() *gomock.Call {
					return s.EXPECT().RemoveAssignment(inTx, ada, int64(4), "g-1").Return(int64(5), nil).Call
				})
			}, func(ctx context.Context, a *admin.Assignments) error {
				_, err := a.Remove(ctx, ada, 4, "g-1")
				return err
			}),
		},
		{
			name: "assignments: set primary", assert: committed(1, 1),
			call: assignments(func(s *MockAssignmentStore) {
				assignmentRead(s, func() *gomock.Call {
					return s.EXPECT().SetPrimary(inTx, ada, int64(4), "g-1").Return(int64(5), nil).Call
				})
			}, func(ctx context.Context, a *admin.Assignments) error {
				_, err := a.SetPrimary(ctx, ada, 4, "g-1")
				return err
			}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			tx := NewMockAuditInTx(ctrl)
			run := &auditTxRun{}
			fakeTx(tx, run, nil)

			var (
				mu     sync.Mutex
				audits int
			)

			sink := func(ctx context.Context, _ admin.Change) error {
				mu.Lock()
				defer mu.Unlock()

				audits++

				if ctx.Value(auditTxKey{}) != "tx" {
					return errors.New("the sink ran outside the transaction")
				}

				return nil
			}

			events := &eventRecorder{}
			opts := []requiredAuditOption{
				admin.WithAuditRequired(), admin.WithAudit(sink), admin.WithLogger(discardLogger()),
				admin.WithEventSink(func(ctx context.Context, e event.Event) {
					run.sawEvent()
					events.sink(ctx, e)
				}),
			}

			err := tc.call(t, ctrl, tx, opts)

			mu.Lock()
			o := everyWriteOutcome{run: run, audits: audits, events: events.all()}
			mu.Unlock()

			tc.assert(t, err, o)
		})
	}
}

// TestAuditRequired_AssignmentAfterRead pins the after-read of an assignment
// write. Under required audit a failed after-read, or one at a version other
// than the write's, fails the write inside the transaction, so it rolls back
// before the sink is called: a commit failing after it (as PostgreSQL fails
// the commit of a transaction whose statement failed) cannot leave the sink
// holding a record of a change that was not made. Fail-open audit delivers the
// change without an after record and logs, as before.
func TestAuditRequired_AssignmentAfterRead(t *testing.T) {
	t.Parallel()

	errRead := errors.New("current transaction is aborted")
	errCommit := errors.New("commit failed: transaction aborted")

	type outcome struct {
		err     error
		run     *auditTxRun
		changes []admin.Change
		events  []event.Event
		logs    string
	}

	type testCase struct {
		name     string
		required bool
		// afterVersion and afterErr are the after-read's answer.
		afterVersion int64
		afterErr     error
		assert       func(t *testing.T, o outcome)
	}

	refused := func(match error) func(t *testing.T, o outcome) {
		return func(t *testing.T, o outcome) {
			require.Error(t, o.err)
			if match != nil {
				require.ErrorIs(t, o.err, match)
			}
			assert.NotErrorIs(t, o.err, admin.ErrStaleUpdate)
			assert.NotErrorIs(t, o.err, errCommit, "the write rolls back: the commit is never reached")
			assert.True(t, o.run.rolledBack)
			assert.Empty(t, o.changes, "the sink receives no record of a change that was not made")
			assert.Empty(t, o.events)
		}
	}

	cases := []testCase{
		{
			name: "required: a failed after-read rolls back before delivery", required: true,
			afterErr: errRead, assert: refused(errRead),
		},
		{
			name: "required: an after-read at another version rolls back before delivery", required: true,
			afterVersion: 6, assert: refused(nil),
		},
		{
			name: "fail-open: a failed after-read delivers without an after record", afterErr: errRead,
			assert: func(t *testing.T, o outcome) {
				require.NoError(t, o.err)
				require.Len(t, o.changes, 1)
				assert.NotNil(t, o.changes[0].Before)
				assert.Nil(t, o.changes[0].After)
				assert.Len(t, o.events, 1)
				assert.Contains(t, o.logs, "delivered without an after record")
			},
		},
		{
			name: "fail-open: an after-read at another version delivers without an after record", afterVersion: 6,
			assert: func(t *testing.T, o outcome) {
				require.NoError(t, o.err)
				require.Len(t, o.changes, 1)
				assert.Nil(t, o.changes[0].After)
				assert.Len(t, o.events, 1)
				assert.Contains(t, o.logs, "delivered without an after record")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			s := NewMockAssignmentStore(ctrl)

			var afterRoles []*identity.AssignedRole
			if tc.afterErr == nil {
				afterRoles = []*identity.AssignedRole{{ID: "g-1", Name: "editor"}}
			}

			gomock.InOrder(
				s.EXPECT().ListAssignments(gomock.Any(), ada).Return(nil, int64(4), nil),
				s.EXPECT().AddAssignment(gomock.Any(), ada, int64(4), gomock.Any()).Return(int64(5), nil),
				s.EXPECT().ListAssignments(gomock.Any(), ada).Return(afterRoles, tc.afterVersion, tc.afterErr),
			)

			run := &auditTxRun{}

			var store admin.AssignmentStore = s

			var (
				mu      sync.Mutex
				changes []admin.Change
			)

			events := &eventRecorder{}

			var logs bytes.Buffer

			opts := []admin.AssignmentsOption{
				admin.WithAudit(func(_ context.Context, c admin.Change) error {
					mu.Lock()
					defer mu.Unlock()

					changes = append(changes, c)

					return nil
				}),
				admin.WithEventSink(events.sink),
				admin.WithLogger(slog.New(slog.NewTextHandler(&logs, nil))),
			}

			if tc.required {
				tx := NewMockAuditInTx(ctrl)
				// The commit's failure stands in for PostgreSQL refusing to
				// commit a transaction whose after-read failed.
				fakeTx(tx, run, errCommit)

				store = auditedAssignmentStore{s, tx}
				opts = append(opts, admin.WithAuditRequired())
			}

			svc, err := admin.NewAssignments(store, opts...)
			require.NoError(t, err)

			_, err = svc.Add(principalCtx(t, root), ada, 4, admin.Assignment{Role: "editor"})

			mu.Lock()
			o := outcome{err: err, run: run, changes: changes, events: events.all(), logs: logs.String()}
			mu.Unlock()

			tc.assert(t, o)
		})
	}
}

// TestCanOpenAuditedTx pins how each service reports its store's
// AuditTxOpener: the store's answer when it implements the capability, and
// true, the store taken at its word, when it does not.
func TestCanOpenAuditedTx(t *testing.T) {
	t.Parallel()

	type opener interface{ CanOpenAuditedTx() bool }

	type (
		openerUserStore struct {
			*MockUserStore
			*MockAuditTxOpener
		}
		openerRoleStore struct {
			*MockRoleStore
			*MockAuditTxOpener
		}
		openerAssignmentStore struct {
			*MockAssignmentStore
			*MockAuditTxOpener
		}
	)

	// build makes one service; a nil o builds over a store without the
	// capability.
	builds := map[string]func(ctrl *gomock.Controller, o *MockAuditTxOpener) (opener, error){
		"users": func(ctrl *gomock.Controller, o *MockAuditTxOpener) (opener, error) {
			var s admin.UserStore = NewMockUserStore(ctrl)
			if o != nil {
				s = openerUserStore{NewMockUserStore(ctrl), o}
			}

			return admin.NewUsers(s)
		},
		"roles": func(ctrl *gomock.Controller, o *MockAuditTxOpener) (opener, error) {
			var s admin.RoleStore = NewMockRoleStore(ctrl)
			if o != nil {
				s = openerRoleStore{NewMockRoleStore(ctrl), o}
			}

			return admin.NewRoles(s)
		},
		"assignments": func(ctrl *gomock.Controller, o *MockAuditTxOpener) (opener, error) {
			var s admin.AssignmentStore = NewMockAssignmentStore(ctrl)
			if o != nil {
				s = openerAssignmentStore{NewMockAssignmentStore(ctrl), o}
			}

			return admin.NewAssignments(s)
		},
	}

	type testCase struct {
		name string
		// capability is whether the store implements AuditTxOpener, and
		// answer what it answers.
		capability, answer bool
		assert             func(t *testing.T, got bool)
	}

	cases := []testCase{
		{
			name: "a store without the capability is taken at its word",
			assert: func(t *testing.T, got bool) {
				assert.True(t, got)
			},
		},
		{
			name: "a store that can open its own transaction", capability: true, answer: true,
			assert: func(t *testing.T, got bool) {
				assert.True(t, got)
			},
		},
		{
			name: "a store that cannot open its own transaction", capability: true, answer: false,
			assert: func(t *testing.T, got bool) {
				assert.False(t, got)
			},
		},
	}

	for svc, build := range builds {
		for _, tc := range cases {
			t.Run(svc+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				ctrl := gomock.NewController(t)

				var o *MockAuditTxOpener
				if tc.capability {
					o = NewMockAuditTxOpener(ctrl)
					o.EXPECT().CanOpenAuditedTx().Return(tc.answer).AnyTimes()
				}

				s, err := build(ctrl, o)
				require.NoError(t, err)

				tc.assert(t, s.CanOpenAuditedTx())
			})
		}
	}
}
