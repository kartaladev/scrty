package admin_test

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

const (
	noticeOld = "old@example.com"
	noticeNew = "new@example.com"
)

// noticeCall is what a notifier saw of one call.
type noticeCall struct {
	user        identity.UserID
	previous    string
	changedAt   time.Time
	ctxErr      error
	hasDeadline bool
}

// noticeRecorder is a notifier that records its calls and answers with act.
type noticeRecorder struct {
	mu    sync.Mutex
	calls []noticeCall
	act   func(ctx context.Context) error
}

func (r *noticeRecorder) notify(ctx context.Context, user identity.UserID, previous string, at time.Time) error {
	_, has := ctx.Deadline()

	r.mu.Lock()
	r.calls = append(r.calls, noticeCall{
		user: user, previous: previous, changedAt: at, ctxErr: ctx.Err(), hasDeadline: has,
	})
	r.mu.Unlock()

	if r.act == nil {
		return nil
	}

	return r.act(ctx)
}

func (r *noticeRecorder) seen() []noticeCall {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]noticeCall(nil), r.calls...)
}

// TestUsersEmailChangeNotice pins when Users.Update tells the previous
// address of an email change, and that the notice never changes the outcome of
// the update.
func TestUsersEmailChangeNotice(t *testing.T) {
	t.Parallel()

	stamp := testNow.Add(-time.Minute)

	type result struct {
		got     admin.User
		err     error
		calls   []noticeCall
		log     string
		elapsed time.Duration
		// order is the sequence of "revoke" and "notice" as they happened;
		// revokeAt is how long after the call began the revoker ran.
		order    []string
		revokeAt time.Duration
		audits   []admin.Change
		run      *auditTxRun
	}

	type testCase struct {
		name string
		// stored is the email the user holds; newEmail is what the change names.
		stored   string
		newEmail string
		// zeroStamp makes the store's answer carry no update time.
		zeroStamp bool
		// noNotifier builds the Users without WithEmailChangeNotice.
		noNotifier bool
		// viaImport changes the email through the Importer instead of Update.
		viaImport bool
		act       func(ctx context.Context) error
		// ctx modifies the caller's context; nil leaves it unchanged.
		ctx func(ctx context.Context) context.Context
		// cancelOnCommit cancels the caller's context as the store commits.
		cancelOnCommit bool
		// version is the version the caller sends; 0 means the stored one, 3.
		version int64
		// getErr and updateErr are the store's answers to the read and the
		// conditional write.
		getErr, updateErr error
		// rename adds a username change the store reports as a rename, with a
		// session revoker answering revokeErr.
		rename    bool
		revokeErr error
		// audit adds an audit sink; txFail makes the audit delivery required
		// and failing, so the change rolls back.
		audit, txFail bool
		assert        func(t *testing.T, r result)
	}

	called := func(previous string, at time.Time) func(t *testing.T, r result) {
		return func(t *testing.T, r result) {
			require.NoError(t, r.err)
			require.Len(t, r.calls, 1)
			assert.Equal(t, noticeCall{
				user: ada, previous: previous, changedAt: at, hasDeadline: true,
			}, r.calls[0])
		}
	}

	notCalled := func(t *testing.T, r result) {
		require.NoError(t, r.err)
		assert.Empty(t, r.calls)
		assert.Empty(t, r.log)
	}

	// failed: the update succeeded, the notifier ran, and the one Error record
	// names the user and neither address.
	failed := func(t *testing.T, r result) {
		require.NoError(t, r.err)
		assert.Equal(t, noticeNew, r.got.Email)
		require.Len(t, r.calls, 1)
		assert.Contains(t, r.log, `"level":"ERROR"`)
		assert.Contains(t, r.log, `"user":"ada"`)
		assert.NotContains(t, r.log, noticeOld)
		assert.NotContains(t, r.log, noticeNew)
		assert.NotContains(t, r.log, "secret-detail")
	}

	cases := []testCase{
		{
			name:   "changed address notifies the previous one",
			stored: noticeOld, newEmail: noticeNew,
			assert: called(noticeOld, stamp),
		},
		{
			name:   "the Users clock stands in for a missing update time",
			stored: noticeOld, newEmail: noticeNew, zeroStamp: true,
			assert: called(noticeOld, testNow),
		},
		{name: "case-only change is not noticed", stored: noticeOld, newEmail: "OLD@Example.com", assert: notCalled},
		{name: "same address re-sent is not noticed", stored: noticeOld, newEmail: noticeOld, assert: notCalled},
		{name: "change from no email is not noticed", stored: "", newEmail: noticeNew, assert: notCalled},
		{
			name:   "change to empty notifies the previous address",
			stored: noticeOld, newEmail: "",
			assert: called(noticeOld, stamp),
		},
		{name: "no notifier does nothing", stored: noticeOld, newEmail: noticeNew, noNotifier: true, assert: notCalled},
		{
			name: "import changing the email does not notify", stored: noticeOld, newEmail: noticeNew, viaImport: true,
			assert: notCalled,
		},
		{
			name: "notifier error is logged and the update stands", stored: noticeOld, newEmail: noticeNew,
			act:    func(context.Context) error { return errors.New("smtp refused " + noticeOld + " secret-detail") },
			assert: failed,
		},
		{
			name: "notifier panic is recovered and logged", stored: noticeOld, newEmail: noticeNew,
			act:    func(context.Context) error { panic("boom " + noticeOld + " secret-detail") },
			assert: failed,
		},
		{
			name: "notifier that hangs is cut at the bound", stored: noticeOld, newEmail: noticeNew,
			act: func(ctx context.Context) error {
				<-ctx.Done()

				return ctx.Err()
			},
			assert: func(t *testing.T, r result) {
				failed(t, r)
				assert.Positive(t, r.elapsed)
				assert.LessOrEqual(t, r.elapsed, time.Minute)
			},
		},
		{
			name: "caller cancelling after the commit still sends the notice", stored: noticeOld, newEmail: noticeNew,
			cancelOnCommit: true,
			assert:         called(noticeOld, stamp),
		},
		{
			name:   "caller cancelled before the call still sends the notice on a live context",
			stored: noticeOld, newEmail: noticeNew,
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: called(noticeOld, stamp),
		},
		{
			name:   "notifier that hangs is cut at the bound and logged as a timeout",
			stored: noticeOld, newEmail: noticeNew,
			act: func(ctx context.Context) error {
				<-ctx.Done()

				return ctx.Err()
			},
			assert: func(t *testing.T, r result) {
				failed(t, r)
				assert.Contains(t, r.log, `"reason":"email-change-notifier-timeout"`)
			},
		},
		{
			name: "a notifier error is logged as an error, not a timeout", stored: noticeOld, newEmail: noticeNew,
			act: func(context.Context) error { return errors.New("smtp refused") },
			assert: func(t *testing.T, r result) {
				failed(t, r)
				assert.Contains(t, r.log, `"reason":"email-change-notifier"`)
			},
		},
		{
			name:     "letters that fold only under Unicode case folding are a change",
			stored:   "u\u017fer@example.com",
			newEmail: "user@example.com",
			assert:   called("u\u017fer@example.com", stamp),
		},
		{
			// strings.ToLower maps U+0130 to "i", but IDNA sends mail for
			// the edited domain elsewhere.
			name:     "a dotted capital I folding to the stored address under Unicode is a change",
			stored:   "alice@icorp.example",
			newEmail: "alice@\u0130corp.example",
			assert:   called("alice@icorp.example", stamp),
		},
		{
			name:     "a Kelvin sign folding to the stored address under Unicode is a change",
			stored:   "alice@kcorp.example",
			newEmail: "alice@\u212Acorp.example",
			assert:   called("alice@kcorp.example", stamp),
		},
		{
			name: "a slow notice does not delay the revocation after a rename", stored: noticeOld, newEmail: noticeNew,
			rename: true,
			act: func(ctx context.Context) error {
				<-ctx.Done()

				return ctx.Err()
			},
			assert: func(t *testing.T, r result) {
				require.NoError(t, r.err)
				assert.Equal(t, []string{"revoke", "notice"}, r.order)
				assert.Zero(t, r.revokeAt, "the revoker ran before any of the notice's time passed")
			},
		},
		{
			name: "a failed revocation does not suppress the notice", stored: noticeOld, newEmail: noticeNew,
			rename: true, revokeErr: errors.New("sessions store down"),
			assert: func(t *testing.T, r result) {
				require.ErrorIs(t, r.err, admin.ErrSessionsNotRevoked)
				assert.Equal(t, noticeNew, r.got.Email)
				assert.Equal(t, []string{"revoke", "notice"}, r.order)
				require.Len(t, r.calls, 1)
				assert.Equal(t, noticeOld, r.calls[0].previous)
			},
		},
		{
			name:   "a stale version is refused and nothing is noticed",
			stored: noticeOld, newEmail: noticeNew, version: 2,
			assert: func(t *testing.T, r result) {
				require.ErrorIs(t, r.err, admin.ErrStaleUpdate)
				assert.Empty(t, r.calls)
			},
		},
		{
			name: "a store write error is returned and nothing is noticed", stored: noticeOld, newEmail: noticeNew,
			updateErr: errors.New("write failed"),
			assert: func(t *testing.T, r result) {
				require.Error(t, r.err)
				assert.Empty(t, r.calls)
			},
		},
		{
			name: "an unknown user is refused and nothing is noticed", stored: noticeOld, newEmail: noticeNew,
			getErr: admin.ErrNotFound,
			assert: func(t *testing.T, r result) {
				require.ErrorIs(t, r.err, admin.ErrNotFound)
				assert.Empty(t, r.calls)
			},
		},
		{
			name:   "a required audit that fails rolls the change back and nothing is noticed",
			stored: noticeOld, newEmail: noticeNew,
			txFail: true,
			assert: func(t *testing.T, r result) {
				require.Error(t, r.err)
				assert.True(t, r.run.rolledBack)
				assert.Empty(t, r.calls)
			},
		},
		{
			name:   "with an audit sink the before record is delivered and the notice is sent",
			stored: noticeOld, newEmail: noticeNew,
			audit: true,
			assert: func(t *testing.T, r result) {
				require.NoError(t, r.err)
				require.Len(t, r.calls, 1)
				assert.Equal(t, noticeOld, r.calls[0].previous)
				require.Len(t, r.audits, 1)
				before, ok := r.audits[0].Before.(admin.User)
				require.True(t, ok, "the audit sink receives the before record")
				after, ok := r.audits[0].After.(admin.User)
				require.True(t, ok)
				assert.Equal(t, noticeOld, before.Email)
				assert.Equal(t, noticeNew, after.Email)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				store := NewMockUserStore(ctrl)

				ctx, cancel := context.WithCancel(principalCtx(t, root))
				defer cancel()

				if tc.ctx != nil {
					ctx = tc.ctx(ctx)
				}

				before := admin.User{ID: ada, Username: "ada", Active: true, Version: 3, Email: tc.stored}
				after := before
				after.Version, after.Email, after.UpdatedAt = 4, tc.newEmail, stamp

				if tc.zeroStamp {
					after.UpdatedAt = time.Time{}
				}

				if tc.getErr != nil {
					store.EXPECT().GetUser(gomock.Any(), ada).Return(admin.User{}, tc.getErr).AnyTimes()
				} else {
					store.EXPECT().GetUser(gomock.Any(), ada).Return(before, nil).AnyTimes()
				}

				update := func(
					context.Context, identity.UserID, int64, admin.UserChange, admin.UsernameRelease,
				) (admin.User, bool, error) {
					if tc.updateErr != nil {
						return admin.User{}, false, tc.updateErr
					}

					if tc.cancelOnCommit {
						cancel()
					}

					return after, tc.rename, nil
				}

				store.EXPECT().UpdateUser(gomock.Any(), ada, int64(3), gomock.Any(), gomock.Any()).
					DoAndReturn(update).AnyTimes()

				var (
					omu   sync.Mutex
					order []string
				)

				mark := func(what string) {
					omu.Lock()
					defer omu.Unlock()

					order = append(order, what)
				}

				start := time.Now()

				var revokeAt time.Duration

				logs := &syncBuffer{}
				rec := &noticeRecorder{act: func(ctx context.Context) error {
					mark("notice")

					if tc.act == nil {
						return nil
					}

					return tc.act(ctx)
				}}
				opts := []admin.UsersOption{
					admin.WithClock(fixedClock()),
					admin.WithLogger(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))),
				}

				if !tc.noNotifier {
					opts = append(opts, admin.WithEmailChangeNotice(rec.notify))
				}

				if tc.rename {
					revoker := NewMockSessionRevoker(ctrl)
					revoke := func(context.Context, identity.UserID) error {
						mark("revoke")
						revokeAt = time.Since(start)

						return tc.revokeErr
					}
					revoker.EXPECT().DeleteByUser(gomock.Any(), ada).DoAndReturn(revoke)
					opts = append(opts, admin.WithSessionRevocation(revoker))
				}

				audit := &auditRecorder{}
				if tc.audit {
					opts = append(opts, admin.WithAudit(audit.sink))
				}

				var (
					ustore admin.UserStore = store
					run                    = &auditTxRun{}
				)

				if tc.txFail {
					tx := NewMockAuditInTx(ctrl)
					fakeTx(tx, run, nil)

					failingSink := func(context.Context, admin.Change) error { return errors.New("audit store down") }

					ustore = auditedUserStore{store, tx}
					opts = append(opts, admin.WithAudit(failingSink), admin.WithAuditRequired())
				}

				users := newUsers(t, ustore, opts...)

				var (
					got admin.User
					err error
				)

				if tc.viaImport {
					err = importEmailChange(ctx, t, tc.newEmail)
				} else {
					email := tc.newEmail
					change := admin.UserChange{Email: &email}

					if tc.rename {
						name := "ada2"
						change.Username = &name
					}

					version := tc.version
					if version == 0 {
						version = 3
					}

					got, err = users.Update(ctx, ada, version, change)
				}

				elapsed := time.Since(start)

				omu.Lock()
				seq := append([]string(nil), order...)
				omu.Unlock()

				tc.assert(t, result{
					got: got, err: err, calls: rec.seen(), log: logs.String(), elapsed: elapsed,
					order: seq, revokeAt: revokeAt, audits: audit.all(), run: run,
				})
			})
		})
	}
}

// importEmailChange imports a user whose email differs from the stored one.
func importEmailChange(ctx context.Context, t *testing.T, email string) error {
	t.Helper()

	ctrl := gomock.NewController(t)
	store, recognizer := NewMockImportStore(ctrl), NewMockRecognizer(ctrl)
	recognizer.EXPECT().Recognizes(importHash).Return(true).AnyTimes()
	store.EXPECT().ImportUser(gomock.Any(), gomock.Any(), admin.UsernameRelease{}).Return(admin.ImportResult{Outcome: admin.ImportUpdated}, nil)

	im, err := admin.NewImporter(store, recognizer)
	require.NoError(t, err)

	in := importedAda()
	in.Email = email
	_, err = im.Import(ctx, in)

	return err
}

// TestUsersEmailChangeNoticeOption pins how the option is wired: a nil
// notifier fails at construction, and the accessor tells whether one is set.
func TestUsersEmailChangeNoticeOption(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []admin.UsersOption
		assert func(t *testing.T, u *admin.Users, err error)
	}

	noop := func(context.Context, identity.UserID, string, time.Time) error { return nil }

	cases := []testCase{
		{
			name: "no option reports no notice",
			assert: func(t *testing.T, u *admin.Users, err error) {
				require.NoError(t, err)
				assert.False(t, u.SendsEmailChangeNotice())
			},
		},
		{
			name: "a notifier reports a notice",
			opts: []admin.UsersOption{admin.WithEmailChangeNotice(noop)},
			assert: func(t *testing.T, u *admin.Users, err error) {
				require.NoError(t, err)
				assert.True(t, u.SendsEmailChangeNotice())
			},
		},
		{
			name: "a nil notifier is a configuration error",
			opts: []admin.UsersOption{admin.WithEmailChangeNotice(nil)},
			assert: func(t *testing.T, u *admin.Users, err error) {
				require.ErrorIs(t, err, admin.ErrConfig)
				assert.Nil(t, u)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			u, err := admin.NewUsers(NewMockUserStore(gomock.NewController(t)), tc.opts...)
			tc.assert(t, u, err)
		})
	}
}
