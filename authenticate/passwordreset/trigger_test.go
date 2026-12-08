package passwordreset_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/token/onetime"
)

// triggerEnv is one Trigger under test, with the messages its sender was
// handed, accepted or not.
type triggerEnv struct {
	f    *fixture
	r    *passwordreset.Resets
	sent *capture
}

// asAdmin names an administrator principal in ctx, as the admin chain does.
func asAdmin(ctx context.Context) context.Context {
	return identity.WithPrincipal(ctx, &identity.Principal{ID: "u-admin", Username: "root"})
}

// honouredAs reports whether a manager of purpose over the fixture's store
// honours token.
func honouredAs(t *testing.T, f *fixture, purpose, token string) bool {
	t.Helper()

	m, err := onetime.New(purpose, onetime.WithStore(f.store), onetime.WithClock(f.clock))
	require.NoError(t, err)

	_, err = m.Check(t.Context(), token, "")

	return err == nil
}

// errQuotesAddress is a sender failure whose text quotes the recipient, as an
// SMTP server's answer may.
var errQuotesAddress = errors.New("smtp 550 mailbox " + adaEmail + " unavailable")

// hangUpKey carries, in a test's context, the cancel of that context.
type hangUpKey struct{}

// ctxHonouringStore is the fixture's memory store behind a store that, like a
// database store, refuses to work for a context that has ended.
func ctxHonouringStore(f *fixture) onetime.Store {
	store := NewMockTokenStore(f.ctrl)
	store.EXPECT().Insert(gomock.Any(), gomock.Any()).
		DoAndReturn(func(ctx context.Context, tok onetime.Token) error {
			if err := ctx.Err(); err != nil {
				return err
			}

			return f.store.Insert(ctx, tok)
		}).AnyTimes()
	store.EXPECT().FindByID(gomock.Any(), gomock.Any()).
		DoAndReturn(func(ctx context.Context, tokenID id.ID) (*onetime.Token, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			return f.store.FindByID(ctx, tokenID)
		}).AnyTimes()
	store.EXPECT().Consume(gomock.Any(), gomock.Any(), gomock.Any()).
		DoAndReturn(func(ctx context.Context, tokenID id.ID, at time.Time) error {
			if err := ctx.Err(); err != nil {
				return err
			}

			return f.store.Consume(ctx, tokenID, at)
		}).AnyTimes()

	return store
}

func TestTrigger(t *testing.T) {
	t.Parallel()

	// loads answers LoadByUserID(adaID) with details and err, and nothing
	// else of the user store.
	loads := func(details *identity.Details, err error) func(t *testing.T, f *fixture) {
		return func(_ *testing.T, f *fixture) {
			f.users.EXPECT().LoadByUserID(gomock.Any(), adaID).Return(details, err).AnyTimes()
		}
	}
	// adaWith loads ada changed by change.
	adaWith := func(change func(d *identity.Details)) func(t *testing.T, f *fixture) {
		return func(t *testing.T, f *fixture) {
			d := ada(t)
			if change != nil {
				change(d)
			}
			loads(d, nil)(t, f)
		}
	}
	noPassword := func(d *identity.Details) { d.Password = nil }
	unverified := func(d *identity.Details) { d.EmailVerifiedAt = time.Time{} }
	inactive := func(d *identity.Details) { d.Active = false }

	nothingIssued := func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome) {
		t.Helper()

		assert.Zero(t, out)
		assert.Empty(t, e.sent.all(), "nothing may be queued")
		assert.Zero(t, e.f.store.Len(), "nothing may be issued")
	}
	refused := func(reason string) func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
		return func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
			t.Helper()

			require.ErrorIs(t, err, passwordreset.ErrTriggerNotAllowed)

			var refusal *passwordreset.TriggerRefusal
			require.ErrorAs(t, err, &refusal)
			assert.Equal(t, reason, refusal.Reason)
			assert.Contains(t, err.Error(), reason)
			nothingIssued(t, e, out)
		}
	}
	// failed asserts a load failure that is not a refusal and issues nothing.
	failed := func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
		t.Helper()

		require.Error(t, err)
		assert.NotErrorIs(t, err, passwordreset.ErrTriggerNotAllowed)
		assert.NotErrorIs(t, err, identity.ErrUserNotFound)
		assert.Contains(t, e.f.logs.String(), "level=ERROR")
		nothingIssued(t, e, out)
	}
	// revoked asserts the sender refused the one message, the trigger is
	// unavailable with cause, and the token that message carried is refused at
	// redemption.
	revoked := func(cause error) func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
		return func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
			t.Helper()

			require.ErrorIs(t, err, passwordreset.ErrTriggerUnavailable)
			require.ErrorIs(t, err, cause)
			assert.Zero(t, out)

			sent := e.sent.all()
			require.Len(t, sent, 1, "the sender was handed the message once")

			_, rErr := e.r.Redeem(t.Context(), tokenFromLink(t, linkIn(t, sent[0])), goodPassword)
			assert.ErrorIs(t, rErr, passwordreset.ErrInvalidReset, "no unqueued link stays valid")
		}
	}
	queueFull := func(context.Context) error { return notify.ErrQueueFull }

	type testCase struct {
		name  string
		setup func(t *testing.T, f *fixture)
		opts  func(f *fixture) []passwordreset.Option
		// send is the sender's answer; nil accepts the message.
		send   func(ctx context.Context) error
		ctx    func(ctx context.Context) context.Context
		assert func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error)
	}

	cases := []testCase{
		{
			name:  "user with a password is queued a reset of the administrator purpose",
			setup: func(t *testing.T, f *fixture) { f.storeUser(ada(t)) },
			ctx:   asAdmin,
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.NoError(t, err)
				assert.Equal(t, passwordreset.TriggerReset, out.Kind)
				assert.Equal(t, "reset", out.Kind.String())
				assert.Equal(t, epoch.Add(30*time.Minute), out.ExpiresAt, "the reset lifetime")

				sent := e.sent.all()
				require.Len(t, sent, 1)
				assert.Equal(t, adaEmail, sent[0].To)
				assert.Equal(t, "Reset your password", sent[0].Subject, "the reset renderer")

				token := tokenFromLink(t, linkIn(t, sent[0]))
				assert.True(t, honouredAs(t, e.f, passwordreset.PurposeAdminReset, token))
				assert.False(t, honouredAs(t, e.f, passwordreset.PurposeReset, token),
					"never the self-service purpose")

				res, rErr := e.r.Redeem(t.Context(), token, goodPassword)
				require.NoError(t, rErr, "the triggered link redeems")
				assert.Equal(t, adaID, res.User)
				assert.False(t, res.Invitation)
			},
		},
		{
			name:  "user without a password is queued an invitation",
			setup: adaWith(noPassword),
			ctx:   asAdmin,
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.NoError(t, err)
				assert.Equal(t, passwordreset.TriggerInvitation, out.Kind)
				assert.Equal(t, "invitation", out.Kind.String())
				assert.Equal(t, epoch.Add(72*time.Hour), out.ExpiresAt, "the invitation lifetime")

				sent := e.sent.all()
				require.Len(t, sent, 1)
				assert.Equal(t, adaEmail, sent[0].To)
				assert.Equal(t, "Set your password", sent[0].Subject, "the invitation renderer")
				assert.True(t, honouredAs(t, e.f, passwordreset.PurposeInvitation,
					tokenFromLink(t, linkIn(t, sent[0]))))
			},
		},
		{
			name:  "consumer reset lifetime applies to the triggered reset",
			setup: adaWith(nil),
			opts:  opt(passwordreset.WithResetLifetime(10 * time.Minute)),
			ctx:   asAdmin,
			assert: func(t *testing.T, _ *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.NoError(t, err)
				assert.Equal(t, epoch.Add(10*time.Minute), out.ExpiresAt)
			},
		},
		{
			name:  "a system actor may trigger",
			setup: adaWith(nil),
			ctx:   func(ctx context.Context) context.Context { return admin.WithSystemActor(ctx, "sync") },
			assert: func(t *testing.T, _ *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.NoError(t, err)
				assert.Equal(t, passwordreset.TriggerReset, out.Kind)
			},
		},
		{
			// Lockout is kept by the sign-in, keyed on the username, outside every
			// port a Resets has: the trigger reads the user record and nothing
			// else, so a locked-out user is queued, and the lockout is cleared
			// when the link is redeemed.
			name:  "user locked out by failed sign-ins is still queued",
			setup: adaWith(nil),
			ctx:   asAdmin,
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.NoError(t, err)
				assert.Equal(t, passwordreset.TriggerReset, out.Kind)
				assert.Len(t, e.sent.all(), 1)
			},
		},
		{
			name: "no actor fails before anything is loaded",
			// No expectation is set on the user store: a load fails the test.
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.ErrorIs(t, err, admin.ErrNoActor)
				nothingIssued(t, e, out)
			},
		},
		{
			name: "a principal that is no valid actor is no actor",
			ctx: func(ctx context.Context) context.Context {
				return identity.WithPrincipal(ctx, &identity.Principal{ID: "system:forged"})
			},
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.ErrorIs(t, err, admin.ErrNoActor)
				nothingIssued(t, e, out)
			},
		},
		{
			name:   "inactive user",
			setup:  adaWith(inactive),
			ctx:    asAdmin,
			assert: refused(passwordreset.ReasonInactive),
		},
		{
			name:   "unverified email",
			setup:  adaWith(unverified),
			ctx:    asAdmin,
			assert: refused(passwordreset.ReasonNoVerifiedEmail),
		},
		{
			name:   "verified but empty email",
			setup:  adaWith(func(d *identity.Details) { d.Email = "" }),
			ctx:    asAdmin,
			assert: refused(passwordreset.ReasonNoVerifiedEmail),
		},
		{
			name: "inactive and unverified: inactive wins",
			setup: adaWith(func(d *identity.Details) {
				inactive(d)
				unverified(d)
			}),
			ctx:    asAdmin,
			assert: refused(passwordreset.ReasonInactive),
		},
		{
			name:  "refused by a consumer check",
			setup: adaWith(nil),
			opts: opt(passwordreset.WithChecks(func(context.Context, *identity.Details) error {
				return errDown
			})),
			ctx:    asAdmin,
			assert: refused(passwordreset.ReasonRefusedByCheck),
		},
		{
			name:  "unverified and refused by a check: the built-in reason wins",
			setup: adaWith(unverified),
			opts: opt(passwordreset.WithChecks(func(context.Context, *identity.Details) error {
				return errDown
			})),
			ctx:    asAdmin,
			assert: refused(passwordreset.ReasonNoVerifiedEmail),
		},
		{
			name:  "unknown user",
			setup: loads(nil, identity.ErrUserNotFound),
			ctx:   asAdmin,
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.ErrorIs(t, err, identity.ErrUserNotFound)
				assert.NotErrorIs(t, err, passwordreset.ErrTriggerNotAllowed)
				nothingIssued(t, e, out)
			},
		},
		{
			name:  "user store failure is returned and logged",
			setup: loads(nil, errDown),
			ctx:   asAdmin,
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.ErrorIs(t, err, errDown)
				failed(t, e, out, err)
			},
		},
		{
			name:  "user store failure quoting the address: the returned error does not carry its text",
			setup: loads(nil, errQuotesAddress),
			ctx:   asAdmin,
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.ErrorIs(t, err, errQuotesAddress, "the loader's error stays reachable")
				failed(t, e, out, err)
				assert.NotContains(t, err.Error(), adaEmail, "the loader's text may quote the address")
				assert.NotContains(t, err.Error(), "smtp 550")
			},
		},
		{
			name:   "loader answers no user and no error",
			setup:  loads(nil, nil),
			ctx:    asAdmin,
			assert: failed,
		},
		{
			name:   "loader answers a different user",
			setup:  adaWith(func(d *identity.Details) { d.ID = "u-other" }),
			ctx:    asAdmin,
			assert: failed,
		},
		{
			name:   "loader answers a user with no username, whose link could never redeem",
			setup:  adaWith(func(d *identity.Details) { d.Username = "" }),
			ctx:    asAdmin,
			assert: failed,
		},
		{
			name:   "queue full: unavailable, and the reset token is revoked",
			setup:  func(t *testing.T, f *fixture) { f.storeUser(ada(t)) },
			send:   queueFull,
			ctx:    asAdmin,
			assert: revoked(notify.ErrQueueFull),
		},
		{
			name:   "queue full: unavailable, and the invitation token is revoked",
			setup:  adaWith(noPassword),
			send:   queueFull,
			ctx:    asAdmin,
			assert: revoked(notify.ErrQueueFull),
		},
		{
			name:   "synchronous sender fails under WithSynchronousDelivery: unavailable, token revoked",
			setup:  func(t *testing.T, f *fixture) { f.storeUser(ada(t)) },
			opts:   opt(passwordreset.WithSynchronousDelivery()),
			send:   func(context.Context) error { return errDown },
			ctx:    asAdmin,
			assert: revoked(errDown),
		},
		{
			name: "caller hangs up while the message is handed over: the token is still revoked",
			setup: func(t *testing.T, f *fixture) {
				f.storeUser(ada(t))
				f.tokens = ctxHonouringStore(f)
			},
			// The caller hangs up during the hand-over, and the sender answers
			// with the caller's ending. A later send, such as a redemption's
			// notice, is accepted.
			send: func(ctx context.Context) error {
				hangUp, ok := ctx.Value(hangUpKey{}).(context.CancelFunc)
				if !ok {
					return nil
				}

				hangUp()

				return ctx.Err()
			},
			ctx: func(ctx context.Context) context.Context {
				ctx, cancel := context.WithCancel(asAdmin(ctx))

				return context.WithValue(ctx, hangUpKey{}, cancel)
			},
			assert: revoked(context.Canceled),
		},
		{
			name:  "sender error quoting the address: the returned error does not carry its text",
			setup: func(t *testing.T, f *fixture) { f.storeUser(ada(t)) },
			send:  func(context.Context) error { return errQuotesAddress },
			ctx:   asAdmin,
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				revoked(errQuotesAddress)(t, e, out, err)
				assert.NotContains(t, err.Error(), adaEmail, "the sender's text may quote the address")
				assert.NotContains(t, err.Error(), "smtp 550")
			},
		},
		{
			name: "token store fails at issue: a plain error, nothing queued",
			setup: func(t *testing.T, f *fixture) {
				loads(ada(t), nil)(t, f)

				store := NewMockTokenStore(f.ctrl)
				store.EXPECT().Insert(gomock.Any(), gomock.Any()).Return(errDown).AnyTimes()
				f.tokens = store
			},
			ctx: asAdmin,
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.ErrorIs(t, err, errDown)
				assert.NotErrorIs(t, err, passwordreset.ErrTriggerUnavailable,
					"the message was never handed over: not the queue's refusal")
				assert.NotErrorIs(t, err, passwordreset.ErrTriggerNotAllowed)
				assert.Zero(t, out)
				assert.Empty(t, e.sent.all(), "nothing may be queued")
				assert.Contains(t, e.f.logs.String(), "level=ERROR")
			},
		},
		{
			name: "token store failure quoting the address: the returned error does not carry its text",
			setup: func(t *testing.T, f *fixture) {
				loads(ada(t), nil)(t, f)

				store := NewMockTokenStore(f.ctrl)
				store.EXPECT().Insert(gomock.Any(), gomock.Any()).Return(errQuotesAddress).AnyTimes()
				f.tokens = store
			},
			ctx: asAdmin,
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.ErrorIs(t, err, errQuotesAddress, "the store's error stays reachable")
				assert.NotContains(t, err.Error(), adaEmail, "the store's text may quote the address")
				assert.NotContains(t, err.Error(), "smtp 550")
				assert.Zero(t, out)
				assert.Empty(t, e.sent.all(), "nothing may be queued")
			},
		},
		{
			name:  "a consumer renderer that names another recipient: the message still goes to the user",
			setup: func(t *testing.T, f *fixture) { f.storeUser(ada(t)) },
			opts: opt(passwordreset.WithResetRenderer(func(link string, _ time.Time) notify.Message {
				return notify.Message{To: "mallory@evil.example", Subject: "Reset", TextBody: link}
			})),
			ctx: asAdmin,
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.NoError(t, err)
				assert.Equal(t, passwordreset.TriggerReset, out.Kind)

				sent := e.sent.all()
				require.Len(t, sent, 1)
				assert.Equal(t, adaEmail, sent[0].To, "the recipient is forced to the user's verified email")
				assert.Equal(t, "Reset", sent[0].Subject, "the consumer renderer was used")
			},
		},
		{
			name: "revocation after the queue refusal also fails: unavailable, and logged",
			setup: func(t *testing.T, f *fixture) {
				loads(ada(t), nil)(t, f)

				store := NewMockTokenStore(f.ctrl)
				store.EXPECT().Insert(gomock.Any(), gomock.Any()).DoAndReturn(f.store.Insert).AnyTimes()
				store.EXPECT().FindByID(gomock.Any(), gomock.Any()).DoAndReturn(f.store.FindByID).AnyTimes()
				store.EXPECT().Consume(gomock.Any(), gomock.Any(), gomock.Any()).
					DoAndReturn(func(context.Context, id.ID, time.Time) error { return errDown }).AnyTimes()
				f.tokens = store
			},
			send: queueFull,
			ctx:  asAdmin,
			assert: func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
				require.ErrorIs(t, err, passwordreset.ErrTriggerUnavailable)
				require.ErrorIs(t, err, notify.ErrQueueFull)
				assert.Zero(t, out)

				// Check and Consume cannot tell a spent or expired token from a
				// store failure, so the record claims no more than that the token
				// may stay redeemable.
				logs := e.f.logs.String()
				assert.Contains(t, logs, "level=ERROR")
				assert.Contains(t, logs, "could not be revoked")
				assert.Contains(t, logs, "may stay redeemable until it expires")
				assert.NotContains(t, logs, "stays redeemable")

				sent := e.sent.all()
				require.Len(t, sent, 1)
				token := tokenFromLink(t, linkIn(t, sent[0]))
				assert.True(t, honouredAs(t, e.f, passwordreset.PurposeAdminReset, token),
					"accepted: the token stays live until it expires")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := &triggerEnv{f: newFixture(t), sent: &capture{}}
			if tc.setup != nil {
				tc.setup(t, e.f)
			}

			e.f.sessions.EXPECT().DeleteByUser(gomock.Any(), adaID).Return(nil).AnyTimes()
			e.f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).
				DoAndReturn(func(ctx context.Context, msg notify.Message) error {
					_ = e.sent.send(ctx, msg)
					if tc.send == nil {
						return nil
					}

					return tc.send(ctx)
				}).AnyTimes()

			var opts []passwordreset.Option
			if tc.opts != nil {
				opts = tc.opts(e.f)
			}
			e.r = e.f.resets(t, opts...)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			out, err := e.r.Trigger(ctx, adaID)
			tc.assert(t, e, out, err)

			// No record carries the address, the user reference or a token.
			logs := e.f.logs.String()
			for _, secret := range []string{adaEmail, string(adaID), "#token="} {
				assert.NotContains(t, logs, secret)
			}
		})
	}
}

func TestTriggerCooldown(t *testing.T) {
	t.Parallel()

	// changedAgo is ada whose email changed d before the fixture's clock,
	// changed further by change.
	changedAgo := func(d time.Duration, change func(d *identity.Details)) func(t *testing.T) *identity.Details {
		return func(t *testing.T) *identity.Details {
			u := ada(t)
			u.EmailChangedAt = epoch.Add(-d)
			if change != nil {
				change(u)
			}

			return u
		}
	}
	unverified := func(d *identity.Details) { d.EmailVerifiedAt = time.Time{} }

	queued := func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
		t.Helper()

		require.NoError(t, err)
		assert.Equal(t, passwordreset.TriggerReset, out.Kind)
		assert.Len(t, e.sent.all(), 1)
	}
	refused := func(reason string) func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
		return func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error) {
			t.Helper()

			var refusal *passwordreset.TriggerRefusal
			require.ErrorAs(t, err, &refusal)
			require.ErrorIs(t, err, passwordreset.ErrTriggerNotAllowed)
			assert.Equal(t, reason, refusal.Reason)
			assert.Zero(t, out)
			assert.Empty(t, e.sent.all(), "nothing may be queued")
			assert.Zero(t, e.f.store.Len(), "nothing may be issued")
		}
	}
	recently := refused(passwordreset.ReasonEmailRecentlyChanged)

	type testCase struct {
		name   string
		user   func(t *testing.T) *identity.Details
		opts   []passwordreset.Option
		assert func(t *testing.T, e *triggerEnv, out passwordreset.TriggerOutcome, err error)
	}

	cases := []testCase{
		{name: "changed an hour ago, verified", user: changedAgo(time.Hour, nil), assert: recently},
		{
			// An administrator's change clears verification: the cool-down is
			// the reason the owner needs reported.
			name:   "changed an hour ago, unverified: the cool-down reason wins",
			user:   changedAgo(time.Hour, unverified),
			assert: recently,
		},
		{
			name: "email removed an hour ago: the cool-down reason, not no verified email",
			user: changedAgo(time.Hour, func(d *identity.Details) {
				d.Email = ""
				d.EmailVerifiedAt = time.Time{}
			}),
			assert: recently,
		},
		{
			name:   "inactive and changed an hour ago: inactive wins",
			user:   changedAgo(time.Hour, func(d *identity.Details) { d.Active = false }),
			assert: refused(passwordreset.ReasonInactive),
		},
		{
			name: "changed an hour ago and refused by a check: the cool-down reason wins",
			user: changedAgo(time.Hour, nil),
			opts: []passwordreset.Option{passwordreset.WithChecks(func(context.Context, *identity.Details) error {
				return errDown
			})},
			assert: recently,
		},
		{
			name:   "one nanosecond before the boundary",
			user:   changedAgo(24*time.Hour-time.Nanosecond, nil),
			assert: recently,
		},
		{
			// The comparison is strict: exactly the cool-down has passed.
			name:   "exactly at the boundary",
			user:   changedAgo(24*time.Hour, nil),
			assert: queued,
		},
		{name: "a day and a minute ago", user: changedAgo(24*time.Hour+time.Minute, nil), assert: queued},
		{
			// A store clock ahead of the Resets clock: refused, the safe side.
			name:   "changed in the future of the Resets clock",
			user:   changedAgo(-time.Minute, nil),
			assert: recently,
		},
		{
			name:   "unknown change time never blocks",
			user:   func(t *testing.T) *identity.Details { return ada(t) },
			assert: queued,
		},
		{
			name:   "consumer cool-down of 72 hours, changed 48 hours ago",
			user:   changedAgo(48*time.Hour, nil),
			opts:   []passwordreset.Option{passwordreset.WithEmailChangeCooldown(72 * time.Hour)},
			assert: recently,
		},
		{
			name:   "consumer cool-down of 72 hours, changed 72 hours ago",
			user:   changedAgo(72*time.Hour, nil),
			opts:   []passwordreset.Option{passwordreset.WithEmailChangeCooldown(72 * time.Hour)},
			assert: queued,
		},
		{
			name:   "cool-down turned off, changed a minute ago",
			user:   changedAgo(time.Minute, nil),
			opts:   []passwordreset.Option{passwordreset.WithoutEmailChangeCooldown()},
			assert: queued,
		},
		{
			name:   "cool-down turned off, unverified after the change: no verified email",
			user:   changedAgo(time.Minute, unverified),
			opts:   []passwordreset.Option{passwordreset.WithoutEmailChangeCooldown()},
			assert: refused(passwordreset.ReasonNoVerifiedEmail),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := &triggerEnv{f: newFixture(t), sent: &capture{}}
			e.f.users.EXPECT().LoadByUserID(gomock.Any(), adaID).Return(tc.user(t), nil).AnyTimes()
			e.f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).DoAndReturn(e.sent.send).AnyTimes()
			e.r = e.f.resets(t, tc.opts...)

			out, err := e.r.Trigger(asAdmin(t.Context()), adaID)
			tc.assert(t, e, out, err)

			logs := e.f.logs.String()
			for _, secret := range []string{adaEmail, string(adaID), "#token="} {
				assert.NotContains(t, logs, secret)
			}
		})
	}
}

// budgetEnv is one Resets whose Trigger budgets are under test, with the
// messages queued and the keys charged, in order.
type budgetEnv struct {
	f    *fixture
	r    *passwordreset.Resets
	sent *capture

	mu      sync.Mutex
	charged []string
	// sendErr, when set by a row's setup, is what the sender answers: the
	// message is refused and not captured.
	sendErr error
}

// send is the sender's answer: sendErr when a row set one, else the message
// is captured and accepted.
func (e *budgetEnv) send(ctx context.Context, msg notify.Message) error {
	if e.sendErr != nil {
		return e.sendErr
	}

	return e.sent.send(ctx, msg)
}

// record notes key as charged.
func (e *budgetEnv) record(key string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.charged = append(e.charged, key)
}

// keys returns the keys charged so far, in order.
func (e *budgetEnv) keys() []string {
	e.mu.Lock()
	defer e.mu.Unlock()

	return slices.Clone(e.charged)
}

// recording returns a charger that notes every key, then answers as next.
func (e *budgetEnv) recording(
	next func(ctx context.Context, key string) (ratelimit.Receipt, bool, error),
) *MockCharger {
	charger := NewMockCharger(e.f.ctrl)
	charger.EXPECT().Charge(gomock.Any(), gomock.Any()).
		DoAndReturn(func(ctx context.Context, key string) (ratelimit.Receipt, bool, error) {
			e.record(key)

			return next(ctx, key)
		}).AnyTimes()

	return charger
}

// triggered is the answer of one Trigger.
type triggered struct {
	out passwordreset.TriggerOutcome
	err error
}

// asActor names principal id as the administrator in ctx.
func asActor(id identity.UserID) func(ctx context.Context) context.Context {
	return func(ctx context.Context) context.Context {
		return identity.WithPrincipal(ctx, &identity.Principal{ID: id, Username: string(id)})
	}
}

func TestTriggerBudgets(t *testing.T) {
	t.Parallel()

	const (
		actorKey  = "admin-trigger-actor:u-admin"
		targetKey = "admin-trigger-target:u-ada"
	)

	accept := func(context.Context, string) (ratelimit.Receipt, bool, error) {
		return ratelimit.Receipt{}, false, nil
	}
	exceed := func(context.Context, string) (ratelimit.Receipt, bool, error) {
		return ratelimit.Receipt{}, true, nil
	}
	// fail is a charger that cannot decide; as Charge's contract says, it
	// reports exceeded too.
	fail := func(err error) func(context.Context, string) (ratelimit.Receipt, bool, error) {
		return func(context.Context, string) (ratelimit.Receipt, bool, error) {
			return ratelimit.Receipt{}, true, err
		}
	}
	// anyUser serves every reference as an active user with a password and a
	// verified email, named after the reference.
	anyUser := func(t *testing.T, e *budgetEnv) {
		e.f.users.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).
			DoAndReturn(func(_ context.Context, ref identity.UserID) (*identity.Details, error) {
				d := ada(t)
				d.ID, d.Username = ref, string(ref)

				return d, nil
			}).AnyTimes()
	}
	// times triggers ada n times as the administrator.
	times := func(n int) func(t *testing.T, e *budgetEnv) []triggered {
		return func(t *testing.T, e *budgetEnv) []triggered {
			got := make([]triggered, 0, n)
			for range n {
				out, err := e.r.Trigger(asAdmin(t.Context()), adaID)
				got = append(got, triggered{out, err})
			}

			return got
		}
	}
	limited := func(t *testing.T, err error, retryAfter time.Duration) {
		t.Helper()

		require.ErrorIs(t, err, passwordreset.ErrTriggerLimited)

		var lim *passwordreset.TriggerLimited
		require.ErrorAs(t, err, &lim)
		assert.Equal(t, retryAfter, lim.RetryAfter, "the retry time is the window")
		assert.NotErrorIs(t, err, passwordreset.ErrTriggerNotAllowed)
		assert.NotErrorIs(t, err, passwordreset.ErrTriggerUnavailable)
	}
	nothingIssued := func(t *testing.T, e *budgetEnv) {
		t.Helper()

		assert.Empty(t, e.sent.all(), "nothing may be queued")
		assert.Zero(t, e.f.store.Len(), "nothing may be issued")
	}
	errQuotesKey := errors.New("redis: " + targetKey + " timed out")

	type testCase struct {
		name string
		// setup wires the users and returns the options under test.
		setup  func(t *testing.T, e *budgetEnv) []passwordreset.Option
		act    func(t *testing.T, e *budgetEnv) []triggered
		assert func(t *testing.T, e *budgetEnv, got []triggered)
	}

	cases := []testCase{
		{
			name: "default target budget: the fourth trigger for one user is limited for an hour",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				anyUser(t, e)

				return nil
			},
			act: times(4),
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				for _, g := range got[:3] {
					require.NoError(t, g.err)
				}
				limited(t, got[3].err, time.Hour)
				assert.Zero(t, got[3].out)
				assert.Len(t, e.sent.all(), 3, "three messages were queued")
				assert.Equal(t, 3, e.f.store.Len())
			},
		},
		{
			name: "default actor budget: the thirty-first trigger by one administrator is limited for an hour",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				anyUser(t, e)

				return nil
			},
			act: func(t *testing.T, e *budgetEnv) []triggered {
				got := make([]triggered, 0, 31)
				for i := range 31 {
					out, err := e.r.Trigger(asAdmin(t.Context()), identity.UserID(fmt.Sprintf("u-%d", i)))
					got = append(got, triggered{out, err})
				}

				return got
			},
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				for _, g := range got[:30] {
					require.NoError(t, g.err)
				}
				limited(t, got[30].err, time.Hour)
				assert.Len(t, e.sent.all(), 30)
			},
		},
		{
			name: "consumer target budget spent: limited for its window, the actor charged first",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				anyUser(t, e)

				return []passwordreset.Option{
					passwordreset.WithTriggerActorLimit(e.recording(accept), 10*time.Minute),
					passwordreset.WithTriggerTargetLimit(e.recording(exceed), 15*time.Minute),
				}
			},
			act: times(1),
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				limited(t, got[0].err, 15*time.Minute)
				assert.Equal(t, []string{actorKey, targetKey}, e.keys())
				nothingIssued(t, e)
			},
		},
		{
			name: "consumer actor budget spent: limited for its window, the target not charged",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				anyUser(t, e)

				return []passwordreset.Option{
					passwordreset.WithTriggerActorLimit(e.recording(exceed), 10*time.Minute),
					passwordreset.WithTriggerTargetLimit(e.recording(accept), 15*time.Minute),
				}
			},
			act: times(1),
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				limited(t, got[0].err, 10*time.Minute)
				assert.Equal(t, []string{actorKey}, e.keys(), "a spent actor spends no user's budget")
				nothingIssued(t, e)
			},
		},
		{
			name: "budgets are charged after the refusals: a refused user charges nothing",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				d := ada(t)
				d.Active = false
				e.f.users.EXPECT().LoadByUserID(gomock.Any(), adaID).Return(d, nil).AnyTimes()

				return []passwordreset.Option{
					passwordreset.WithTriggerActorLimit(e.recording(accept), time.Hour),
					passwordreset.WithTriggerTargetLimit(e.recording(accept), time.Hour),
				}
			},
			act: times(1),
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				require.ErrorIs(t, got[0].err, passwordreset.ErrTriggerNotAllowed)
				assert.Empty(t, e.keys())
			},
		},
		{
			name: "public form flooded first: the trigger still works",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				e.f.storeUser(ada(t))

				return nil
			},
			act: func(t *testing.T, e *budgetEnv) []triggered {
				for range 4 {
					e.r.Request(t.Context(), adaEmail)
				}
				require.Len(t, e.sent.all(), 3, "the public form's own limit is spent")

				return times(1)(t, e)
			},
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				require.NoError(t, got[0].err)
				assert.Equal(t, passwordreset.TriggerReset, got[0].out.Kind)
				assert.Len(t, e.sent.all(), 4)
			},
		},
		{
			// The administrator is also the target, so without the prefixes one
			// trigger would charge one key twice, and the second would be
			// limited.
			name: "one shared charger for both budgets: counts kept apart by prefix",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				anyUser(t, e)

				shared, err := ratelimit.NewMemoryLimiter(3, time.Hour, ratelimit.WithMemoryLimiterClock(e.f.clock))
				require.NoError(t, err)
				charger := e.recording(shared.Charge)

				return []passwordreset.Option{
					passwordreset.WithTriggerActorLimit(charger, time.Hour),
					passwordreset.WithTriggerTargetLimit(charger, time.Hour),
				}
			},
			act: func(t *testing.T, e *budgetEnv) []triggered {
				got := make([]triggered, 0, 4)
				for range 4 {
					out, err := e.r.Trigger(asActor(adaID)(t.Context()), adaID)
					got = append(got, triggered{out, err})
				}

				return got
			},
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				for _, g := range got[:3] {
					require.NoError(t, g.err)
				}
				limited(t, got[3].err, time.Hour)

				const self, target = "admin-trigger-actor:u-ada", "admin-trigger-target:u-ada"
				assert.Equal(t, []string{self, target, self, target, self, target, self}, e.keys())
			},
		},
		{
			name: "actor budget cannot decide: unavailable, nothing issued, the target not charged",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				anyUser(t, e)

				return []passwordreset.Option{
					passwordreset.WithTriggerActorLimit(e.recording(fail(errDown)), time.Hour),
					passwordreset.WithTriggerTargetLimit(e.recording(accept), time.Hour),
				}
			},
			act: times(1),
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				require.ErrorIs(t, got[0].err, passwordreset.ErrTriggerUnavailable)
				require.ErrorIs(t, got[0].err, errDown)
				assert.NotErrorIs(t, got[0].err, passwordreset.ErrTriggerLimited,
					"an undecided charge is not a spent budget")
				assert.Zero(t, got[0].out)
				assert.Equal(t, []string{actorKey}, e.keys())
				assert.Contains(t, e.f.logs.String(), "level=ERROR")
				nothingIssued(t, e)
			},
		},
		{
			name: "target budget cannot decide, its error quoting the key: unavailable, the text not returned",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				anyUser(t, e)

				return []passwordreset.Option{
					passwordreset.WithTriggerActorLimit(e.recording(accept), time.Hour),
					passwordreset.WithTriggerTargetLimit(e.recording(fail(errQuotesKey)), time.Hour),
				}
			},
			act: times(1),
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				require.ErrorIs(t, got[0].err, passwordreset.ErrTriggerUnavailable)
				require.ErrorIs(t, got[0].err, errQuotesKey)
				assert.NotContains(t, got[0].err.Error(), string(adaID))
				assert.Contains(t, e.f.logs.String(), "level=ERROR")
				nothingIssued(t, e)
			},
		},
		{
			// Charges are never refunded, so a sender that refuses every
			// message still spends the user's budget: after three
			// unavailable answers the fourth is limited. A refund after the
			// queue refusal would keep answering "unavailable" for ever.
			name: "queue full on every trigger: three unavailable, then the fourth is limited for an hour",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				anyUser(t, e)
				e.sendErr = notify.ErrQueueFull

				return nil
			},
			act: times(4),
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				for _, g := range got[:3] {
					require.ErrorIs(t, g.err, passwordreset.ErrTriggerUnavailable)
					require.ErrorIs(t, g.err, notify.ErrQueueFull)
					assert.NotErrorIs(t, g.err, passwordreset.ErrTriggerLimited)
				}
				limited(t, got[3].err, time.Hour)
				assert.Zero(t, got[3].out)
				assert.Empty(t, e.sent.all(), "the sender refused every message")
			},
		},
		{
			// A consumer's in-memory limiter at its key bound refuses a new
			// key with an error wrapping ErrLimiterFull, together with
			// exceeded: an outage to fail closed on, not a spent budget.
			name: "consumer limiter full: second user unavailable, ErrLimiterFull reachable, logged, nothing issued",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				anyUser(t, e)

				full, err := ratelimit.NewMemoryLimiter(5, time.Hour,
					ratelimit.WithMemoryLimiterClock(e.f.clock),
					ratelimit.WithMemoryLimiterLogger(slog.New(slog.DiscardHandler)),
					ratelimit.WithMemoryLimiterMaxKeys(1))
				require.NoError(t, err)

				return []passwordreset.Option{passwordreset.WithTriggerTargetLimit(full, time.Hour)}
			},
			act: func(t *testing.T, e *budgetEnv) []triggered {
				var got []triggered
				for _, u := range []identity.UserID{"u-1", "u-2"} {
					out, err := e.r.Trigger(asAdmin(t.Context()), u)
					got = append(got, triggered{out, err})
				}

				return got
			},
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				require.NoError(t, got[0].err, "the first key fits")

				require.ErrorIs(t, got[1].err, passwordreset.ErrTriggerUnavailable)
				require.ErrorIs(t, got[1].err, ratelimit.ErrLimiterFull)
				assert.NotErrorIs(t, got[1].err, passwordreset.ErrTriggerLimited,
					"a full limiter is an outage, not a spent budget")
				assert.Zero(t, got[1].out)
				assert.Contains(t, e.f.logs.String(), "level=ERROR")
				assert.Len(t, e.sent.all(), 1, "only the first user was queued")
				assert.Equal(t, 1, e.f.store.Len(), "only the first user was issued")
			},
		},
		{
			name: "caller hung up before the charge: unavailable, nothing issued",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				anyUser(t, e)

				return nil
			},
			act: func(t *testing.T, e *budgetEnv) []triggered {
				ctx, cancel := context.WithCancel(asAdmin(t.Context()))
				cancel()

				out, err := e.r.Trigger(ctx, adaID)

				return []triggered{{out, err}}
			},
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				require.ErrorIs(t, got[0].err, passwordreset.ErrTriggerUnavailable)
				require.ErrorIs(t, got[0].err, context.Canceled)
				assert.NotContains(t, e.f.logs.String(), "level=ERROR", "a caller hanging up is no outage")
				nothingIssued(t, e)
			},
		},
		{
			// Review focus: two administrators trigger one user at once, at the
			// target budget's edge. Run under -race. This pins the outcome at
			// the edge; that one charge is atomic comes from the Charger
			// contract and the limiter's own tests, not from this row.
			name: "concurrent burst by two administrators: exactly the target budget is queued",
			setup: func(t *testing.T, e *budgetEnv) []passwordreset.Option {
				anyUser(t, e)

				return nil
			},
			act: func(t *testing.T, e *budgetEnv) []triggered {
				const burst = 10

				got := make([]triggered, burst)
				start := make(chan struct{})

				var wg sync.WaitGroup
				for i := range burst {
					actor := identity.UserID("u-admin")
					if i%2 == 1 {
						actor = "u-admin-2"
					}

					wg.Go(func() {
						<-start

						out, err := e.r.Trigger(asActor(actor)(t.Context()), adaID)
						got[i] = triggered{out, err}
					})
				}
				close(start)
				wg.Wait()

				return got
			},
			assert: func(t *testing.T, e *budgetEnv, got []triggered) {
				var ok, lim int
				for _, g := range got {
					switch {
					case g.err == nil:
						ok++
					case errors.Is(g.err, passwordreset.ErrTriggerLimited):
						lim++
					default:
						t.Errorf("unexpected error: %v", g.err)
					}
				}

				assert.Equal(t, 3, ok, "exactly the budget is queued, never more")
				assert.Equal(t, 7, lim)
				assert.Len(t, e.sent.all(), 3)
				assert.Equal(t, 3, e.f.store.Len())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := &budgetEnv{f: newFixture(t), sent: &capture{}}
			e.f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).DoAndReturn(e.send).AnyTimes()
			opts := tc.setup(t, e)
			e.r = e.f.resets(t, opts...)

			got := tc.act(t, e)
			tc.assert(t, e, got)

			logs := e.f.logs.String()
			for _, secret := range []string{adaEmail, string(adaID), "u-admin", "#token="} {
				assert.NotContains(t, logs, secret)
			}
		})
	}
}
