package passwordreset_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
)

// detachedBound asserts ctx outlives the caller's cancellation and ends within
// the revocation bound.
func detachedBound(ctx context.Context, t *testing.T) {
	t.Helper()

	assert.NoError(t, ctx.Err(), "the call runs detached from the caller's cancellation")

	deadline, ok := ctx.Deadline()
	if assert.True(t, ok, "the detached call is bounded") {
		assert.WithinDuration(t, time.Now().Add(10*time.Second), deadline, 2*time.Second)
	}
}

func TestRedeem_EndsSignInsAndNotifies(t *testing.T) {
	t.Parallel()

	type calls struct {
		sessions atomic.Int32
		grants   atomic.Int32
	}

	endsSessions := func(err error) func(t *testing.T, f *fixture, c *calls) {
		return func(t *testing.T, f *fixture, c *calls) {
			f.sessions.EXPECT().DeleteByUser(gomock.Any(), adaID).
				DoAndReturn(func(ctx context.Context, _ identity.UserID) error {
					detachedBound(ctx, t)
					c.sessions.Add(1)

					return err
				})
		}
	}
	revokesGrants := func(err error) func(t *testing.T, f *fixture, c *calls) {
		return func(t *testing.T, f *fixture, c *calls) {
			f.grants.EXPECT().RevokeUserGrants(gomock.Any(), adaID, "password_reset").
				DoAndReturn(func(ctx context.Context, _ identity.UserID, _ string) error {
					detachedBound(ctx, t)
					c.grants.Add(1)

					return err
				})
		}
	}
	both := func(steps ...func(t *testing.T, f *fixture, c *calls)) func(t *testing.T, f *fixture, c *calls) {
		return func(t *testing.T, f *fixture, c *calls) {
			for _, step := range steps {
				step(t, f, c)
			}
		}
	}
	withRevoker := func(f *fixture) []passwordreset.Option {
		return []passwordreset.Option{passwordreset.WithGrantRevoker(f.grants)}
	}
	noticeSent := func(t *testing.T, sent []notify.Message) {
		t.Helper()

		require.Len(t, sent, 1, "one notice")
		assert.Equal(t, adaEmail, sent[0].To)
	}

	type testCase struct {
		name    string
		opts    func(f *fixture) []passwordreset.Option
		expect  func(t *testing.T, f *fixture, c *calls)
		sendErr error
		assert  func(t *testing.T, f *fixture, c *calls, res passwordreset.Result, err error, sent []notify.Message)
	}

	cases := []testCase{
		{
			name:   "sessions and grants end, and the default notice is sent",
			opts:   withRevoker,
			expect: both(endsSessions(nil), revokesGrants(nil)),
			assert: func(t *testing.T, _ *fixture, c *calls, res passwordreset.Result, err error, sent []notify.Message) {
				require.NoError(t, err)
				assert.Equal(t, passwordreset.Result{User: adaID, Username: adaName}, res)
				assert.EqualValues(t, 1, c.sessions.Load())
				assert.EqualValues(t, 1, c.grants.Load())

				noticeSent(t, sent)
				assert.NotContains(t, sent[0].TextBody, "://", "the notice carries no link")
				assert.NotContains(t, sent[0].TextBody, goodPassword)
				assert.Contains(t, sent[0].TextBody, "If you did not")
				assert.Contains(t, sent[0].TextBody, "1 March 2026 12:00 UTC")
			},
		},
		{
			name: "WithoutSessionRevocation skips only the sessions",
			opts: func(f *fixture) []passwordreset.Option {
				return append(withRevoker(f), passwordreset.WithoutSessionRevocation())
			},
			expect: revokesGrants(nil),
			assert: func(t *testing.T, _ *fixture, c *calls, _ passwordreset.Result, err error, sent []notify.Message) {
				require.NoError(t, err)
				assert.Zero(t, c.sessions.Load())
				assert.EqualValues(t, 1, c.grants.Load())
				noticeSent(t, sent)
			},
		},
		{
			name:   "WithoutGrantRevocation skips only the grants",
			opts:   opt(passwordreset.WithoutGrantRevocation()),
			expect: endsSessions(nil),
			assert: func(t *testing.T, _ *fixture, c *calls, _ passwordreset.Result, err error, sent []notify.Message) {
				require.NoError(t, err)
				assert.EqualValues(t, 1, c.sessions.Load())
				assert.Zero(t, c.grants.Load())
				noticeSent(t, sent)
			},
		},
		{
			name:   "undecided grants revoke nothing",
			expect: endsSessions(nil),
			assert: func(t *testing.T, _ *fixture, c *calls, _ passwordreset.Result, err error, _ []notify.Message) {
				require.NoError(t, err)
				assert.Zero(t, c.grants.Load())
			},
		},
		{
			name:   "session failure is still a success, reported and logged",
			opts:   withRevoker,
			expect: both(endsSessions(errDown), revokesGrants(nil)),
			assert: func(t *testing.T, f *fixture, c *calls, res passwordreset.Result, err error, sent []notify.Message) {
				require.NoError(t, err)
				assert.True(t, res.SessionsNotEnded)
				assert.False(t, res.GrantsNotRevoked)
				assert.EqualValues(t, 1, c.grants.Load(), "grants are still revoked")
				assert.Contains(t, f.logs.String(), "level=ERROR")
				noticeSent(t, sent)
			},
		},
		{
			name:   "grant failure is still a success, reported and logged",
			opts:   withRevoker,
			expect: both(endsSessions(nil), revokesGrants(errDown)),
			assert: func(t *testing.T, f *fixture, _ *calls, res passwordreset.Result, err error, sent []notify.Message) {
				require.NoError(t, err)
				assert.False(t, res.SessionsNotEnded)
				assert.True(t, res.GrantsNotRevoked)
				assert.Contains(t, f.logs.String(), "level=ERROR")
				noticeSent(t, sent)
			},
		},
		{
			name:    "notice failure is still a success, logged",
			expect:  endsSessions(nil),
			sendErr: errDown,
			assert: func(t *testing.T, f *fixture, _ *calls, res passwordreset.Result, err error, sent []notify.Message) {
				require.NoError(t, err)
				assert.Equal(t, adaID, res.User)
				assert.Len(t, sent, 1)
				assert.Contains(t, f.logs.String(), "level=ERROR")
			},
		},
		{
			name: "notice renderer cannot choose the recipient",
			opts: opt(passwordreset.WithChangedNoticeRenderer(func(changedAt time.Time) notify.Message {
				return notify.Message{To: "attacker@example.com", TextBody: changedAt.UTC().Format(time.RFC3339)}
			})),
			expect: endsSessions(nil),
			assert: func(t *testing.T, _ *fixture, _ *calls, _ passwordreset.Result, err error, sent []notify.Message) {
				require.NoError(t, err)
				noticeSent(t, sent)
				assert.Equal(t, "2026-03-01T12:00:00Z", sent[0].TextBody, "the renderer gets the change time")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			f.storeUser(ada(t))

			var c calls
			if tc.expect != nil {
				tc.expect(t, f, &c)
			}

			var sent capture
			f.sender.MockSender.EXPECT().Send(gomock.Any(), gomock.Any()).
				DoAndReturn(func(ctx context.Context, msg notify.Message) error {
					assert.NoError(t, ctx.Err(), "the notice is sent detached from the caller's cancellation")
					_ = sent.send(ctx, msg)

					return tc.sendErr
				}).AnyTimes()

			var opts []passwordreset.Option
			if tc.opts != nil {
				opts = tc.opts(f)
			}
			r := f.resets(t, opts...)

			token := f.issue(t, passwordreset.PurposeReset, adaID)

			// The caller is gone by the time the token is spent: everything
			// after the consume runs detached.
			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			res, err := r.Redeem(ctx, token, goodPassword)
			tc.assert(t, f, &c, res, err, sent.all())

			logs := f.logs.String()
			for _, secret := range []string{adaEmail, string(adaID), token, goodPassword, "attacker@"} {
				assert.NotContains(t, logs, secret)
			}
		})
	}
}
