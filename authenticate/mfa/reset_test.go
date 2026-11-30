package mfa_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/internal/eventsink"
	"github.com/kartaladev/scrty/notify"
)

func TestResetEnrolment(t *testing.T) {
	t.Parallel()

	at := time.Date(2026, 9, 24, 10, 0, 0, 0, time.UTC)
	ada := &identity.Details{ID: "u-1", Username: "ada@example.com", Name: "Ada"}
	outage := errors.New("session store unavailable")
	storeDown := errors.New("session store down: u-1")
	grantsDown := errors.New("grant store down: u-1")

	type mocks struct {
		enrolments *MockMethod
		// second is another method, for the resets across methods.
		second   *MockMethod
		sessions *MockSessionRevoker
		grants   *MockGrantRevoker
		users    *MockUserLoader
		sender   *MockSender
	}

	// withGrants hands over every mock, the grant revoker included.
	withGrants := func(m mocks) mfa.ResetDeps {
		return mfa.ResetDeps{
			Enrolments: []mfa.Method{m.enrolments},
			Sessions:   m.sessions, Grants: m.grants, Users: m.users, Sender: m.sender,
		}
	}

	type testCase struct {
		name string
		// deps picks which of the mocks are handed over; nil means all.
		deps   func(m mocks) mfa.ResetDeps
		opts   []mfa.ResetOption
		expect func(t *testing.T, m mocks)
		ctx    func(ctx context.Context) context.Context
		assert func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name: "a full reset removes, then ends sessions, then notifies the username",
			expect: func(t *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.users.EXPECT().LoadByUserID(gomock.Any(), identity.UserID("u-1")).Return(ada, nil),
					m.sender.EXPECT().Send(gomock.Any(), gomock.Any()).
						DoAndReturn(func(_ context.Context, msg notify.Message) error {
							assert.Equal(t, "ada@example.com", msg.To)
							assert.Equal(t, "Your sign-in verification was reset", msg.Subject)
							assert.Contains(t, msg.TextBody, at.Format(time.RFC1123),
								"the message names when the reset happened")
							assert.NotContains(t, msg.TextBody, "u-1", "the user reference is internal")

							return nil
						}),
				)
			},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name: "a consumer contact resolver chooses the address",
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{
					Enrolments: []mfa.Method{m.enrolments}, Sessions: m.sessions, Users: m.users, Sender: m.sender,
					Contact: func(_ context.Context, d *identity.Details) (string, error) {
						return "security+" + d.Name + "@example.org", nil
					},
				}
			},
			expect: func(t *testing.T, m mocks) {
				m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil)
				m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil)
				m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(nil)
				m.users.EXPECT().LoadByUserID(gomock.Any(), identity.UserID("u-1")).Return(ada, nil)
				m.sender.EXPECT().Send(gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, msg notify.Message) error {
						assert.Equal(t, "security+Ada@example.org", msg.To)

						return nil
					})
			},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name: "a failing session deleter is returned after the enrolment is removed",
			expect: func(_ *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(outage),
				)
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, outage, "never swallowed")
			},
		},
		{
			// The loader and sender carry no expectation: a notification
			// here would fail the case as an unexpected call.
			name: "a failing removal still ends the sessions, and nothing is sent",
			expect: func(_ *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(outage),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(nil),
				)
			},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, outage) },
		},
		{
			name: "a failing removal and a failing session deleter are both returned",
			expect: func(_ *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(outage),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(storeDown),
				)
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, outage, "the removal's failure matches")
				require.ErrorIs(t, err, storeDown, "the session store's failure matches")
				assert.ErrorContains(t, err, "could not remove the enrolment")
				assert.ErrorContains(t, err, "could not end the sessions")
				assert.NotContains(t, err.Error(), "u-1", "the error never names the user")
			},
		},
		{
			name: "a failing removal with session deletion off is returned, and no session is deleted",
			opts: []mfa.ResetOption{mfa.WithoutResetSessionRevocation()},
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{Enrolments: []mfa.Method{m.enrolments}, Users: m.users, Sender: m.sender}
			},
			expect: func(_ *testing.T, m mocks) {
				m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(outage)
			},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, outage) },
		},
		{
			name: "a failing sender is returned after removal and session deletion",
			expect: func(_ *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.users.EXPECT().LoadByUserID(gomock.Any(), identity.UserID("u-1")).Return(ada, nil),
					m.sender.EXPECT().Send(gomock.Any(), gomock.Any()).Return(errors.New("queue full")),
				)
			},
			assert: func(t *testing.T, err error) { require.Error(t, err) },
		},
		{
			name: "a failing user load is returned after removal and session deletion",
			expect: func(_ *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.users.EXPECT().LoadByUserID(gomock.Any(), identity.UserID("u-1")).Return(nil, outage),
				)
			},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, outage, "never swallowed") },
		},
		{
			name: "a failing address resolution is returned after removal and session deletion",
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{
					Enrolments: []mfa.Method{m.enrolments}, Sessions: m.sessions, Users: m.users, Sender: m.sender,
					Contact: func(context.Context, *identity.Details) (string, error) { return "", outage },
				}
			},
			expect: func(_ *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.users.EXPECT().LoadByUserID(gomock.Any(), identity.UserID("u-1")).Return(ada, nil),
				)
			},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, outage, "never swallowed") },
		},
		{
			name: "a consumer message builder sets subject and body, the library the recipient",
			opts: []mfa.ResetOption{mfa.WithResetMessage(func(when time.Time) (string, string) {
				return "Security notice", "Reset on " + when.Format(time.DateOnly)
			})},
			expect: func(t *testing.T, m mocks) {
				m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil)
				m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil)
				m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(nil)
				m.users.EXPECT().LoadByUserID(gomock.Any(), identity.UserID("u-1")).Return(ada, nil)
				m.sender.EXPECT().Send(gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, msg notify.Message) error {
						assert.Equal(t, "ada@example.com", msg.To, "the library sets the recipient")
						assert.Equal(t, "Security notice", msg.Subject)
						assert.Equal(t, "Reset on 2026-09-24", msg.TextBody, "the builder is given the reset time")

						return nil
					})
			},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name:   "a nil message builder is a configuration error and removes nothing",
			opts:   []mfa.ResetOption{mfa.WithResetMessage(nil)},
			expect: func(*testing.T, mocks) {},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, mfa.ErrConfig) },
		},
		{
			name:   "a nil security-event sink is a configuration error and removes nothing",
			opts:   []mfa.ResetOption{mfa.WithResetSecurityEvents(nil)},
			expect: func(*testing.T, mocks) {},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, mfa.ErrConfig) },
		},
		{
			name: "the security-event sink given twice is a configuration error and removes nothing",
			opts: []mfa.ResetOption{
				mfa.WithResetSecurityEvents(func(context.Context, event.Event) {}),
				mfa.WithResetSecurityEvents(func(context.Context, event.Event) {}),
			},
			expect: func(*testing.T, mocks) {},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, mfa.ErrConfig) },
		},
		{
			name: "sessions kept: no session is deleted",
			opts: []mfa.ResetOption{mfa.WithoutResetSessionRevocation()},
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{Enrolments: []mfa.Method{m.enrolments}, Users: m.users, Sender: m.sender}
			},
			expect: func(_ *testing.T, m mocks) {
				m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil)
				m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil)
				m.users.EXPECT().LoadByUserID(gomock.Any(), identity.UserID("u-1")).Return(ada, nil)
				m.sender.EXPECT().Send(gomock.Any(), gomock.Any()).Return(nil)
			},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name: "notification off: nothing is sent and no loader or sender is needed",
			opts: []mfa.ResetOption{mfa.WithoutResetNotification()},
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{Enrolments: []mfa.Method{m.enrolments}, Sessions: m.sessions}
			},
			expect: func(_ *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(nil),
				)
			},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name: "a missing sender with notification on is a configuration error and removes nothing",
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{Enrolments: []mfa.Method{m.enrolments}, Sessions: m.sessions, Users: m.users}
			},
			expect: func(*testing.T, mocks) {},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, mfa.ErrConfig) },
		},
		{
			name: "a missing loader with notification on is a configuration error and removes nothing",
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{Enrolments: []mfa.Method{m.enrolments}, Sessions: m.sessions, Sender: m.sender}
			},
			expect: func(*testing.T, mocks) {},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, mfa.ErrConfig) },
		},
		{
			name: "a missing session revoker with revocation on is a configuration error and removes nothing",
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{Enrolments: []mfa.Method{m.enrolments}, Users: m.users, Sender: m.sender}
			},
			expect: func(*testing.T, mocks) {},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, mfa.ErrConfig) },
		},
		{
			name: "reset across methods removes on every method in order, then ends sessions and notifies",
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{
					Enrolments: []mfa.Method{m.enrolments, m.second},
					Sessions:   m.sessions, Users: m.users, Sender: m.sender,
				}
			},
			expect: func(_ *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil),
					m.second.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.second.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.users.EXPECT().LoadByUserID(gomock.Any(), identity.UserID("u-1")).Return(ada, nil),
					m.sender.EXPECT().Send(gomock.Any(), gomock.Any()).Return(nil),
				)
			},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			// The mocks are strict: a send here would fail the case as an
			// unexpected call.
			name: "a removal fails: the first stays removed, the sessions end and nothing is sent",
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{
					Enrolments: []mfa.Method{m.enrolments, m.second},
					Sessions:   m.sessions, Users: m.users, Sender: m.sender,
				}
			},
			expect: func(_ *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil),
					m.second.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(outage),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(nil),
				)
			},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, outage) },
		},
		{
			name: "no methods is a configuration error and writes nothing",
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{Sessions: m.sessions, Users: m.users, Sender: m.sender}
			},
			expect: func(*testing.T, mocks) {},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, mfa.ErrConfig) },
		},
		{
			name: "an empty list of methods is a configuration error and writes nothing",
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{
					Enrolments: []mfa.Method{}, Sessions: m.sessions, Users: m.users, Sender: m.sender,
				}
			},
			expect: func(*testing.T, mocks) {},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, mfa.ErrConfig) },
		},
		{
			name: "an absent method is a configuration error",
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{
					Enrolments: []mfa.Method{nil}, Sessions: m.sessions, Users: m.users, Sender: m.sender,
				}
			},
			expect: func(*testing.T, mocks) {},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, mfa.ErrConfig) },
		},
		{
			name: "an absent method after a present one is refused before the first removes anything",
			deps: func(m mocks) mfa.ResetDeps {
				return mfa.ResetDeps{
					Enrolments: []mfa.Method{m.enrolments, (*MockMethod)(nil)},
					Sessions:   m.sessions, Users: m.users, Sender: m.sender,
				}
			},
			expect: func(*testing.T, mocks) {},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, mfa.ErrConfig) },
		},
		{
			name: "a removal cancelled mid-reset still ends the sessions",
			deps: withGrants,
			ctx:  cancellable,
			expect: func(t *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).
						DoAndReturn(func(ctx context.Context, _ identity.UserID) error {
							hangUp(ctx)

							return ctx.Err()
						}),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).
						DoAndReturn(func(ctx context.Context, _ identity.UserID) error {
							requireDetachedBound(ctx, t)

							return ctx.Err()
						}),
					m.grants.EXPECT().RevokeUserGrants(gomock.Any(), identity.UserID("u-1"), "mfa_reset").
						DoAndReturn(func(ctx context.Context, _ identity.UserID, _ string) error {
							requireDetachedBound(ctx, t)

							return ctx.Err()
						}),
				)
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, context.Canceled, "the removal's failure is returned")
				assert.NotContains(t, err.Error(), "could not end the sessions", "the sessions ended")
				assert.NotContains(t, err.Error(), "could not revoke the grants", "the grants were revoked")
			},
		},
		{
			name: "a successful reset whose caller hangs up after the removals still ends the sessions",
			deps: withGrants,
			opts: []mfa.ResetOption{mfa.WithoutResetNotification()},
			ctx:  cancellable,
			expect: func(t *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).
						DoAndReturn(func(ctx context.Context, _ identity.UserID) (bool, error) {
							hangUp(ctx)

							return false, nil
						}),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).
						DoAndReturn(func(ctx context.Context, _ identity.UserID) error {
							requireDetachedBound(ctx, t)

							return ctx.Err()
						}),
					m.grants.EXPECT().RevokeUserGrants(gomock.Any(), identity.UserID("u-1"), "mfa_reset").
						DoAndReturn(func(ctx context.Context, _ identity.UserID, _ string) error {
							requireDetachedBound(ctx, t)

							return ctx.Err()
						}),
				)
			},
			assert: func(t *testing.T, err error) { require.NoError(t, err, "the sessions and grants ended") },
		},
		{
			// The loader and sender carry no expectation: a notification
			// after a failure to end access would fail the case.
			name: "a failing session deleter on the success path still revokes the grants",
			deps: withGrants,
			expect: func(_ *testing.T, m mocks) {
				gomock.InOrder(
					m.enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil),
					m.enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil),
					m.sessions.EXPECT().DeleteByUser(gomock.Any(), identity.UserID("u-1")).Return(storeDown),
					m.grants.EXPECT().RevokeUserGrants(gomock.Any(), identity.UserID("u-1"), "mfa_reset").
						Return(grantsDown),
				)
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, storeDown, "the session store's failure matches")
				require.ErrorIs(t, err, grantsDown, "the grant revoker's failure matches")
				assert.ErrorContains(t, err, "could not end the sessions")
				assert.ErrorContains(t, err, "could not revoke the grants")
				assert.NotContains(t, err.Error(), "u-1", "the error never names the user")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			m := mocks{
				enrolments: NewMockMethod(ctrl),
				second:     NewMockMethod(ctrl),
				sessions:   NewMockSessionRevoker(ctrl),
				grants:     NewMockGrantRevoker(ctrl),
				users:      NewMockUserLoader(ctrl),
				sender:     NewMockSender(ctrl),
			}
			tc.expect(t, m)

			deps := mfa.ResetDeps{
				Enrolments: []mfa.Method{m.enrolments},
				Sessions:   m.sessions, Users: m.users, Sender: m.sender,
			}
			if tc.deps != nil {
				deps = tc.deps(m)
			}

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			opts := append([]mfa.ResetOption{mfa.WithResetClock(clockwork.NewFakeClockAt(at))}, tc.opts...)
			tc.assert(t, mfa.ResetEnrolment(ctx, "u-1", deps, opts...))
		})
	}
}

// TestResetEnrolmentClock covers the clock the notification names. The option
// is ignored when nil, typed nil included, keeping the system clock: a reset
// that refused a nil clock would fail after the enrolment is already gone.
func TestResetEnrolmentClock(t *testing.T) {
	t.Parallel()

	ada := &identity.Details{ID: "u-1", Username: "ada@example.com", Name: "Ada"}
	consumer := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)

	// systemTime asserts the instant came from the system clock.
	systemTime := func(t *testing.T, before, got, after time.Time) {
		t.Helper()

		assert.False(t, got.Before(before), "the instant %s is before the reset began (%s)", got, before)
		assert.False(t, got.After(after), "the instant %s is after the reset ended (%s)", got, after)
	}

	type testCase struct {
		name   string
		opts   []mfa.ResetOption
		assert func(t *testing.T, before, got, after time.Time)
	}

	cases := []testCase{
		{name: "no clock option names the system time", assert: systemTime},
		{name: "a nil clock keeps the system clock", opts: []mfa.ResetOption{mfa.WithResetClock(nil)}, assert: systemTime},
		{
			name:   "a typed-nil clock keeps the system clock, rather than being read",
			opts:   []mfa.ResetOption{mfa.WithResetClock((*nilClock)(nil))},
			assert: systemTime,
		},
		{
			name: "a consumer clock names its own time",
			opts: []mfa.ResetOption{mfa.WithResetClock(clockwork.NewFakeClockAt(consumer))},
			assert: func(t *testing.T, _, got, _ time.Time) {
				assert.Equal(t, consumer, got)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			enrolments := NewMockMethod(ctrl)
			users := NewMockUserLoader(ctrl)
			sender := NewMockSender(ctrl)
			enrolments.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(nil)
			enrolments.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil)
			users.EXPECT().LoadByUserID(gomock.Any(), identity.UserID("u-1")).Return(ada, nil)
			sender.EXPECT().Send(gomock.Any(), gomock.Any()).Return(nil)

			var named time.Time
			opts := append([]mfa.ResetOption{
				mfa.WithoutResetSessionRevocation(),
				mfa.WithResetMessage(func(at time.Time) (string, string) {
					named = at

					return "reset", "reset at " + at.String()
				}),
			}, tc.opts...)

			before := time.Now()
			err := mfa.ResetEnrolment(t.Context(), "u-1",
				mfa.ResetDeps{Enrolments: []mfa.Method{enrolments}, Users: users, Sender: sender}, opts...)
			after := time.Now()

			require.NoError(t, err)
			tc.assert(t, before, named, after)
		})
	}
}

// TestSecurityEvents_ResetOwnSink pins the reset's own sink
// (WithResetSecurityEvents): outside a chain a reset whose removals are done
// reports scrty_mfa_removed to it at the reset's clock, and a panic in it is
// recovered while the reset goes on; a removal that fails reports nothing; and
// on a request a chain delivers events for, only the chain's delivery is
// called.
func TestSecurityEvents_ResetOwnSink(t *testing.T) {
	t.Parallel()

	at := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)

	type testCase struct {
		name string

		// removal is what the method returns.
		removal error

		// panics makes the own sink panic after recording.
		panics bool

		// chain, when set, is the delivery the request carries.
		chain *ownEvents

		assert func(t *testing.T, own, chain *ownEvents, err error)
	}

	cases := []testCase{
		{
			name: "outside a chain a reset is reported to the own sink",
			assert: func(t *testing.T, own, _ *ownEvents, err error) {
				require.NoError(t, err)

				got := own.all()
				require.Len(t, got, 1)
				assert.Equal(t, event.MFARemoved, got[0].Name)
				assert.Equal(t, event.OutcomeSuccess, got[0].Outcome)
				assert.Equal(t, identity.UserID("u-1"), got[0].User)
				assert.Equal(t, at, got[0].At, "the reset's clock")
			},
		},
		{
			name:    "a removal that fails reports nothing",
			removal: errMFAFixture,
			assert: func(t *testing.T, own, _ *ownEvents, err error) {
				require.ErrorIs(t, err, errMFAFixture)
				assert.Empty(t, own.all())
			},
		},
		{
			name:   "a panicking own sink: the reset goes on",
			panics: true,
			assert: func(t *testing.T, own, _ *ownEvents, err error) {
				require.NoError(t, err)
				assert.Len(t, own.all(), 1, "the sink was called")
			},
		},
		{
			name:  "on a request a chain delivers for, only the chain's delivery is called",
			chain: &ownEvents{},
			assert: func(t *testing.T, own, chain *ownEvents, err error) {
				require.NoError(t, err)
				assert.Empty(t, own.all(), "one outcome is reported once")

				got := chain.all()
				require.Len(t, got, 1)
				assert.Equal(t, event.MFARemoved, got[0].Name)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			own := &ownEvents{}
			sink := own.sink
			if tc.panics {
				sink = own.panicking
			}

			remover := NewMockMethod(gomock.NewController(t))
			remover.EXPECT().RemoveEnrolment(gomock.Any(), identity.UserID("u-1")).Return(tc.removal)
			if tc.removal == nil {
				remover.EXPECT().Enrolled(gomock.Any(), identity.UserID("u-1")).Return(false, nil)
			}

			ctx := t.Context()
			if tc.chain != nil {
				ctx = eventsink.With(ctx, tc.chain.sink)
			}

			err := mfa.ResetEnrolment(ctx, "u-1", mfa.ResetDeps{Enrolments: []mfa.Method{remover}},
				mfa.WithoutResetSessionRevocation(), mfa.WithoutResetNotification(),
				mfa.WithResetClock(clockwork.NewFakeClockAt(at)), mfa.WithResetSecurityEvents(sink))
			tc.assert(t, own, tc.chain, err)
		})
	}
}

// hangUpKey carries, in a test's context, the function that cancels it, so a
// double can make the caller hang up mid-reset.
type hangUpKey struct{}

// cancellable returns ctx made cancellable, its cancel reachable through
// hangUp. The cancel also runs at the test's end through t.Context().
func cancellable(ctx context.Context) context.Context {
	cctx, cancel := context.WithCancel(ctx)

	return context.WithValue(cctx, hangUpKey{}, cancel)
}

// hangUp cancels a context made by cancellable: the caller leaves.
func hangUp(ctx context.Context) {
	if cancel, ok := ctx.Value(hangUpKey{}).(context.CancelFunc); ok {
		cancel()
	}
}

// requireDetachedBound asserts that ctx, handed to a step that ends the user's
// access, is detached from the caller's cancellation, bounded by
// detach.RevocationTimeout, and still carries the caller's values.
func requireDetachedBound(ctx context.Context, t *testing.T) {
	t.Helper()

	assert.NoError(t, ctx.Err(), "the step runs detached from the caller's cancellation")

	deadline, ok := ctx.Deadline()
	if assert.True(t, ok, "the step is bounded") {
		assert.LessOrEqual(t, time.Until(deadline), detach.RevocationTimeout, "bounded by detach.RevocationTimeout")
	}

	assert.NotNil(t, ctx.Value(hangUpKey{}), "the caller's values still flow")
}

// TestResetEnrolment_EndAccessBound pins what a reset returns when a step that
// ends the user's access never answers: the library's own bound ends it, the
// error says so in fixed text and matches context.DeadlineExceeded, and the
// other step, given a bound of its own, still runs. Time is the synctest
// bubble's, so the bound passes at once.
func TestResetEnrolment_EndAccessBound(t *testing.T) {
	t.Parallel()

	const user = identity.UserID("u-1")

	removeDown := errors.New("enrolment store down: u-1")

	type mocks struct {
		method   *MockMethod
		sessions *MockSessionRevoker
		grants   *MockGrantRevoker
	}

	type testCase struct {
		name   string
		expect func(m mocks)
		assert func(t *testing.T, err error)
	}

	// hangs is a session store that answers only when its context ends.
	hangs := func(m mocks) {
		m.sessions.EXPECT().DeleteByUser(gomock.Any(), user).
			DoAndReturn(func(ctx context.Context, _ identity.UserID) error {
				<-ctx.Done()

				return ctx.Err()
			})
	}

	// grantsRevoked is a revoker that fails when its context has already ended.
	grantsRevoked := func(m mocks) {
		m.grants.EXPECT().RevokeUserGrants(gomock.Any(), user, "mfa_reset").
			DoAndReturn(func(ctx context.Context, _ identity.UserID, _ string) error { return ctx.Err() })
	}

	timedOut := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, context.DeadlineExceeded, "the bound's failure matches")
		assert.ErrorContains(t, err, "could not end the sessions before its time limit passed")
		assert.NotContains(t, err.Error(), "could not revoke the grants", "the grants had a bound of their own")
		assert.NotContains(t, err.Error(), "u-1", "the error never names the user")
	}

	cases := []testCase{
		{
			name: "on the success path",
			expect: func(m mocks) {
				m.method.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil)
				m.method.EXPECT().Enrolled(gomock.Any(), user).Return(false, nil)
				hangs(m)
				grantsRevoked(m)
			},
			assert: timedOut,
		},
		{
			name: "after a removal failed",
			expect: func(m mocks) {
				m.method.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(removeDown)
				hangs(m)
				grantsRevoked(m)
			},
			assert: func(t *testing.T, err error) {
				t.Helper()
				require.ErrorIs(t, err, removeDown, "the removal's failure matches")
				timedOut(t, err)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				ctrl := gomock.NewController(t)
				m := mocks{
					method:   NewMockMethod(ctrl),
					sessions: NewMockSessionRevoker(ctrl),
					grants:   NewMockGrantRevoker(ctrl),
				}
				tc.expect(m)

				deps := mfa.ResetDeps{Enrolments: []mfa.Method{m.method}, Sessions: m.sessions, Grants: m.grants}
				tc.assert(t, mfa.ResetEnrolment(t.Context(), user, deps, mfa.WithoutResetNotification()))
			})
		})
	}
}
