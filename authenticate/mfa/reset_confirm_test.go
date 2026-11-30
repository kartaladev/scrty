package mfa_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/session"
)

// confirmingRemover is the real TOTP method with one seam: once its removal
// is done, a new enrolment of the same user is confirmed on the same store
// before RemoveEnrolment returns, as a session confirming a fresh enrolment
// between the reset's removal and its re-read would leave it.
type confirmingRemover struct {
	*mfa.TOTP

	t     *testing.T
	store mfa.EnrolmentStore
}

func (r *confirmingRemover) RemoveEnrolment(ctx context.Context, user identity.UserID) error {
	if err := r.TOTP.RemoveEnrolment(ctx, user); err != nil {
		return err
	}

	// Written on the reset's own context, as a racing confirmation would be.
	require.NoError(r.t, r.store.PutPending(ctx, mfa.Enrolment{
		User: user, Secret: []byte("09876543210987654321"), Generation: fixtureGen,
	}))
	ok, err := r.store.Confirm(ctx, user, fixtureGen, 0, time.Now())
	require.NoError(r.t, err)
	require.True(r.t, ok)

	return nil
}

// resetFailure is what a reset that failed at a removal left behind.
type resetFailure struct {
	err error
	// live is how many of u-1's two sessions still load.
	live int
	// otherLive reports whether u-2's session still loads.
	otherLive bool
	events    []event.Event
}

// TestResetEnrolment_FailsWhenMethodDoesNotRemove pins the spec scenarios "Method
// that does not remove", "A removal fails", "Enrolment confirmed during the
// reset" and "Removal fails with session deletion off" under the operator
// reset: after each removal the reset reads the method's enrolment again, and a
// method that still holds one, or whose lookup fails, fails the reset. The
// failure stops further removals, but the reset still ends the user's sessions
// (unless kept) and revokes their grants (unless kept), so a failed reset never
// leaves a session running. No event is reported and no notification sent.
//
// The sessions are a real session manager holding two sessions of u-1 and one
// of u-2. The loader and sender mocks carry no expectation, so any call to
// them fails the case; the grant revoker expects exactly the calls a row names.
func TestResetEnrolment_FailsWhenMethodDoesNotRemove(t *testing.T) {
	t.Parallel()

	const user = identity.UserID("u-1")

	errLookup := errors.New("enrolment replica unreachable: u-1 row 42")

	type mocks struct {
		first, second *MockMethod
		grants        *MockGrantRevoker
	}

	type testCase struct {
		name string
		// methods picks the methods the reset is given; nil means first alone.
		methods func(t *testing.T, m mocks) []mfa.Method
		opts    []mfa.ResetOption
		ctx     func(ctx context.Context) (context.Context, context.CancelFunc)
		expect  func(m mocks, cancel context.CancelFunc)
		assert  func(t *testing.T, got resetFailure)
	}

	revokesGrants := func(m mocks) {
		m.grants.EXPECT().RevokeUserGrants(gomock.Any(), user, "mfa_reset").Return(nil)
	}

	// lockedDown asserts what every failed reset with the default steps leaves:
	// no session of u-1 loads, u-2's does, and no event is reported.
	lockedDown := func(t *testing.T, got resetFailure) {
		t.Helper()
		assert.Zero(t, got.live, "a failed reset still ends every session of the user")
		assert.True(t, got.otherLive, "another user's session is untouched")
		assert.Empty(t, got.events, "no MFARemoved event for a failed reset")
	}

	notRemoved := func(t *testing.T, got resetFailure) {
		t.Helper()
		require.ErrorIs(t, got.err, mfa.ErrEnrolmentNotRemoved, "the still-enrolled failure is distinguishable")
		assert.Contains(t, got.err.Error(), "sms", "the error names the method")
		lockedDown(t, got)
	}

	cases := []testCase{
		{
			name: "still enrolled",
			expect: func(m mocks, _ context.CancelFunc) {
				gomock.InOrder(
					m.first.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					m.first.EXPECT().Enrolled(gomock.Any(), user).Return(true, nil),
				)
				revokesGrants(m)
			},
			assert: notRemoved,
		},
		{
			name: "re-read fails",
			expect: func(m mocks, _ context.CancelFunc) {
				gomock.InOrder(
					m.first.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					m.first.EXPECT().Enrolled(gomock.Any(), user).Return(false, errLookup),
				)
				revokesGrants(m)
			},
			assert: func(t *testing.T, got resetFailure) {
				require.ErrorIs(t, got.err, errLookup, "the lookup's failure is returned")
				assert.NotErrorIs(t, got.err, mfa.ErrEnrolmentNotRemoved,
					"an unconfirmed removal is not reported as a method that kept the enrolment")
				assert.Contains(t, got.err.Error(), "sms", "the error names the method")
				lockedDown(t, got)
			},
		},
		{
			name: "the context is cancelled between the removal and the re-read",
			ctx:  func(ctx context.Context) (context.Context, context.CancelFunc) { return context.WithCancel(ctx) },
			expect: func(m mocks, cancel context.CancelFunc) {
				gomock.InOrder(
					m.first.EXPECT().RemoveEnrolment(gomock.Any(), user).
						DoAndReturn(func(context.Context, identity.UserID) error {
							cancel()

							return nil
						}),
					m.first.EXPECT().Enrolled(gomock.Any(), user).
						DoAndReturn(func(ctx context.Context, _ identity.UserID) (bool, error) { return false, ctx.Err() }),
				)
				// The later steps run detached from the caller's cancellation:
				// a revoker that honours cancellation still revokes.
				m.grants.EXPECT().RevokeUserGrants(gomock.Any(), user, "mfa_reset").
					DoAndReturn(func(ctx context.Context, _ identity.UserID, _ string) error { return ctx.Err() })
			},
			assert: func(t *testing.T, got resetFailure) {
				require.ErrorIs(t, got.err, context.Canceled, "an unconfirmed removal is an error")
				assert.NotContains(t, got.err.Error(), "could not revoke the grants",
					"the revoker is not handed the caller's cancellation")
				lockedDown(t, got)
			},
		},
		{
			name: "a removal fails: the second method still holds the enrolment, the first stays removed",
			methods: func(_ *testing.T, m mocks) []mfa.Method {
				return []mfa.Method{m.second, m.first}
			},
			expect: func(m mocks, _ context.CancelFunc) {
				gomock.InOrder(
					m.second.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					m.second.EXPECT().Enrolled(gomock.Any(), user).Return(false, nil),
					m.first.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					m.first.EXPECT().Enrolled(gomock.Any(), user).Return(true, nil),
				)
				revokesGrants(m)
			},
			assert: notRemoved,
		},
		{
			name: "the first method still holds the enrolment: the second is not touched",
			methods: func(_ *testing.T, m mocks) []mfa.Method {
				return []mfa.Method{m.first, m.second}
			},
			expect: func(m mocks, _ context.CancelFunc) {
				gomock.InOrder(
					m.first.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					m.first.EXPECT().Enrolled(gomock.Any(), user).Return(true, nil),
				)
				revokesGrants(m)
			},
			assert: notRemoved,
		},
		{
			name: "an enrolment confirmed during the reset fails it, and every session still ends",
			methods: func(t *testing.T, _ mocks) []mfa.Method {
				store := mfa.NewMemoryEnrolmentStore()
				totp, err := mfa.NewTOTP(store, "Example")
				require.NoError(t, err)
				enrolConfirmed(t, store, user, []byte("12345678901234567890"))

				return []mfa.Method{&confirmingRemover{TOTP: totp, t: t, store: store}}
			},
			expect: func(m mocks, _ context.CancelFunc) { revokesGrants(m) },
			assert: func(t *testing.T, got resetFailure) {
				require.ErrorIs(t, got.err, mfa.ErrEnrolmentNotRemoved)
				assert.Contains(t, got.err.Error(), "totp", "the error names the method")
				lockedDown(t, got)
			},
		},
		{
			name: "removal fails with session deletion off: the sessions still load, the grants are revoked",
			opts: []mfa.ResetOption{mfa.WithoutResetSessionRevocation(), mfa.WithoutResetNotification()},
			expect: func(m mocks, _ context.CancelFunc) {
				gomock.InOrder(
					m.first.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					m.first.EXPECT().Enrolled(gomock.Any(), user).Return(true, nil),
				)
				revokesGrants(m)
			},
			assert: func(t *testing.T, got resetFailure) {
				require.ErrorIs(t, got.err, mfa.ErrEnrolmentNotRemoved)
				assert.Equal(t, 2, got.live, "the consumer kept the sessions")
				assert.True(t, got.otherLive)
				assert.Empty(t, got.events)
			},
		},
		{
			name: "removal fails with grants kept: the sessions end and no grant is revoked",
			opts: []mfa.ResetOption{mfa.WithoutResetGrantRevocation()},
			expect: func(m mocks, _ context.CancelFunc) {
				gomock.InOrder(
					m.first.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					m.first.EXPECT().Enrolled(gomock.Any(), user).Return(true, nil),
				)
			},
			assert: notRemoved,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			m := mocks{first: NewMockMethod(ctrl), second: NewMockMethod(ctrl), grants: NewMockGrantRevoker(ctrl)}
			m.first.EXPECT().Name().Return("sms").AnyTimes()
			m.second.EXPECT().Name().Return("totp").AnyTimes()

			sessions, err := session.New()
			require.NoError(t, err)

			var own []*session.Session

			for range 2 {
				s, err := sessions.Create(t.Context(), user)
				require.NoError(t, err)

				own = append(own, s)
			}

			other, err := sessions.Create(t.Context(), "u-2")
			require.NoError(t, err)

			ctx, cancel := t.Context(), context.CancelFunc(func() {})
			if tc.ctx != nil {
				ctx, cancel = tc.ctx(ctx)
			}
			defer cancel()

			tc.expect(m, cancel)

			methods := []mfa.Method{m.first}
			if tc.methods != nil {
				methods = tc.methods(t, m)
			}

			var events ownEvents

			opts := append([]mfa.ResetOption{mfa.WithResetSecurityEvents(events.sink)}, tc.opts...)

			got := resetFailure{err: mfa.ResetEnrolment(ctx, user, mfa.ResetDeps{
				Enrolments: methods, Sessions: sessions, Grants: m.grants,
				Users: NewMockUserLoader(ctrl), Sender: NewMockSender(ctrl),
			}, opts...)}

			require.Error(t, got.err, "a removal the reset could not confirm fails it")
			assert.NotContains(t, got.err.Error(), string(user), "the error never names the user")
			assert.NotContains(t, got.err.Error(), "row 42", "the dependency's text is not echoed")

			for _, s := range own {
				_, err := sessions.Load(t.Context(), s.ID)
				if err == nil {
					got.live++
				} else {
					require.ErrorIs(t, err, session.ErrNotFound)
				}
			}

			_, err = sessions.Load(t.Context(), other.ID)
			got.otherLive = err == nil
			got.events = events.all()

			tc.assert(t, got)
		})
	}
}
