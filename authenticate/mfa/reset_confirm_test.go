package mfa_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/identity"
)

// TestResetEnrolment_FailsWhenMethodDoesNotRemove pins the spec scenario
// "Method that does not remove" under the operator reset: after each removal
// the reset reads the method's enrolment again, and a method that still holds
// one, or whose lookup fails, fails the reset before any session is ended, any
// grant revoked, any event reported or any notification sent.
//
// The session revoker, grant revoker, loader and sender mocks carry no
// expectation: any call to them fails the case.
func TestResetEnrolment_FailsWhenMethodDoesNotRemove(t *testing.T) {
	t.Parallel()

	const user = identity.UserID("u-1")

	errLookup := errors.New("enrolment replica unreachable: u-1 row 42")

	type mocks struct {
		first, second *MockMethod
	}

	type testCase struct {
		name string
		// methods picks the methods the reset is given; nil means first alone.
		methods func(m mocks) []mfa.Method
		opts    []mfa.ResetOption
		ctx     func(ctx context.Context) (context.Context, context.CancelFunc)
		expect  func(m mocks, cancel context.CancelFunc)
		assert  func(t *testing.T, err error)
	}

	notRemoved := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, mfa.ErrEnrolmentNotRemoved, "the still-enrolled failure is distinguishable")
		assert.Contains(t, err.Error(), "sms", "the error names the method")
	}

	cases := []testCase{
		{
			name: "still enrolled",
			expect: func(m mocks, _ context.CancelFunc) {
				gomock.InOrder(
					m.first.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					m.first.EXPECT().Enrolled(gomock.Any(), user).Return(true, nil),
				)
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
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, errLookup, "the lookup's failure is returned")
				assert.NotErrorIs(t, err, mfa.ErrEnrolmentNotRemoved,
					"an unconfirmed removal is not reported as a method that kept the enrolment")
				assert.Contains(t, err.Error(), "sms", "the error names the method")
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
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, context.Canceled, "an unconfirmed removal is an error")
			},
		},
		{
			name:    "the second method still holds the enrolment: the first stays removed and the reset stops",
			methods: func(m mocks) []mfa.Method { return []mfa.Method{m.second, m.first} },
			expect: func(m mocks, _ context.CancelFunc) {
				gomock.InOrder(
					m.second.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					m.second.EXPECT().Enrolled(gomock.Any(), user).Return(false, nil),
					m.first.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					m.first.EXPECT().Enrolled(gomock.Any(), user).Return(true, nil),
				)
			},
			assert: notRemoved,
		},
		{
			name:    "the first method still holds the enrolment: the second is not touched",
			methods: func(m mocks) []mfa.Method { return []mfa.Method{m.first, m.second} },
			expect: func(m mocks, _ context.CancelFunc) {
				gomock.InOrder(
					m.first.EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					m.first.EXPECT().Enrolled(gomock.Any(), user).Return(true, nil),
				)
			},
			assert: notRemoved,
		},
		{
			name: "sessions kept and notification off: the re-read still applies",
			opts: []mfa.ResetOption{mfa.WithoutResetSessionRevocation(), mfa.WithoutResetNotification()},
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
			m := mocks{first: NewMockMethod(ctrl), second: NewMockMethod(ctrl)}
			m.first.EXPECT().Name().Return("sms").AnyTimes()
			m.second.EXPECT().Name().Return("totp").AnyTimes()

			ctx, cancel := t.Context(), context.CancelFunc(func() {})
			if tc.ctx != nil {
				ctx, cancel = tc.ctx(ctx)
			}
			defer cancel()

			tc.expect(m, cancel)

			methods := []mfa.Method{m.first}
			if tc.methods != nil {
				methods = tc.methods(m)
			}

			sessions := NewMockSessionRevoker(ctrl)
			grants := NewMockGrantRevoker(ctrl)
			users := NewMockUserLoader(ctrl)
			sender := NewMockSender(ctrl)

			var events ownEvents

			opts := append([]mfa.ResetOption{mfa.WithResetSecurityEvents(events.sink)}, tc.opts...)

			err := mfa.ResetEnrolment(ctx, user, mfa.ResetDeps{
				Enrolments: methods, Sessions: sessions, Grants: grants, Users: users, Sender: sender,
			}, opts...)

			require.Error(t, err, "a removal the reset could not confirm fails it")
			tc.assert(t, err)
			assert.NotContains(t, err.Error(), string(user), "the error never names the user")
			assert.NotContains(t, err.Error(), "row 42", "the dependency's text is not echoed")
			assert.Empty(t, events.all(), "no MFARemoved event for an unconfirmed removal")
		})
	}
}
