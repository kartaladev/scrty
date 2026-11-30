package recovery_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/recovery"
)

func TestMFAEnrolments_Construction(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		methods func(ctrl *gomock.Controller) []mfa.Method
		assert  func(t *testing.T, kind recovery.AuthenticatorKind, err error)
	}

	cases := []testCase{
		{
			name: "declared methods build the mfa kind",
			methods: func(ctrl *gomock.Controller) []mfa.Method {
				_, methods := mfaMethodSet(ctrl)

				return methods
			},
			assert: func(t *testing.T, kind recovery.AuthenticatorKind, err error) {
				require.NoError(t, err)
				assert.Equal(t, recovery.MFAKind, kind.Kind())
			},
		},
		{
			name:    "an empty method set is a configuration error",
			methods: func(*gomock.Controller) []mfa.Method { return nil },
			assert: func(t *testing.T, kind recovery.AuthenticatorKind, err error) {
				require.ErrorIs(t, err, recovery.ErrConfig)
				assert.Nil(t, kind)
			},
		},
		{
			name: "duplicate method names are a configuration error",
			methods: func(ctrl *gomock.Controller) []mfa.Method {
				return []mfa.Method{
					declaredMethod(ctrl, "totp", factor.AuthenticatorApp),
					declaredMethod(ctrl, "totp", factor.AuthenticatorApp),
				}
			},
			assert: func(t *testing.T, kind recovery.AuthenticatorKind, err error) {
				require.ErrorIs(t, err, recovery.ErrConfig)
				require.ErrorIs(t, err, mfa.ErrConfig)
				assert.Nil(t, kind)
			},
		},
		{
			name: "a nil method is a configuration error",
			methods: func(ctrl *gomock.Controller) []mfa.Method {
				_, methods := mfaMethodSet(ctrl)

				return append(methods, nil)
			},
			assert: func(t *testing.T, kind recovery.AuthenticatorKind, err error) {
				require.ErrorIs(t, err, recovery.ErrConfig)
				assert.Nil(t, kind)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kind, err := recovery.MFAEnrolments(tc.methods(gomock.NewController(t))...)
			tc.assert(t, kind, err)
		})
	}
}

func TestMFAEnrolments_Held(t *testing.T) {
	t.Parallel()

	const user = identity.UserID("u-1")
	errLookup := errors.New("enrolment store unreachable: row 42")

	type testCase struct {
		name   string
		setup  func(set mfaMethods)
		assert func(t *testing.T, refs []recovery.AuthenticatorRef, err error)
	}

	cases := []testCase{
		{
			name: "lists the enrolled methods only",
			setup: func(set mfaMethods) {
				set.methods["totp"].EXPECT().Enrolled(gomock.Any(), user).Return(true, nil)
				set.methods["email-code"].EXPECT().Enrolled(gomock.Any(), user).Return(false, nil)
			},
			assert: func(t *testing.T, refs []recovery.AuthenticatorRef, err error) {
				require.NoError(t, err)
				assert.Equal(t, []recovery.AuthenticatorRef{{Kind: recovery.MFAKind, ID: "totp"}}, refs)
			},
		},
		{
			name: "lists in configuration order",
			setup: func(set mfaMethods) {
				set.methods["totp"].EXPECT().Enrolled(gomock.Any(), user).Return(true, nil)
				set.methods["email-code"].EXPECT().Enrolled(gomock.Any(), user).Return(true, nil)
			},
			assert: func(t *testing.T, refs []recovery.AuthenticatorRef, err error) {
				require.NoError(t, err)
				assert.Equal(t, []recovery.AuthenticatorRef{
					{Kind: recovery.MFAKind, ID: "totp"},
					{Kind: recovery.MFAKind, ID: "email-code"},
				}, refs)
			},
		},
		{
			name: "a lookup failure is an error with no refs, never an empty holding",
			setup: func(set mfaMethods) {
				set.methods["totp"].EXPECT().Enrolled(gomock.Any(), user).Return(true, nil)
				set.methods["email-code"].EXPECT().Enrolled(gomock.Any(), user).Return(false, errLookup)
			},
			assert: func(t *testing.T, refs []recovery.AuthenticatorRef, err error) {
				require.ErrorIs(t, err, errLookup)
				assert.NotContains(t, err.Error(), "row 42")
				assert.Nil(t, refs)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			set, methods := mfaMethodSet(gomock.NewController(t))
			tc.setup(set)

			kind, err := recovery.MFAEnrolments(methods...)
			require.NoError(t, err)

			refs, err := kind.Held(t.Context(), user)
			tc.assert(t, refs, err)
		})
	}
}

func TestMFAEnrolments_Remove(t *testing.T) {
	t.Parallel()

	const user = identity.UserID("u-1")
	errRemove := errors.New("delete failed: row 42")

	type testCase struct {
		name   string
		refs   []recovery.AuthenticatorRef
		setup  func(set mfaMethods)
		assert func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name: "removes through the named method only, then confirms it is gone",
			refs: []recovery.AuthenticatorRef{{Kind: recovery.MFAKind, ID: "totp"}},
			setup: func(set mfaMethods) {
				gomock.InOrder(
					set.methods["totp"].EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					set.methods["totp"].EXPECT().Enrolled(gomock.Any(), user).Return(false, nil),
				)
			},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name: "removes in the order of the refs",
			refs: []recovery.AuthenticatorRef{
				{Kind: recovery.MFAKind, ID: "email-code"},
				{Kind: recovery.MFAKind, ID: "totp"},
			},
			setup: func(set mfaMethods) {
				gomock.InOrder(
					set.methods["email-code"].EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					set.methods["email-code"].EXPECT().Enrolled(gomock.Any(), user).Return(false, nil),
					set.methods["totp"].EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					set.methods["totp"].EXPECT().Enrolled(gomock.Any(), user).Return(false, nil),
				)
			},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name:   "an unknown id is ignored",
			refs:   []recovery.AuthenticatorRef{{Kind: recovery.MFAKind, ID: "sms"}},
			setup:  func(mfaMethods) {},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name:   "a ref of another kind is skipped even when its id names a method",
			refs:   []recovery.AuthenticatorRef{{Kind: "passkey", ID: "totp"}},
			setup:  func(mfaMethods) {},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name: "the first removal error stops and is returned",
			refs: []recovery.AuthenticatorRef{
				{Kind: recovery.MFAKind, ID: "totp"},
				{Kind: recovery.MFAKind, ID: "email-code"},
			},
			setup: func(set mfaMethods) {
				set.methods["totp"].EXPECT().RemoveEnrolment(gomock.Any(), user).Return(errRemove)
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, errRemove)
				assert.NotContains(t, err.Error(), "row 42")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			set, methods := mfaMethodSet(gomock.NewController(t))
			tc.setup(set)

			kind, err := recovery.MFAEnrolments(methods...)
			require.NoError(t, err)

			tc.assert(t, kind.Remove(t.Context(), user, tc.refs))
		})
	}
}

// TestMFAKind_ResetsThroughConsumerMethod pins the spec scenario "Method
// without a remover": the kind builds over a consumer's own MFA method, and a
// reset removes the user's enrolment through that method.
func TestMFAKind_ResetsThroughConsumerMethod(t *testing.T) {
	t.Parallel()

	const user = identity.UserID("u-1")

	ctrl := gomock.NewController(t)
	set, methods := mfaMethodSet(ctrl)
	consumer := declaredMethod(ctrl, "sms", factor.Channel("phone"))

	// The consumer's store: u-1 is enrolled until the method removes it.
	var mu sync.Mutex
	enrolled := true
	consumer.EXPECT().Enrolled(gomock.Any(), user).
		DoAndReturn(func(context.Context, identity.UserID) (bool, error) {
			mu.Lock()
			defer mu.Unlock()

			return enrolled, nil
		}).AnyTimes()
	consumer.EXPECT().RemoveEnrolment(gomock.Any(), user).
		DoAndReturn(func(context.Context, identity.UserID) error {
			mu.Lock()
			defer mu.Unlock()

			enrolled = false

			return nil
		}).Times(1)
	set.methods["totp"].EXPECT().Enrolled(gomock.Any(), user).Return(false, nil)
	set.methods["email-code"].EXPECT().Enrolled(gomock.Any(), user).Return(false, nil)

	kind, err := recovery.MFAEnrolments(append(methods, consumer)...)
	require.NoError(t, err, "a consumer's method builds the kind")

	held, err := kind.Held(t.Context(), user)
	require.NoError(t, err)
	require.Equal(t, []recovery.AuthenticatorRef{{Kind: recovery.MFAKind, ID: "sms"}}, held)

	require.NoError(t, kind.Remove(t.Context(), user, held))

	mu.Lock()
	defer mu.Unlock()
	assert.False(t, enrolled, "the reset removed u-1's enrolment through the consumer's method")
}

// TestMFAKind_ResetFailsWhenMethodDoesNotRemove pins the spec scenario "Method
// that does not remove": a method that reports a removal it did not make must
// not let the reset succeed, or an attacker's second factor would outlive the
// recovery.
func TestMFAKind_ResetFailsWhenMethodDoesNotRemove(t *testing.T) {
	t.Parallel()

	const user = identity.UserID("u-1")

	set, methods := mfaMethodSet(gomock.NewController(t))
	gomock.InOrder(
		set.methods["totp"].EXPECT().Enrolled(gomock.Any(), user).Return(true, nil),
		set.methods["totp"].EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
		set.methods["totp"].EXPECT().Enrolled(gomock.Any(), user).Return(true, nil),
	)
	set.methods["email-code"].EXPECT().Enrolled(gomock.Any(), user).Return(false, nil)

	kind, err := recovery.MFAEnrolments(methods...)
	require.NoError(t, err)

	held, err := kind.Held(t.Context(), user)
	require.NoError(t, err)
	require.Equal(t, []recovery.AuthenticatorRef{{Kind: recovery.MFAKind, ID: "totp"}}, held)

	err = kind.Remove(t.Context(), user, held)
	require.Error(t, err, "a removal the method did not make fails the reset")
	require.ErrorIs(t, err, mfa.ErrEnrolmentNotRemoved, "the still-enrolled failure is distinguishable")
	assert.Contains(t, err.Error(), "totp", "the error names the method")
	assert.NotContains(t, err.Error(), string(user), "the error never names the user")
}

// TestMFAKind_NotRemovedRecordIsDistinguishable pins that the record a
// recovery writes when its reset fails (diag.Failure over what the planner's
// Execute returns, as the completion logs it) tells a method that kept the
// enrolment from any other removal failure by its error_type, without the
// error's text.
func TestMFAKind_NotRemovedRecordIsDistinguishable(t *testing.T) {
	t.Parallel()

	const user = identity.UserID("u-1")

	set, methods := mfaMethodSet(gomock.NewController(t))
	gomock.InOrder(
		set.methods["totp"].EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
		set.methods["totp"].EXPECT().Enrolled(gomock.Any(), user).Return(true, nil),
	)

	kind, err := recovery.MFAEnrolments(methods...)
	require.NoError(t, err)

	p, err := recovery.NewPlanner([]recovery.AuthenticatorKind{kind}, recovery.ResetAll, nil)
	require.NoError(t, err)

	err = p.Execute(t.Context(), user, []recovery.AuthenticatorRef{{Kind: recovery.MFAKind, ID: "totp"}})
	require.ErrorIs(t, err, mfa.ErrEnrolmentNotRemoved)

	attrs := map[string]string{}
	for _, a := range diag.Failure("authenticator-remove", err) {
		attrs[a.Key] = a.Value.String()
	}

	assert.Equal(t, fmt.Sprintf("%T", mfa.ErrEnrolmentNotRemoved), attrs["error_type"],
		"the record names the still-enrolled failure's own type")
	assert.NotEqual(t, fmt.Sprintf("%T", errors.New("")), attrs["error_type"],
		"a type every plain error shares tells nothing")
	assert.NotEqual(t, fmt.Sprintf("%T", fmt.Errorf("%w", errors.New(""))), attrs["error_type"],
		"a type every wrapped error shares tells nothing")
}

// TestMFAKind_ResetFailsWhenReReadFails pins that the reset refuses when it
// cannot confirm a removal: a lookup that fails after the method reported the
// removal is an error, never taken as the enrolment gone.
func TestMFAKind_ResetFailsWhenReReadFails(t *testing.T) {
	t.Parallel()

	const user = identity.UserID("u-1")
	errLookup := errors.New("enrolment store unreachable: u-1 row 42")

	type testCase struct {
		name string
		// reread wires the removal and the lookup after it; cancel ends the
		// reset's context.
		reread func(set mfaMethods, cancel context.CancelFunc)
		assert func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name: "the lookup after the removal fails",
			reread: func(set mfaMethods, _ context.CancelFunc) {
				gomock.InOrder(
					set.methods["totp"].EXPECT().RemoveEnrolment(gomock.Any(), user).Return(nil),
					set.methods["totp"].EXPECT().Enrolled(gomock.Any(), user).Return(false, errLookup),
				)
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, errLookup, "the lookup's failure is returned")
				assert.NotErrorIs(t, err, mfa.ErrEnrolmentNotRemoved, "a failed lookup is not reported as an enrolment kept")
				assert.Contains(t, err.Error(), "totp", "the error names the method")
				assert.NotContains(t, err.Error(), string(user), "the error never names the user")
				assert.NotContains(t, err.Error(), "row 42", "the dependency's text is not echoed")
			},
		},
		{
			name: "the context is cancelled between the removal and the lookup",
			reread: func(set mfaMethods, cancel context.CancelFunc) {
				gomock.InOrder(
					set.methods["totp"].EXPECT().RemoveEnrolment(gomock.Any(), user).
						DoAndReturn(func(context.Context, identity.UserID) error {
							cancel()

							return nil
						}),
					set.methods["totp"].EXPECT().Enrolled(gomock.Any(), user).
						DoAndReturn(func(ctx context.Context, _ identity.UserID) (bool, error) {
							return false, ctx.Err()
						}),
				)
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, context.Canceled, "an unconfirmed removal is an error")
				assert.Contains(t, err.Error(), "totp", "the error names the method")
				assert.NotContains(t, err.Error(), string(user), "the error never names the user")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			set, methods := mfaMethodSet(gomock.NewController(t))
			set.methods["totp"].EXPECT().Enrolled(gomock.Any(), user).Return(true, nil)
			set.methods["email-code"].EXPECT().Enrolled(gomock.Any(), user).Return(false, nil)

			kind, err := recovery.MFAEnrolments(methods...)
			require.NoError(t, err)

			held, err := kind.Held(t.Context(), user)
			require.NoError(t, err)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			tc.reread(set, cancel)

			tc.assert(t, kind.Remove(ctx, user, held))
		})
	}
}
