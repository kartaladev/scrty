package lockout_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// TestPolicy_RefusesTheZeroKey pins that the policy's own record and reset
// refuse a missing key before the store is touched: the mock store expects no
// call at all, so any write or read fails the case.
func TestPolicy_RefusesTheZeroKey(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []lockout.Option
		act    func(ctx context.Context, p *lockout.Policy) error
		assert func(t *testing.T, err error)
	}

	refused := func(t *testing.T, err error) {
		t.Helper()

		require.ErrorIs(t, err, lockout.ErrInvalidAttemptKey)
	}

	withEverything := func(got *reportLog, events *eventLog) []lockout.Option {
		return []lockout.Option{
			lockout.WithFailureStreakLimit(20),
			lockout.WithObserver(got.observe),
			lockout.WithSecurityEvents(events.sink),
		}
	}

	cases := []testCase{
		{
			name:   "record with no key",
			act:    func(ctx context.Context, p *lockout.Policy) error { return p.RecordFailure(ctx, policy.AttemptKey{}) },
			assert: refused,
		},
		{
			name:   "reset with no key",
			act:    func(ctx context.Context, p *lockout.Policy) error { return p.Reset(ctx, policy.AttemptKey{}) },
			assert: refused,
		},
		{
			name:   "account key of an empty user identifier is no key",
			act:    func(ctx context.Context, p *lockout.Policy) error { return p.Reset(ctx, policy.AccountKey("")) },
			assert: refused,
		},
		{
			name:   "record with no key under a cap, an observer and a sink",
			opts:   withEverything(&reportLog{}, &eventLog{}),
			act:    func(ctx context.Context, p *lockout.Policy) error { return p.RecordFailure(ctx, policy.AttemptKey{}) },
			assert: refused,
		},
		{
			name:   "reset with no key under a cap, an observer and a sink",
			opts:   withEverything(&reportLog{}, &eventLog{}),
			act:    func(ctx context.Context, p *lockout.Policy) error { return p.Reset(ctx, policy.AttemptKey{}) },
			assert: refused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// No EXPECT: the store must not be called.
			store := NewMockStore(gomock.NewController(t))
			p := lockoutWith(t, append([]lockout.Option{lockout.WithAttemptStore(store)}, tc.opts...)...)

			tc.assert(t, tc.act(t.Context(), p))
		})
	}
}

// errRefusedCountReported marks a count the view should have refused but
// answered.
var errRefusedCountReported = errors.New("the view answered a count it should have refused")

// TestPolicy_ViewRefusesTextThatIsNoKey pins that the policy's attempt view,
// and its unreported methods, refuse text that is neither kind of key before
// the store is called, so a flow still recording bare usernames fails loudly
// instead of writing failures the policy never judges.
func TestPolicy_ViewRefusesTextThatIsNoKey(t *testing.T) {
	t.Parallel()

	type method struct {
		name string
		call func(ctx context.Context, view policy.AttemptStore, text string) error
	}

	methods := []method{
		{
			name: "RecordFailure",
			call: func(ctx context.Context, view policy.AttemptStore, text string) error {
				return view.RecordFailure(ctx, text, lockoutNow)
			},
		},
		{
			name: "Reset",
			call: func(ctx context.Context, view policy.AttemptStore, text string) error {
				return view.Reset(ctx, text)
			},
		},
		{
			name: "FailureCount",
			call: func(ctx context.Context, view policy.AttemptStore, text string) error {
				n, err := view.FailureCount(ctx, text, lockoutCutoff)
				if err == nil || n != 0 {
					return errors.Join(err, errRefusedCountReported)
				}

				return err
			},
		},
		{
			name: "RecordFailureUnreported",
			call: func(ctx context.Context, view policy.AttemptStore, text string) error {
				return view.(policy.UnreportedAttemptRecorder).RecordFailureUnreported(ctx, text, lockoutNow)
			},
		},
		{
			name: "ResetUnreported",
			call: func(ctx context.Context, view policy.AttemptStore, text string) error {
				return view.(policy.UnreportedAttemptRecorder).ResetUnreported(ctx, text)
			},
		},
		{
			name: "RecordFailures key",
			call: func(ctx context.Context, view policy.AttemptStore, text string) error {
				return view.(policy.AttemptPairRecorder).RecordFailures(ctx, text, policy.IdentifierKey("x").String(), lockoutNow)
			},
		},
		{
			name: "RecordFailures typed",
			call: func(ctx context.Context, view policy.AttemptStore, text string) error {
				return view.(policy.AttemptPairRecorder).RecordFailures(ctx, policy.AccountKey("u-x").String(), text, lockoutNow)
			},
		},
	}

	texts := []struct{ name, text string }{
		{name: "bare username", text: "ada"},
		{name: "empty text", text: ""},
		{name: "unknown prefix", text: "email:ada@example.com"},
		{name: "account prefix with no account", text: policy.AccountKeyPrefix},
	}

	type testCase struct {
		name   string
		opts   []lockout.Option
		method method
		text   string
		assert func(t *testing.T, err error)
	}

	var cases []testCase
	for _, m := range methods {
		for _, x := range texts {
			for _, cfg := range []struct {
				name string
				opts func() []lockout.Option
			}{
				{name: "plain", opts: func() []lockout.Option { return nil }},
				{name: "observed and capped", opts: func() []lockout.Option {
					return []lockout.Option{
						lockout.WithFailureStreakLimit(20),
						lockout.WithObserver((&reportLog{}).observe),
						lockout.WithSecurityEvents((&eventLog{}).sink),
					}
				}},
			} {
				cases = append(cases, testCase{
					name:   m.name + "/" + x.name + "/" + cfg.name,
					opts:   cfg.opts(),
					method: m,
					text:   x.text,
					assert: func(t *testing.T, err error) {
						require.ErrorIs(t, err, lockout.ErrInvalidAttemptKey)
						assert.NotContains(t, err.Error(), "ada", "the refusal repeats the text it was given")
					},
				})
			}
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// No EXPECT: the store must not be called.
			store := NewMockStore(gomock.NewController(t))
			p := lockoutWith(t, append([]lockout.Option{lockout.WithAttemptStore(store)}, tc.opts...)...)

			tc.assert(t, tc.method.call(t.Context(), p.Attempts(), tc.text))
		})
	}
}

// TestPolicy_UnlockByAccount pins the administrator's unlock: a held account
// is cleared by a reset of its account key, reported as the hold lifted, and
// allowed afterwards whichever identifier it presents.
func TestPolicy_UnlockByAccount(t *testing.T) {
	t.Parallel()

	const id = "u-ada"
	account := policy.AccountKey(id)

	got := &reportLog{}
	p := lockoutWith(t, lockout.WithFailureStreakLimit(20), lockout.WithObserver(got.observe))

	for i := range 20 {
		require.NoError(t, p.Attempts().RecordFailure(t.Context(), account.String(), lockoutNow.Add(-time.Duration(20-i)*time.Hour)))
	}

	byUsername := &policy.Input{Account: id, Username: "ada"}
	byEmail := &policy.Input{Account: id, Username: "ada@example.com"}
	deniedAsHeld(t, p.Evaluate(t.Context(), byUsername), 20)
	deniedAsHeld(t, p.Evaluate(t.Context(), byEmail), 20)

	require.NoError(t, p.Reset(t.Context(), account))

	assert.Equal(t, policy.Allow, p.Evaluate(t.Context(), byUsername).Outcome)
	assert.Equal(t, policy.Allow, p.Evaluate(t.Context(), byEmail).Outcome)

	reports := got.all()
	require.NotEmpty(t, reports)
	last := reports[len(reports)-1]
	assert.Equal(t, lockout.ReportReleased, last.Kind)
	assert.Equal(t, account, last.Key, "the release names the account")
	assert.Equal(t, 20, last.Failures)
}
