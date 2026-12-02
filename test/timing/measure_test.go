package timing

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/notify"
)

// These tests need no PostgreSQL and no SCRTY_TIMING: they run the
// measurement loop and the message check on stub flows, so the failure
// handling the measurement relies on cannot rot.

var errStub = errors.New("stub failure")

// stubPlan is small enough to run in milliseconds.
var stubPlan = plan{warm: 3, measured: 10}

func stubUsers(n int) []knownUser {
	users := make([]knownUser, n)
	for i := range users {
		users[i] = knownUser{username: fmt.Sprintf("known%d", i)}
	}

	return users
}

func TestMeasure(t *testing.T) {
	t.Parallel()

	type outcome struct {
		pairs []Pair
		calls int64
	}

	type testCase struct {
		name  string
		users int // 0 means exactly what stubPlan needs
		ctx   func(ctx context.Context) context.Context
		// call and check are the stub flow's; nil means succeed / accept.
		call   func(s subject) error
		check  func(s subject, callErr error) error
		finish func() error
		assert func(t *testing.T, got outcome, err error)
	}

	cases := []testCase{
		{
			name: "a clean flow returns exactly the measured pairs",
			assert: func(t *testing.T, got outcome, err error) {
				require.NoError(t, err)
				assert.Len(t, got.pairs, stubPlan.measured)
				assert.EqualValues(t, 2*(stubPlan.warm+stubPlan.measured), got.calls, "warm-up calls are made but not counted")
			},
		},
		{
			name: "a known call whose path check fails fails the run, naming the flow and class",
			check: func(s subject, _ error) error {
				if s.known {
					return errors.New("no message was sent")
				}

				return nil
			},
			assert: func(t *testing.T, got outcome, err error) {
				require.Error(t, err)
				assert.Nil(t, got.pairs, "no failed call is recorded as a sample")
				assert.ErrorContains(t, err, `flow "stub"`)
				assert.ErrorContains(t, err, "known call")
				assert.ErrorContains(t, err, "no message was sent")
			},
		},
		{
			name: "an unknown call that errors fails the run, naming the flow",
			call: func(s subject) error {
				if !s.known {
					return errStub
				}

				return nil
			},
			check: func(_ subject, callErr error) error { return callErr },
			assert: func(t *testing.T, got outcome, err error) {
				require.ErrorIs(t, err, errStub)
				assert.Nil(t, got.pairs)
				assert.ErrorContains(t, err, `flow "stub"`)
				assert.ErrorContains(t, err, "unknown call")
			},
		},
		{
			name: "a failure after the warm-up is not recorded and fails the run",
			check: func() func(subject, error) error {
				var n atomic.Int64

				return func(subject, error) error {
					if n.Add(1) == int64(2*stubPlan.warm+3) {
						return errStub
					}

					return nil
				}
			}(),
			assert: func(t *testing.T, got outcome, err error) {
				require.ErrorIs(t, err, errStub)
				assert.Nil(t, got.pairs)
			},
		},
		{
			name:   "a failing end-of-flow check fails the run",
			finish: func() error { return errStub },
			assert: func(t *testing.T, got outcome, err error) {
				require.ErrorIs(t, err, errStub)
				assert.ErrorContains(t, err, `flow "stub"`)
				assert.Nil(t, got.pairs)
			},
		},
		{
			name:  "too few known users fails before any call",
			users: stubPlan.warm + stubPlan.measured - 1,
			assert: func(t *testing.T, got outcome, err error) {
				require.Error(t, err)
				assert.ErrorContains(t, err, `flow "stub"`)
				assert.Zero(t, got.calls)
			},
		},
		{
			name: "a cancelled context stops the run before any call",
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: func(t *testing.T, got outcome, err error) {
				require.ErrorIs(t, err, context.Canceled)
				assert.ErrorContains(t, err, `flow "stub"`)
				assert.Nil(t, got.pairs)
				assert.Zero(t, got.calls)
			},
		},
		{
			name: "a context cancelled mid-run stops it promptly",
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
				context.AfterFunc(ctx, cancel) // released when the test ends; the deadline does the work

				return cctx
			},
			call: func(subject) error {
				time.Sleep(5 * time.Millisecond)

				return nil
			},
			assert: func(t *testing.T, got outcome, err error) {
				require.ErrorIs(t, err, context.DeadlineExceeded)
				assert.Nil(t, got.pairs)
				assert.Less(t, got.calls, int64(2*(stubPlan.warm+stubPlan.measured)), "it did not run to the end")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			var calls atomic.Int64

			f := flow{
				name: "stub",
				call: func(_ context.Context, s subject) error {
					calls.Add(1)

					if tc.call != nil {
						return tc.call(s)
					}

					return nil
				},
				check: func(s subject, callErr error) error {
					if tc.check != nil {
						return tc.check(s, callErr)
					}

					return callErr
				},
				finish: func() error {
					if tc.finish != nil {
						return tc.finish()
					}

					return nil
				},
			}

			n := tc.users
			if n == 0 {
				n = stubPlan.warm + stubPlan.measured
			}

			rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a reproducible order in a test
			pairs, err := measure(ctx, f, stubUsers(n), &unknownNames{}, rng, stubPlan)

			tc.assert(t, outcome{pairs: pairs, calls: calls.Load()}, err)
		})
	}
}

func TestOutboxExpect(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// delivered are the recipients the sender has delivered before the
		// check; late, if set, is one more delivered after the check begins.
		delivered []string
		late      string
		to        string // the check's argument: "" is an unknown call
		assert    func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name: "a known call's message to the right address passes",
			to:   "a@x", delivered: []string{"a@x"},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name: "a known call's queued message is waited for",
			to:   "a@x", late: "a@x",
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name: "a known call with no message fails once the wait has passed",
			to:   "a@x",
			assert: func(t *testing.T, err error) {
				require.Error(t, err)
				assert.ErrorContains(t, err, "sent no message")
			},
		},
		{
			name: "a message to the wrong address fails",
			to:   "a@x", delivered: []string{"b@x"},
			assert: func(t *testing.T, err error) {
				require.Error(t, err)
				assert.ErrorContains(t, err, `went to "b@x"`)
			},
		},
		{
			name:   "an unknown call with no message passes",
			to:     "",
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name: "a stray message for an unknown call fails",
			to:   "", delivered: []string{"nobody@x"},
			assert: func(t *testing.T, err error) {
				require.Error(t, err)
				assert.ErrorContains(t, err, "have 1, want 0")
			},
		},
		{
			name: "a known call that sent two messages fails",
			to:   "a@x", delivered: []string{"a@x", "a@x"},
			assert: func(t *testing.T, err error) {
				require.Error(t, err)
				assert.ErrorContains(t, err, "have 2, want 1")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			o := &outbox{wait: 100 * time.Millisecond}

			for _, to := range tc.delivered {
				require.NoError(t, o.Send(t.Context(), notify.Message{To: to}))
			}

			if tc.late != "" {
				time.AfterFunc(10*time.Millisecond, func() { _ = o.Send(t.Context(), notify.Message{To: tc.late}) })
			}

			tc.assert(t, o.expect(tc.to))
		})
	}
}
