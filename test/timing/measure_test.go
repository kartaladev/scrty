//go:generate mockgen -destination=lockout_store_mock_test.go -package=timing -typed github.com/kartaladev/scrty/policy/lockout Store

package timing

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/recovery"
)

// These tests need no PostgreSQL and no SCRTY_TIMING: they run the
// measurement loop and the message check on stub flows, so the failure
// handling the measurement relies on cannot rot.

var errStub = errors.New("stub failure")

// stubPlan is small enough to run in milliseconds, and measures the fewest
// pairs classify accepts, so both passes can be classified.
var stubPlan = plan{warm: 3, measured: minPairs}

// stubBase is what every stub call takes on the stub clock.
const stubBase = time.Millisecond

// stubCalls is how many calls a full stub run makes: two passes of
// warm+measured pairs, two calls each.
const stubCalls = 4 * (3 + minPairs)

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
		m     measurement
		calls int64
		// known counts the calls made for each known username.
		known map[string]int
	}

	type testCase struct {
		name  string
		users int // 0 means exactly what stubPlan needs
		ctx   func(ctx context.Context) context.Context
		// call and check are the stub flow's; nil means succeed / accept.
		call   func(s subject) error
		check  func(s subject, callErr error) error
		finish func() error
		// log, if set, is called by the stub call with a logger over the
		// flow's errorLog, as a library component would log.
		log func(l *slog.Logger, s subject)
		// preLog, if set, logs before measure starts, as a prepare step would.
		preLog func(l *slog.Logger)
		// extra is added to stubBase on the stub clock for s's call; nil adds
		// nothing, so every call takes exactly stubBase.
		extra  func(s subject) time.Duration
		assert func(t *testing.T, got outcome, err error)
	}

	cases := []testCase{
		{
			name: "a clean flow returns exactly the measured pairs of each pass",
			assert: func(t *testing.T, got outcome, err error) {
				require.NoError(t, err)
				assert.Len(t, got.m.ab, stubPlan.measured)
				assert.Len(t, got.m.aa, stubPlan.measured)
				assert.EqualValues(t, stubCalls, got.calls, "warm-up calls are made but not counted")
				assert.Len(t, got.known, 3*(stubPlan.warm+stubPlan.measured),
					"one known user per A/B known call and per A/A side")
				for name, n := range got.known {
					assert.Equal(t, 1, n, "known user %q used more than once", name)
				}
			},
		},
		{
			name: "an A/A pass whose sides are equal passes, whatever the A/B gap",
			extra: func(s subject) time.Duration {
				if s.known && s.side == aaNone {
					return 200 * time.Microsecond
				}

				return 0
			},
			assert: func(t *testing.T, got outcome, err error) {
				require.NoError(t, err)
				assert.Len(t, got.m.aa, stubPlan.measured)
				assert.Zero(t, got.m.aaRes.P10Diff)
				assert.False(t, got.m.aaRes.Observable)
				for _, p := range got.m.ab {
					assert.Equal(t, 200*time.Microsecond, p.Known-p.Unknown, "the A/B gap is timed exactly")
				}
			},
		},
		{
			name: "an A/A pass whose side B is 200us slower voids the run (CI below zero)",
			extra: func(s subject) time.Duration {
				if s.side == aaSideB {
					return 200 * time.Microsecond
				}

				return 0
			},
			assert: func(t *testing.T, got outcome, err error) {
				require.ErrorIs(t, err, errAAObservable)
				assert.ErrorContains(t, err, "A/A pass observable")
				assert.ErrorContains(t, err, `flow "stub"`)
				assert.Equal(t, -200*time.Microsecond, got.m.aaRes.CIHigh, "the void reports the A/A result")
			},
		},
		{
			name: "an A/A pass whose side A is 200us slower voids the run (CI above zero)",
			extra: func(s subject) time.Duration {
				if s.side == aaSideA {
					return 200 * time.Microsecond
				}

				return 0
			},
			assert: func(t *testing.T, got outcome, err error) {
				require.ErrorIs(t, err, errAAObservable)
				assert.ErrorContains(t, err, "A/A pass observable")
				assert.ErrorContains(t, err, `flow "stub"`)
				assert.Equal(t, 200*time.Microsecond, got.m.aaRes.CILow)
			},
		},
		{
			name: "an A/A gap under a tenth of the A/B gap passes even though its CI excludes zero",
			extra: func(s subject) time.Duration {
				switch {
				case s.known && s.side == aaNone:
					return 900 * time.Microsecond
				case s.side == aaSideA:
					return 18 * time.Microsecond
				}

				return 0
			},
			assert: func(t *testing.T, got outcome, err error) {
				require.NoError(t, err)
				assert.Equal(t, 18*time.Microsecond, got.m.aaRes.CILow, "the A/A CI still excludes zero")
				assert.Equal(t, 18*time.Microsecond, got.m.aaRes.P10Diff)
			},
		},
		{
			name: "an A/A gap of a fifth of the A/B gap voids the run, stating both figures and the bar",
			extra: func(s subject) time.Duration {
				switch {
				case s.known && s.side == aaNone:
					return 900 * time.Microsecond
				case s.side == aaSideA:
					return 180 * time.Microsecond
				}

				return 0
			},
			assert: func(t *testing.T, _ outcome, err error) {
				require.ErrorIs(t, err, errAAObservable)
				assert.ErrorContains(t, err, "180")
				assert.ErrorContains(t, err, "900")
				assert.ErrorContains(t, err, "the bar 90µs", "the bar, a tenth of the A/B gap")
			},
		},
		{
			name: "an A/A gap exactly at the bar voids the run",
			extra: func(s subject) time.Duration {
				switch {
				case s.known && s.side == aaNone:
					return 900 * time.Microsecond
				case s.side == aaSideA:
					return 90 * time.Microsecond
				}

				return 0
			},
			assert: func(t *testing.T, _ outcome, err error) {
				require.ErrorIs(t, err, errAAObservable)
			},
		},
		{
			name: "an A/A gap just under the bar passes",
			extra: func(s subject) time.Duration {
				switch {
				case s.known && s.side == aaNone:
					return 900 * time.Microsecond
				case s.side == aaSideA:
					return 89 * time.Microsecond
				}

				return 0
			},
			assert: func(t *testing.T, _ outcome, err error) {
				require.NoError(t, err)
			},
		},
		{
			name: "an A/A gap in the opposite direction voids a run whose known side is faster",
			extra: func(s subject) time.Duration {
				switch {
				case s.known && s.side == aaNone:
					return -900 * time.Microsecond
				case s.side == aaSideA:
					return -180 * time.Microsecond
				}

				return 0
			},
			assert: func(t *testing.T, _ outcome, err error) {
				require.ErrorIs(t, err, errAAObservable)
				assert.ErrorContains(t, err, "the bar 90µs", "the A/B gap of -900µs was honoured, so the bar is not zero")
			},
		},
		{
			name: "an A/A gap that excludes zero voids the run when the A/B gap is zero",
			extra: func(s subject) time.Duration {
				if s.side == aaSideA {
					return 5 * time.Microsecond
				}

				return 0
			},
			assert: func(t *testing.T, _ outcome, err error) {
				require.ErrorIs(t, err, errAAObservable)
			},
		},
		{
			name: "an Error record from the library fails the run, naming flow, class and message only",
			log: func(l *slog.Logger, s subject) {
				if !s.known {
					l.Error("the store could not be read", "detail", "a secret detail")
				}
			},
			assert: func(t *testing.T, got outcome, err error) {
				require.Error(t, err)
				assert.Nil(t, got.m.ab, "no erroring call is recorded as a sample")
				assert.ErrorContains(t, err, `flow "stub"`)
				assert.ErrorContains(t, err, "unknown call")
				assert.ErrorContains(t, err, "Error-level")
				assert.ErrorContains(t, err, "the store could not be read")
				assert.NotContains(t, err.Error(), "a secret detail", "attributes are never reported")
			},
		},
		{
			name: "an allowlisted Warn record fails at its own call, not the next one",
			log: func() func(l *slog.Logger, s subject) {
				var n atomic.Int64

				return func(l *slog.Logger, _ subject) {
					switch n.Add(1) {
					case 3:
						l.Warn("ratelimit: a failed attempt was not counted", "reason", "limiter-unavailable")
					case 4:
						l.Error("the store could not be read")
					}
				}
			}(),
			assert: func(t *testing.T, got outcome, err error) {
				require.Error(t, err)
				assert.EqualValues(t, 3, got.calls, "the Warn on call 3 ends the run there, before call 4's Error")
				assert.ErrorContains(t, err, "dependency-failure Warn")
				assert.ErrorContains(t, err, "ratelimit: a failed attempt was not counted")
				assert.ErrorContains(t, err, "may belong to the previous call")
				assert.NotContains(t, err.Error(), "the store could not be read")
			},
		},
		{
			name: "a kept record carries only the type-only diagnostics, never another attribute",
			log: func(l *slog.Logger, s subject) {
				if !s.known {
					l.Warn("ratelimit: refusing an attempt because the limiter could not be consulted",
						"flow", "stub-flow", "reason", "limiter-unavailable", "error_type", "*pgconn.PgError",
						"cancelled", true, "namespace", "ns", "subject", "alice@example.com", "source", "10.0.0.1")
				}
			},
			assert: func(t *testing.T, _ outcome, err error) {
				require.Error(t, err)

				for _, kept := range []string{"flow=stub-flow", "reason=limiter-unavailable",
					"error_type=*pgconn.PgError", "cancelled=true", "namespace=ns"} {
					assert.ErrorContains(t, err, kept)
				}

				assert.NotContains(t, err.Error(), "alice@example.com", "an attribute outside the list is never reported")
				assert.NotContains(t, err.Error(), "10.0.0.1")
			},
		},
		{
			name: "a Warn record outside the allowlist is not a failure",
			log: func(l *slog.Logger, _ subject) {
				l.Warn("ratelimit: refusing an attempt from a source over its limit", "reason", "throttled")
			},
			assert: func(t *testing.T, _ outcome, err error) {
				require.NoError(t, err)
			},
		},
		{
			name: "an Error record in the A/A pass fails the run",
			log: func(l *slog.Logger, s subject) {
				if s.side == aaSideB {
					l.Error("the store could not be written")
				}
			},
			assert: func(t *testing.T, got outcome, err error) {
				require.Error(t, err)
				assert.ErrorContains(t, err, "A/A side B")
				assert.ErrorContains(t, err, "the store could not be written")
				assert.Nil(t, got.m.aa, "no erroring call is recorded as a sample")
			},
		},
		{
			name:   "an Error record before the first call fails the run",
			preLog: func(l *slog.Logger) { l.Error("prepare: the store could not be written") },
			assert: func(t *testing.T, got outcome, err error) {
				require.Error(t, err)
				assert.ErrorContains(t, err, `flow "stub"`)
				assert.ErrorContains(t, err, "before the first call")
				assert.ErrorContains(t, err, "prepare: the store could not be written")
				assert.Zero(t, got.calls)
			},
		},
		{
			name: "Warn and Debug records do not fail the run",
			log: func(l *slog.Logger, _ subject) {
				l.Warn("a warning")
				l.Debug("a debug note")
			},
			assert: func(t *testing.T, got outcome, err error) {
				require.NoError(t, err)
				assert.Len(t, got.m.ab, stubPlan.measured)
				assert.Len(t, got.m.aa, stubPlan.measured)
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
				assert.Nil(t, got.m.ab, "no failed call is recorded as a sample")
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
				assert.Nil(t, got.m.ab)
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
				assert.Nil(t, got.m.ab)
			},
		},
		{
			name:   "a failing end-of-flow check fails the run",
			finish: func() error { return errStub },
			assert: func(t *testing.T, got outcome, err error) {
				require.ErrorIs(t, err, errStub)
				assert.ErrorContains(t, err, `flow "stub"`)
				assert.Nil(t, got.m.ab)
			},
		},
		{
			name:  "too few known users fails before any call",
			users: 3*(stubPlan.warm+stubPlan.measured) - 1,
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
				assert.Nil(t, got.m.ab)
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
				assert.Nil(t, got.m.ab)
				assert.Less(t, got.calls, int64(stubCalls), "it did not run to the end")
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

			var (
				calls atomic.Int64
				clk   atomic.Int64 // the stub clock, in nanoseconds
				mu    sync.Mutex
				known = map[string]int{}
			)

			errs := &errorLog{}
			logger := slog.New(errs)

			if tc.preLog != nil {
				tc.preLog(logger)
			}

			p := stubPlan
			p.now = func() time.Time { return time.Unix(0, clk.Load()) }

			f := flow{
				name: "stub",
				errs: errs,
				call: func(_ context.Context, s subject) error {
					calls.Add(1)

					if tc.log != nil {
						tc.log(logger, s)
					}

					d := stubBase
					if tc.extra != nil {
						d += tc.extra(s)
					}
					clk.Add(int64(d))

					if s.known {
						mu.Lock()
						known[s.name]++
						mu.Unlock()
					}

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
				n = 3 * (stubPlan.warm + stubPlan.measured)
			}

			rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a reproducible order in a test
			m, err := measure(ctx, f, stubUsers(n), &unknownNames{}, rng, p)

			tc.assert(t, outcome{m: m, calls: calls.Load(), known: known}, err)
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

func TestRecoveryRecoverCheck(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		callErr error
		assert  func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name:    "a wrong code that Recover accepts is named as such",
			callErr: nil,
			assert: func(t *testing.T, err error) {
				require.EqualError(t, err, "Recover accepted a wrong code")
			},
		},
		{
			name:    "an error other than a refusal is reported with its cause",
			callErr: errStub,
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, errStub)
				assert.ErrorContains(t, err, "want a refusal")
			},
		},
		{
			name:    "a malformed request is not the refusal the flow measures",
			callErr: fmt.Errorf("%w: %w", recovery.ErrRefused, recovery.ErrMalformed),
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, recovery.ErrMalformed)
				assert.ErrorContains(t, err, "want a refusal")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := &env{box: &outbox{}, userCounts: &counts{}, codeCounts: &counts{}}

			f, err := e.recoveryRecover(t.Context())
			require.NoError(t, err)

			tc.assert(t, f.check(subject{known: true, name: "known0"}, tc.callErr))
		})
	}
}

func TestPasswordLoginCheck(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		known  bool
		keys   int64 // attempt keys the store accepted during the call
		assert func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			// The account's key was not recorded: the subject did not resolve,
			// or the store refused the record. Either way it is not a sample of
			// the known class.
			name:  "a known subject that recorded one key fails",
			known: true, keys: 1,
			assert: func(t *testing.T, err error) {
				require.Error(t, err)
				assert.ErrorContains(t, err, "attempt keys recorded 1, want 2")
			},
		},
		{
			name:  "a known subject that recorded two keys passes",
			known: true, keys: 2,
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name:  "an unknown subject that recorded one key passes",
			known: false, keys: 1,
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name:  "an unknown subject that recorded two keys fails",
			known: false, keys: 2,
			assert: func(t *testing.T, err error) {
				require.Error(t, err)
				assert.ErrorContains(t, err, "attempt keys recorded 2, want 1")
			},
		},
		{
			name:  "a known subject whose store refused every key fails",
			known: true, keys: 0,
			assert: func(t *testing.T, err error) {
				require.Error(t, err)
				assert.ErrorContains(t, err, "attempt keys recorded 0, want 2")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := &env{loginEvents: &eventLog{}}
			e.loginEvents.sink(t.Context(), event.Event{Name: event.AuthnLoginFail})
			e.loginKeys.Store(tc.keys)

			f := e.passwordLogin(&sources{})

			tc.assert(t, f.check(subject{known: tc.known, name: "someone" + userDomain}, nil))
		})
	}
}

func TestCountingAttempts(t *testing.T) {
	t.Parallel()

	at := time.Unix(1_700_000_000, 0)

	type testCase struct {
		name   string
		expect func(m *MockStoreMockRecorder)
		call   func(ctx context.Context, a countingAttempts) error
		assert func(t *testing.T, keys int64, err error)
	}

	cases := []testCase{
		{
			name:   "an accepted single record counts one key",
			expect: func(m *MockStoreMockRecorder) { m.RecordFailure(gomock.Any(), "k", at).Return(nil) },
			call:   func(ctx context.Context, a countingAttempts) error { return a.RecordFailure(ctx, "k", at) },
			assert: func(t *testing.T, keys int64, err error) {
				require.NoError(t, err)
				assert.EqualValues(t, 1, keys)
			},
		},
		{
			name:   "a refused single record counts nothing and returns the store's error",
			expect: func(m *MockStoreMockRecorder) { m.RecordFailure(gomock.Any(), "k", at).Return(errStub) },
			call:   func(ctx context.Context, a countingAttempts) error { return a.RecordFailure(ctx, "k", at) },
			assert: func(t *testing.T, keys int64, err error) {
				require.ErrorIs(t, err, errStub)
				assert.Zero(t, keys)
			},
		},
		{
			name:   "an accepted pair of different keys counts two",
			expect: func(m *MockStoreMockRecorder) { m.RecordFailures(gomock.Any(), "acct", "typed", at).Return(nil) },
			call:   func(ctx context.Context, a countingAttempts) error { return a.RecordFailures(ctx, "acct", "typed", at) },
			assert: func(t *testing.T, keys int64, err error) {
				require.NoError(t, err)
				assert.EqualValues(t, 2, keys)
			},
		},
		{
			name:   "an accepted pair of the same key counts one",
			expect: func(m *MockStoreMockRecorder) { m.RecordFailures(gomock.Any(), "k", "k", at).Return(nil) },
			call:   func(ctx context.Context, a countingAttempts) error { return a.RecordFailures(ctx, "k", "k", at) },
			assert: func(t *testing.T, keys int64, err error) {
				require.NoError(t, err)
				assert.EqualValues(t, 1, keys)
			},
		},
		{
			name:   "a refused pair counts nothing and returns the store's error",
			expect: func(m *MockStoreMockRecorder) { m.RecordFailures(gomock.Any(), "acct", "typed", at).Return(errStub) },
			call:   func(ctx context.Context, a countingAttempts) error { return a.RecordFailures(ctx, "acct", "typed", at) },
			assert: func(t *testing.T, keys int64, err error) {
				require.ErrorIs(t, err, errStub)
				assert.Zero(t, keys)
			},
		},
		{
			// The judged key was written and the typed one dropped: the call
			// did not record what a clean known login records, so it is not
			// counted as one, and the login check fails the flow.
			name: "a pair whose typed record was dropped counts nothing",
			expect: func(m *MockStoreMockRecorder) {
				m.RecordFailures(gomock.Any(), "acct", "typed", at).Return(lockout.ErrTypedRecordNotStored)
			},
			call: func(ctx context.Context, a countingAttempts) error { return a.RecordFailures(ctx, "acct", "typed", at) },
			assert: func(t *testing.T, keys int64, err error) {
				require.ErrorIs(t, err, lockout.ErrTypedRecordNotStored)
				assert.Zero(t, keys)
			},
		},
		{
			// A login charges its failure before the password check: an
			// admitted charge of two keys is what a known login records.
			name: "an admitted charge of different keys counts two",
			expect: func(m *MockStoreMockRecorder) {
				m.ChargeFailures(gomock.Any(), "acct", "typed", at, gomock.Any()).Return(lockout.NewCharge("r"), nil)
			},
			call: chargeCall("acct", "typed", at),
			assert: func(t *testing.T, keys int64, err error) {
				require.NoError(t, err)
				assert.EqualValues(t, 2, keys)
			},
		},
		{
			name: "an admitted charge of the same key counts one",
			expect: func(m *MockStoreMockRecorder) {
				m.ChargeFailures(gomock.Any(), "k", "k", at, gomock.Any()).Return(lockout.NewCharge("r"), nil)
			},
			call: chargeCall("k", "k", at),
			assert: func(t *testing.T, keys int64, err error) {
				require.NoError(t, err)
				assert.EqualValues(t, 1, keys)
			},
		},
		{
			name: "a charge not admitted counts nothing",
			expect: func(m *MockStoreMockRecorder) {
				m.ChargeFailures(gomock.Any(), "acct", "typed", at, gomock.Any()).Return(lockout.Charge{}, nil)
			},
			call: chargeCall("acct", "typed", at),
			assert: func(t *testing.T, keys int64, err error) {
				require.NoError(t, err)
				assert.Zero(t, keys)
			},
		},
		{
			name: "a charge whose typed record was dropped counts nothing",
			expect: func(m *MockStoreMockRecorder) {
				m.ChargeFailures(gomock.Any(), "acct", "typed", at, gomock.Any()).
					Return(lockout.NewCharge("r"), lockout.ErrTypedRecordNotStored)
			},
			call: chargeCall("acct", "typed", at),
			assert: func(t *testing.T, keys int64, err error) {
				require.ErrorIs(t, err, lockout.ErrTypedRecordNotStored)
				assert.Zero(t, keys)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := NewMockStore(gomock.NewController(t))
			tc.expect(store.EXPECT())

			var keys atomic.Int64

			err := tc.call(t.Context(), countingAttempts{Store: store, keys: &keys})
			tc.assert(t, keys.Load(), err)
		})
	}
}

// chargeCall is a TestCountingAttempts call that charges key and typed at at.
func chargeCall(key, typed string, at time.Time) func(ctx context.Context, a countingAttempts) error {
	return func(ctx context.Context, a countingAttempts) error {
		_, err := a.ChargeFailures(ctx, key, typed, at, lockout.ChargeRule{})

		return err
	}
}
