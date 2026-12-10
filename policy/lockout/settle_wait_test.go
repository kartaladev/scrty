package lockout_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// settleRun is what a row of TestPolicy_ChargeWaitsForUnsettledCharges saw.
type settleRun struct {
	outcomes []chargeOutcome
	// elapsed is how long the last charge (the one that may wait) took.
	elapsed time.Duration
	// count is adaKey's window count once everything settled.
	count int
}

// TestPolicy_ChargeWaitsForUnsettledCharges pins WithChargeSettleWait: a
// charge refused while this process holds unsettled charges for the
// identifier waits for one of them to settle and charges again. Charges that
// settle by refunding, as correct passwords do, let every waiting login in;
// charges that settle with Fail, as wrong guesses do, keep the retry refused,
// so one guess per lapse still holds. The wait is bounded by the option and
// by the caller's context, and zero turns it off.
func TestPolicy_ChargeWaitsForUnsettledCharges(t *testing.T) {
	t.Parallel()

	// held takes five admitted charges for adaKey, reaching the threshold,
	// and returns them unsettled.
	held := func(t *testing.T, p *lockout.Policy) []lockout.Charge {
		t.Helper()

		charges := make([]lockout.Charge, 5)
		for i := range charges {
			c, err := p.Charge(t.Context(), adaKey, adaKey)
			require.NoError(t, err)
			require.True(t, c.Admitted, "charge %d", i+1)
			charges[i] = c
		}

		return charges
	}

	// lateCharge charges once more on ctx after the five held charges, and
	// settles the held ones with settle after delay, when settle is set.
	lateCharge := func(
		t *testing.T, ctx context.Context, p *lockout.Policy,
		settle func(context.Context, lockout.Charge) error, delay time.Duration,
	) settleRun {
		t.Helper()

		charges := held(t, p)

		if settle != nil {
			go func() {
				time.Sleep(delay)
				for _, c := range charges {
					assert.NoError(t, settle(context.WithoutCancel(ctx), c))
				}
			}()
		}

		start := time.Now()
		c, err := p.Charge(ctx, adaKey, adaKey)
		run := settleRun{outcomes: []chargeOutcome{{charge: c, err: err}}, elapsed: time.Since(start)}

		if settle == nil {
			for _, held := range charges {
				require.NoError(t, p.Refund(context.WithoutCancel(ctx), held))
			}
		}

		return run
	}

	type testCase struct {
		name string
		opts []lockout.Option
		run  func(t *testing.T, p *lockout.Policy) settleRun
		// assert sees the run, with the window count read once every charge
		// the run left admitted is accounted for.
		assert func(t *testing.T, run settleRun)
	}

	cases := []testCase{
		{
			name: "8 concurrent charges each refunded on settle are all admitted",
			run: func(t *testing.T, p *lockout.Policy) settleRun {
				var (
					mu  sync.Mutex
					run settleRun
					wg  sync.WaitGroup
				)
				for range 8 {
					wg.Go(func() {
						c, err := p.Charge(t.Context(), adaKey, adaKey)
						if c.Admitted {
							time.Sleep(20 * time.Millisecond)
							assert.NoError(t, p.Refund(t.Context(), c))
						}

						mu.Lock()
						defer mu.Unlock()
						run.outcomes = append(run.outcomes, chargeOutcome{charge: c, err: err})
					})
				}
				wg.Wait()

				return run
			},
			assert: func(t *testing.T, run settleRun) {
				require.Len(t, run.outcomes, 8)
				for i, o := range run.outcomes {
					assert.NoError(t, o.err, "charge %d", i+1)
					assert.True(t, o.charge.Admitted, "charge %d was admitted once the others settled", i+1)
				}
				assert.Zero(t, run.count, "every charge was given back")
			},
		},
		{
			name: "charges settled with Fail keep the retry refused",
			run: func(t *testing.T, p *lockout.Policy) settleRun {
				return lateCharge(t, t.Context(), p, p.Fail, 20*time.Millisecond)
			},
			assert: func(t *testing.T, run settleRun) {
				o := run.outcomes[0]
				require.ErrorIs(t, o.err, lockout.ErrAccountLocked)
				assert.False(t, o.charge.Admitted)
				assert.GreaterOrEqual(t, run.elapsed, 20*time.Millisecond, "it waited for the settlement")
				assert.Equal(t, 5, run.count, "only the five guesses count")
			},
		},
		{
			name: "a wait that reaches its bound is refused",
			opts: []lockout.Option{lockout.WithChargeSettleWait(50 * time.Millisecond)},
			run: func(t *testing.T, p *lockout.Policy) settleRun {
				return lateCharge(t, t.Context(), p, nil, 0)
			},
			assert: func(t *testing.T, run settleRun) {
				o := run.outcomes[0]
				require.ErrorIs(t, o.err, lockout.ErrAccountLocked)
				assert.GreaterOrEqual(t, run.elapsed, 50*time.Millisecond, "it waited out its bound")
				assert.Less(t, run.elapsed, 2*time.Second, "and no longer")
				assert.Zero(t, run.count, "the held charges were refunded afterwards, and the late one charged nothing")
			},
		},
		{
			name: "a caller that leaves while waiting gets its context's error and charges nothing",
			run: func(t *testing.T, p *lockout.Policy) settleRun {
				ctx, cancel := context.WithCancel(t.Context())
				time.AfterFunc(20*time.Millisecond, cancel)

				return lateCharge(t, ctx, p, nil, 0)
			},
			assert: func(t *testing.T, run settleRun) {
				o := run.outcomes[0]
				require.ErrorIs(t, o.err, context.Canceled)
				assert.NotErrorIs(t, o.err, lockout.ErrAccountLocked)
				assert.False(t, o.charge.Admitted)
				assert.Less(t, run.elapsed, time.Second, "it left with its caller")
				assert.Zero(t, run.count)
			},
		},
		{
			name: "zero turns the wait off",
			opts: []lockout.Option{lockout.WithChargeSettleWait(0)},
			run: func(t *testing.T, p *lockout.Policy) settleRun {
				return lateCharge(t, t.Context(), p, nil, 0)
			},
			assert: func(t *testing.T, run settleRun) {
				require.ErrorIs(t, run.outcomes[0].err, lockout.ErrAccountLocked)
				assert.Less(t, run.elapsed, 500*time.Millisecond, "refused at once")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := must.Must(lockout.NewMemoryAttemptStore())
			p := must.Must(lockout.New(append([]lockout.Option{lockout.WithAttemptStore(store)}, tc.opts...)...))

			run := tc.run(t, p)

			n, err := store.FailureCount(t.Context(), adaKey.String(), time.Now().Add(-time.Hour))
			require.NoError(t, err)
			run.count = n

			tc.assert(t, run)
		})
	}
}

// TestWithChargeSettleWait_RefusesANegativeWait pins that a negative settle
// wait is a configuration error at New.
func TestWithChargeSettleWait_RefusesANegativeWait(t *testing.T) {
	t.Parallel()

	_, err := lockout.New(lockout.WithChargeSettleWait(-time.Second))
	require.ErrorIs(t, err, policy.ErrConfig)
}

// TestPolicy_EvaluateWaitsForUnsettledCharges pins that the pre-authentication
// judgement waits out a window lock held up by this process's own unsettled
// charges, as Charge does: refunded charges let the evaluation allow, failed
// ones keep it denied, and zero turns the wait off.
func TestPolicy_EvaluateWaitsForUnsettledCharges(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []lockout.Option
		settle func(p *lockout.Policy) func(context.Context, lockout.Charge) error
		assert func(t *testing.T, d policy.Decision, elapsed time.Duration)
	}

	cases := []testCase{
		{
			name:   "refunded charges let the evaluation allow",
			settle: func(p *lockout.Policy) func(context.Context, lockout.Charge) error { return p.Refund },
			assert: func(t *testing.T, d policy.Decision, elapsed time.Duration) {
				assert.Equal(t, policy.Allow, d.Outcome, "%v", d.Reason)
				assert.GreaterOrEqual(t, elapsed, 20*time.Millisecond, "it waited for the settlement")
			},
		},
		{
			name:   "failed charges keep it denied",
			settle: func(p *lockout.Policy) func(context.Context, lockout.Charge) error { return p.Fail },
			assert: func(t *testing.T, d policy.Decision, _ time.Duration) {
				require.Equal(t, policy.Deny, d.Outcome)
				assert.ErrorIs(t, d.Reason, lockout.ErrAccountLocked)
			},
		},
		{
			name:   "zero turns the wait off",
			opts:   []lockout.Option{lockout.WithChargeSettleWait(0)},
			settle: func(p *lockout.Policy) func(context.Context, lockout.Charge) error { return p.Refund },
			assert: func(t *testing.T, d policy.Decision, elapsed time.Duration) {
				require.Equal(t, policy.Deny, d.Outcome)
				assert.Less(t, elapsed, 20*time.Millisecond, "denied at once")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := must.Must(lockout.New(append([]lockout.Option{
				lockout.WithAttemptStore(must.Must(lockout.NewMemoryAttemptStore())),
			}, tc.opts...)...))

			charges := make([]lockout.Charge, 5)
			for i := range charges {
				c, err := p.Charge(t.Context(), adaKey, adaKey)
				require.NoError(t, err)
				charges[i] = c
			}

			settle := tc.settle(p)
			done := make(chan struct{})
			time.AfterFunc(20*time.Millisecond, func() {
				defer close(done)
				for _, c := range charges {
					assert.NoError(t, settle(context.WithoutCancel(t.Context()), c))
				}
			})

			start := time.Now()
			d := p.Evaluate(t.Context(), &policy.Input{Username: "ada"})
			elapsed := time.Since(start)
			<-done

			tc.assert(t, d, elapsed)
		})
	}
}
