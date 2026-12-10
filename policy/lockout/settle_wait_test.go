package lockout_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// parkedSignal returns an option that reports, through the channel, the first
// time a Charge or Evaluate of the policy parks to wait for a settlement. The
// tests settle only once it has fired, so no row depends on how fast the
// waiter reaches its wait.
func parkedSignal() (lockout.Option, <-chan struct{}) {
	parked := make(chan struct{})

	var once sync.Once

	return lockout.WithSettleParkedForTest(func(string) { once.Do(func() { close(parked) }) }), parked
}

// heldCharges takes five admitted charges for adaKey, reaching the threshold,
// and returns them unsettled.
func heldCharges(ctx context.Context, t *testing.T, p *lockout.Policy) []lockout.Charge {
	t.Helper()

	charges := make([]lockout.Charge, 5)
	for i := range charges {
		c, err := p.Charge(ctx, adaKey, adaKey)
		require.NoError(t, err)
		require.True(t, c.Admitted, "charge %d", i+1)
		charges[i] = c
	}

	return charges
}

// settleRun is what a row of TestPolicy_ChargeWaitsForUnsettledCharges saw.
type settleRun struct {
	outcomes []chargeOutcome
	// parked is whether the last charge (the one that may wait) parked to
	// wait for a settlement.
	parked bool
	// elapsed is how long the last charge took.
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
//
// Every row settles on a signal sent once the late charge is parked, never
// after a sleep, so a slow or preempted test cannot change its outcome.
func TestPolicy_ChargeWaitsForUnsettledCharges(t *testing.T) {
	t.Parallel()

	// lateCharge takes five held charges, then charges once more on ctx.
	// Once that charge parks, it settles the held charges with settle when
	// settle is set, and calls cancel when cancel is set. Held charges left
	// unsettled are refunded after the late charge returns.
	lateCharge := func(
		t *testing.T, ctx context.Context, p *lockout.Policy, parked <-chan struct{},
		settle func(context.Context, lockout.Charge) error, cancel context.CancelFunc,
	) settleRun {
		t.Helper()

		charges := heldCharges(ctx, t, p)

		result := make(chan chargeOutcome, 1)
		start := time.Now()

		go func() {
			c, err := p.Charge(ctx, adaKey, adaKey)
			result <- chargeOutcome{charge: c, err: err}
		}()

		var (
			run     settleRun
			settled bool
			o       chargeOutcome
		)

		select {
		case <-parked:
			run.parked = true

			if settle != nil {
				for _, c := range charges {
					assert.NoError(t, settle(context.WithoutCancel(ctx), c))
				}

				settled = true
			}

			if cancel != nil {
				cancel()
			}

			o = <-result
		case o = <-result:
		}

		run.elapsed = time.Since(start)
		run.outcomes = []chargeOutcome{o}

		if !settled {
			for _, held := range charges {
				require.NoError(t, p.Refund(context.WithoutCancel(ctx), held))
			}
		}

		return run
	}

	type testCase struct {
		name string
		opts []lockout.Option
		run  func(t *testing.T, p *lockout.Policy, parked <-chan struct{}) settleRun
		// assert sees the run, with the window count read once every charge
		// the run left admitted is accounted for.
		assert func(t *testing.T, run settleRun)
	}

	cases := []testCase{
		{
			name: "8 concurrent charges each refunded on settle are all admitted",
			run: func(t *testing.T, p *lockout.Policy, _ <-chan struct{}) settleRun {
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
			run: func(t *testing.T, p *lockout.Policy, parked <-chan struct{}) settleRun {
				return lateCharge(t, t.Context(), p, parked, p.Fail, nil)
			},
			assert: func(t *testing.T, run settleRun) {
				o := run.outcomes[0]
				require.ErrorIs(t, o.err, lockout.ErrAccountLocked)
				assert.False(t, o.charge.Admitted)
				assert.True(t, run.parked, "it waited for the settlement")
				assert.Equal(t, 5, run.count, "only the five guesses count")
			},
		},
		{
			name: "charges refunded once the late charge waits let it in",
			run: func(t *testing.T, p *lockout.Policy, parked <-chan struct{}) settleRun {
				run := lateCharge(t, t.Context(), p, parked, p.Refund, nil)
				if c := run.outcomes[0].charge; c.Admitted {
					require.NoError(t, p.Refund(t.Context(), c))
				}

				return run
			},
			assert: func(t *testing.T, run settleRun) {
				o := run.outcomes[0]
				require.NoError(t, o.err)
				assert.True(t, o.charge.Admitted)
				assert.True(t, run.parked, "it waited for the settlement")
				assert.Zero(t, run.count)
			},
		},
		{
			name: "a wait that reaches its bound is refused",
			opts: []lockout.Option{lockout.WithChargeSettleWait(50 * time.Millisecond)},
			run: func(t *testing.T, p *lockout.Policy, parked <-chan struct{}) settleRun {
				return lateCharge(t, t.Context(), p, parked, nil, nil)
			},
			assert: func(t *testing.T, run settleRun) {
				o := run.outcomes[0]
				require.ErrorIs(t, o.err, lockout.ErrAccountLocked)
				assert.True(t, run.parked, "it waited")
				// The bound's timer starts after the charge does, so it can
				// never fire early, whatever the scheduler does.
				assert.GreaterOrEqual(t, run.elapsed, 50*time.Millisecond, "it waited out its bound")
				assert.Zero(t, run.count, "the held charges were refunded afterwards, and the late one charged nothing")
			},
		},
		{
			name: "a caller that leaves while waiting gets its context's error and charges nothing",
			run: func(t *testing.T, p *lockout.Policy, parked <-chan struct{}) settleRun {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				return lateCharge(t, ctx, p, parked, nil, cancel)
			},
			assert: func(t *testing.T, run settleRun) {
				o := run.outcomes[0]
				require.ErrorIs(t, o.err, context.Canceled)
				assert.NotErrorIs(t, o.err, lockout.ErrAccountLocked)
				assert.False(t, o.charge.Admitted)
				assert.True(t, run.parked, "it was waiting when its caller left")
				assert.Zero(t, run.count)
			},
		},
		{
			name: "zero turns the wait off",
			opts: []lockout.Option{lockout.WithChargeSettleWait(0)},
			run: func(t *testing.T, p *lockout.Policy, parked <-chan struct{}) settleRun {
				return lateCharge(t, t.Context(), p, parked, p.Refund, nil)
			},
			assert: func(t *testing.T, run settleRun) {
				require.ErrorIs(t, run.outcomes[0].err, lockout.ErrAccountLocked)
				assert.False(t, run.parked, "refused without waiting")
				assert.Zero(t, run.count)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parkedOpt, parked := parkedSignal()
			store := must.Must(lockout.NewMemoryAttemptStore())
			p := must.Must(lockout.New(append([]lockout.Option{lockout.WithAttemptStore(store), parkedOpt}, tc.opts...)...))

			run := tc.run(t, p, parked)

			n, err := store.FailureCount(t.Context(), adaStored, time.Now().Add(-time.Hour))
			require.NoError(t, err)
			run.count = n

			tc.assert(t, run)
			assert.Zero(t, p.SettleEntriesForTest(), "every settle-wait entry was released")
		})
	}
}

// chargeBarrierStore is an in-memory store that stops the one ChargeFailures call
// that takes its arm twice: once before the store runs, and once after it has
// answered and before the answer reaches the policy. Each stop closes the
// matching entered channel and waits for the matching release.
type chargeBarrierStore struct {
	*lockout.MemoryAttemptStore

	armed   atomic.Bool
	entered [2]chan struct{}
	release [2]chan struct{}
}

func newChargeBarrierStore() *chargeBarrierStore {
	s := &chargeBarrierStore{MemoryAttemptStore: must.Must(lockout.NewMemoryAttemptStore())}
	for i := range 2 {
		s.entered[i] = make(chan struct{})
		s.release[i] = make(chan struct{})
	}

	return s
}

func (s *chargeBarrierStore) stop(ctx context.Context, i int) error {
	close(s.entered[i])

	select {
	case <-s.release[i]:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *chargeBarrierStore) ChargeFailures(
	ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
) (lockout.Charge, error) {
	if !s.armed.CompareAndSwap(true, false) {
		return s.MemoryAttemptStore.ChargeFailures(ctx, key, typed, at, rule)
	}

	if err := s.stop(ctx, 0); err != nil {
		return lockout.Charge{}, err
	}

	c, err := s.MemoryAttemptStore.ChargeFailures(ctx, key, typed, at, rule)

	if stopErr := s.stop(ctx, 1); stopErr != nil {
		return lockout.Charge{}, stopErr
	}

	return c, err
}

// TestPolicy_ChargeSeesASettlementThatEmptiesItsIdentifier pins that a charge
// in progress keeps its identifier's settle-wait entry, so a settlement that
// lands during its store call is seen even when it leaves nothing pending.
//
// Charge B starts while the identifier has no entry and stops inside its
// store call. Five charges are admitted, then B's call runs and is refused at
// the threshold. B stops again before it decides whether to wait, while all
// five are refunded, which leaves nothing pending. Were the entry dropped with
// the last refund, B would find no entry, read "nothing pending", and be
// refused for charges already given back. It must instead see the
// settlements and charge again, admitted. Every entry is released afterwards.
func TestPolicy_ChargeSeesASettlementThatEmptiesItsIdentifier(t *testing.T) {
	t.Parallel()

	store := newChargeBarrierStore()
	p := must.Must(lockout.New(lockout.WithAttemptStore(store)))

	require.Zero(t, p.SettleEntriesForTest(), "the identifier starts with no entry")

	store.armed.Store(true)

	result := make(chan chargeOutcome, 1)

	go func() {
		c, err := p.Charge(t.Context(), adaKey, adaKey)
		result <- chargeOutcome{charge: c, err: err}
	}()

	<-store.entered[0]

	charges := heldCharges(t.Context(), t, p)

	close(store.release[0])
	<-store.entered[1]

	for _, c := range charges {
		require.NoError(t, p.Refund(t.Context(), c))
	}

	close(store.release[1])

	o := <-result
	require.NoError(t, o.err)
	assert.True(t, o.charge.Admitted, "the charge saw the refunds and was admitted on its retry")

	if o.charge.Admitted {
		require.NoError(t, p.Refund(t.Context(), o.charge))
	}

	assert.Zero(t, p.SettleEntriesForTest(), "the entry is released once nothing pends on or watches it")
}

// streamStore is an in-memory store that refuses every charge of the typed
// identifier refused, and, while its stream runs, settles one other charge of
// the same identifier before each refusal: it charges it through the policy
// and refunds it. The refused caller therefore always finds a settlement since
// it last looked, the stream of settlements that must not carry it past its
// bound. Each settlement is counted, and onSettle, when set, sees the count.
type streamStore struct {
	*lockout.MemoryAttemptStore

	p        *lockout.Policy
	refused  string
	stopped  chan struct{}
	settles  atomic.Int64
	onSettle func(n int64)
}

func (s *streamStore) ChargeFailures(
	ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
) (lockout.Charge, error) {
	if typed != s.refused {
		return s.MemoryAttemptStore.ChargeFailures(ctx, key, typed, at, rule)
	}

	select {
	case <-s.stopped:
	default:
		// The settlement runs detached, so a refused caller that has left
		// still gets its stream.
		c, err := s.p.Charge(context.WithoutCancel(ctx), adaKey, adaKey)
		if err != nil {
			return lockout.Charge{}, err
		}

		if err := s.p.Refund(context.WithoutCancel(ctx), c); err != nil {
			return lockout.Charge{}, err
		}

		n := s.settles.Add(1)
		if s.onSettle != nil {
			s.onSettle(n)
		}
	}

	return lockout.Charge{}, nil
}

// TestPolicy_ChargeSettleWaitIsAHardBound pins that WithChargeSettleWait bounds
// the whole wait, retries included: a caller refused again and again while a
// stream of settlements keeps arriving is refused once its bound passes, and
// returns its context's error once its caller leaves, rather than retrying
// for as long as the stream lasts. Nothing is charged for it either way.
//
// The stream stops on its own only after a watchdog of several seconds, far
// beyond the bound; a caller that returns only then was carried past it.
func TestPolicy_ChargeSettleWaitIsAHardBound(t *testing.T) {
	t.Parallel()

	const watchdog = 5 * time.Second

	refusedKey := policy.IdentifierKey("refused")

	type testCase struct {
		name string
		// ctx derives the refused caller's context, and onSettle sees each
		// settlement of the stream.
		ctx    func(ctx context.Context) (context.Context, func(n int64))
		assert func(t *testing.T, o chargeOutcome)
	}

	cases := []testCase{
		{
			name: "the bound passes during the stream: refused",
			ctx: func(ctx context.Context) (context.Context, func(int64)) {
				return ctx, nil
			},
			assert: func(t *testing.T, o chargeOutcome) {
				require.ErrorIs(t, o.err, lockout.ErrAccountLocked)
			},
		},
		{
			name: "the caller leaves during the stream: its context's error",
			ctx: func(ctx context.Context) (context.Context, func(int64)) {
				ctx, cancel := context.WithCancel(ctx)

				return ctx, func(n int64) {
					if n == 3 {
						cancel()
					}
				}
			},
			assert: func(t *testing.T, o chargeOutcome) {
				require.ErrorIs(t, o.err, context.Canceled)
				assert.NotErrorIs(t, o.err, lockout.ErrAccountLocked)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := &streamStore{
				MemoryAttemptStore: must.Must(lockout.NewMemoryAttemptStore()),
				refused:            refusedKey.String(),
				stopped:            make(chan struct{}),
			}
			p := must.Must(lockout.New(lockout.WithAttemptStore(store), lockout.WithChargeSettleWait(50*time.Millisecond)))
			store.p = p

			// One charge stays unsettled throughout, so the refused caller
			// always has something of this process's pending to wait for.
			anchor, err := p.Charge(t.Context(), adaKey, adaKey)
			require.NoError(t, err)
			require.True(t, anchor.Admitted)

			ctx, onSettle := tc.ctx(t.Context())
			store.onSettle = onSettle

			var carried atomic.Bool

			stopOnce := sync.OnceFunc(func() { close(store.stopped) })
			timer := time.AfterFunc(watchdog, func() {
				carried.Store(true)
				stopOnce()
			})
			t.Cleanup(func() {
				timer.Stop()
				stopOnce()
			})

			c, err := p.Charge(ctx, adaKey, refusedKey)

			assert.False(t, carried.Load(), "the caller returned only once the stream stopped: the stream carried it past its bound")
			assert.GreaterOrEqual(t, store.settles.Load(), int64(1), "the stream ran while the caller was refused")
			assert.False(t, c.Admitted)
			tc.assert(t, chargeOutcome{charge: c, err: err})

			stopOnce()
			require.NoError(t, p.Refund(t.Context(), anchor))

			n, err := store.FailureCount(t.Context(), adaStored, time.Now().Add(-time.Hour))
			require.NoError(t, err)
			assert.Zero(t, n, "nothing was charged for the refused caller")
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
//
// The held charges are settled once the evaluation is known to be parked, or,
// when it returns without parking, only after it returned, so no row depends
// on how fast the evaluation reaches its wait.
func TestPolicy_EvaluateWaitsForUnsettledCharges(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []lockout.Option
		settle func(p *lockout.Policy) func(context.Context, lockout.Charge) error
		// assert sees the decision and whether the evaluation parked.
		assert func(t *testing.T, d policy.Decision, parked bool)
	}

	cases := []testCase{
		{
			name:   "refunded charges let the evaluation allow",
			settle: func(p *lockout.Policy) func(context.Context, lockout.Charge) error { return p.Refund },
			assert: func(t *testing.T, d policy.Decision, parked bool) {
				assert.Equal(t, policy.Allow, d.Outcome, "%v", d.Reason)
				assert.True(t, parked, "it waited for the settlement")
			},
		},
		{
			name:   "failed charges keep it denied",
			settle: func(p *lockout.Policy) func(context.Context, lockout.Charge) error { return p.Fail },
			assert: func(t *testing.T, d policy.Decision, parked bool) {
				require.Equal(t, policy.Deny, d.Outcome)
				assert.ErrorIs(t, d.Reason, lockout.ErrAccountLocked)
				assert.True(t, parked, "it waited for the settlement")
			},
		},
		{
			name:   "zero turns the wait off",
			opts:   []lockout.Option{lockout.WithChargeSettleWait(0)},
			settle: func(p *lockout.Policy) func(context.Context, lockout.Charge) error { return p.Refund },
			assert: func(t *testing.T, d policy.Decision, parked bool) {
				require.Equal(t, policy.Deny, d.Outcome)
				assert.ErrorIs(t, d.Reason, lockout.ErrAccountLocked)
				assert.False(t, parked, "denied without waiting")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parkedOpt, parkedCh := parkedSignal()
			p := must.Must(lockout.New(append([]lockout.Option{
				lockout.WithAttemptStore(must.Must(lockout.NewMemoryAttemptStore())), parkedOpt,
			}, tc.opts...)...))

			charges := heldCharges(t.Context(), t, p)
			settle := func() {
				for _, c := range charges {
					assert.NoError(t, tc.settle(p)(context.WithoutCancel(t.Context()), c))
				}
			}

			result := make(chan policy.Decision, 1)

			go func() { result <- p.Evaluate(t.Context(), &policy.Input{Username: "ada"}) }()

			var (
				d      policy.Decision
				parked bool
			)

			select {
			case <-parkedCh:
				parked = true

				settle()

				d = <-result
			case d = <-result:
				settle()
			}

			tc.assert(t, d, parked)
			assert.Zero(t, p.SettleEntriesForTest(), "every settle-wait entry was released")
		})
	}
}
