package lockout_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// inflightRun is what the late caller of a row of
// TestPolicy_SettleWaitCountsChargesInTheirStoreCall returned, and whether it
// parked to wait.
type inflightRun struct {
	charge   chargeOutcome
	decision policy.Decision
	parked   bool
}

// TestPolicy_SettleWaitCountsChargesInTheirStoreCall pins that a charge still
// inside its store call is one of this process's unsettled charges for the
// settle wait (WithChargeSettleWait), from before the store admits it until
// the policy has recorded what the store answered.
//
// Charge A stops inside its store call: either after the store admitted it,
// its failure already counted in the window, or before the store judged it.
// A late Charge or Evaluate of the same identifier is then refused by the
// window. Were A not counted until its Charge returned, the late caller would
// find nothing pending and be refused at once, for a charge about to be given
// back: concurrent correct logins of one identifier refused as locked. It
// must instead wait for A. An A that is admitted and refunded lets the late
// caller in; an A the store refuses settles nothing, so the late caller is
// refused promptly rather than waiting out its bound, and a genuine lock still
// refuses. A late caller that leaves while waiting gets its context's error.
//
// The settle wait is a minute, so a late caller that waited out its bound
// instead of seeing A end trips the watchdog.
func TestPolicy_SettleWaitCountsChargesInTheirStoreCall(t *testing.T) {
	t.Parallel()

	const watchdog = 10 * time.Second

	lateCharge := func(ctx context.Context, p *lockout.Policy) inflightRun {
		c, err := p.Charge(ctx, adaKey, adaKey)

		return inflightRun{charge: chargeOutcome{charge: c, err: err}}
	}
	lateEvaluate := func(ctx context.Context, p *lockout.Policy) inflightRun {
		return inflightRun{decision: p.Evaluate(ctx, &policy.Input{Username: "ada"})}
	}

	type testCase struct {
		name string
		// prior is how many failures the window holds before A charges: four
		// lets the store admit A, five makes it refuse A.
		prior int
		// admitted is whether A is stopped after the store admitted it, rather
		// than before the store judged it.
		admitted bool
		// leave cancels the late caller's context once it parks.
		leave bool
		late  func(ctx context.Context, p *lockout.Policy) inflightRun
		// assert sees the late caller's run, and A's own outcome.
		assert func(t *testing.T, run inflightRun, a chargeOutcome)
	}

	cases := []testCase{
		{
			name:     "Charge: a charge admitted but still in its store call is waited for, and its refund lets the late charge in",
			prior:    4,
			admitted: true,
			late:     lateCharge,
			assert: func(t *testing.T, run inflightRun, a chargeOutcome) {
				require.NoError(t, a.err)
				require.True(t, a.charge.Admitted)
				require.NoError(t, run.charge.err)
				assert.True(t, run.charge.charge.Admitted, "the late charge was admitted once A was refunded")
				assert.True(t, run.parked, "the late charge waited for A")
			},
		},
		{
			name:     "Evaluate: a charge admitted but still in its store call is waited for, and its refund lets the evaluation allow",
			prior:    4,
			admitted: true,
			late:     lateEvaluate,
			assert: func(t *testing.T, run inflightRun, a chargeOutcome) {
				require.True(t, a.charge.Admitted)
				assert.Equal(t, policy.Allow, run.decision.Outcome, "%v", run.decision.Reason)
				assert.True(t, run.parked, "the evaluation waited for A")
			},
		},
		{
			name:     "Charge: a charge the store then refuses settles nothing, and the late charge is refused without waiting out its bound",
			prior:    5,
			admitted: false,
			late:     lateCharge,
			assert: func(t *testing.T, run inflightRun, a chargeOutcome) {
				require.ErrorIs(t, a.err, lockout.ErrAccountLocked, "A itself was refused by the store")
				require.False(t, a.charge.Admitted)
				require.ErrorIs(t, run.charge.err, lockout.ErrAccountLocked, "a genuine lock still refuses")
				assert.False(t, run.charge.charge.Admitted)
				assert.True(t, run.parked, "the late charge waited for A, and was woken when A was refused")
			},
		},
		{
			name:     "Evaluate: a charge the store then refuses settles nothing, and the evaluation is denied",
			prior:    5,
			admitted: false,
			late:     lateEvaluate,
			assert: func(t *testing.T, run inflightRun, _ chargeOutcome) {
				require.Equal(t, policy.Deny, run.decision.Outcome)
				assert.ErrorIs(t, run.decision.Reason, lockout.ErrAccountLocked)
				assert.True(t, run.parked, "the evaluation waited for A, and was woken when A was refused")
			},
		},
		{
			name:     "Charge: a late charge that leaves while waiting for a charge in its store call gets its context's error",
			prior:    4,
			admitted: true,
			leave:    true,
			late:     lateCharge,
			assert: func(t *testing.T, run inflightRun, _ chargeOutcome) {
				require.ErrorIs(t, run.charge.err, context.Canceled)
				assert.NotErrorIs(t, run.charge.err, lockout.ErrAccountLocked)
				assert.False(t, run.charge.charge.Admitted)
				assert.True(t, run.parked, "it was waiting when its caller left")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parkedOpt, parked := parkedSignal()
			store := newChargeBarrierStore()
			p := must.Must(lockout.New(lockout.WithAttemptStore(store), parkedOpt,
				lockout.WithChargeSettleWait(time.Minute)))

			for range tc.prior {
				require.NoError(t, store.RecordFailure(t.Context(), adaStored, time.Now()))
			}

			store.armed.Store(true)

			aResult := make(chan chargeOutcome, 1)

			go func() {
				c, err := p.Charge(t.Context(), adaKey, adaKey)
				aResult <- chargeOutcome{charge: c, err: err}
			}()

			<-store.entered[0]

			if tc.admitted {
				close(store.release[0])
				<-store.entered[1]
			}

			lateCtx, leave := context.WithCancel(t.Context())
			defer leave()

			lateResult := make(chan inflightRun, 1)

			go func() { lateResult <- tc.late(lateCtx, p) }()

			var (
				run      inflightRun
				returned bool
			)

			select {
			case <-parked:
				run.parked = true
			case run = <-lateResult:
				returned = true
			}

			if tc.leave && run.parked {
				leave()
			}

			// A goes on: out of its store call, then refunded when admitted.
			if !tc.admitted {
				close(store.release[0])
				<-store.entered[1]
			}

			close(store.release[1])

			a := <-aResult
			if a.charge.Admitted {
				require.NoError(t, p.Refund(context.WithoutCancel(t.Context()), a.charge))
			}

			if !returned {
				select {
				case got := <-lateResult:
					got.parked = run.parked
					run = got
				case <-time.After(watchdog):
					t.Fatalf("the late caller did not return within %s of A ending: it waited out its bound", watchdog)
				}
			}

			tc.assert(t, run, a)

			if run.charge.charge.Admitted {
				require.NoError(t, p.Refund(context.WithoutCancel(t.Context()), run.charge.charge))
			}

			assert.Zero(t, p.SettleEntriesForTest(), "every settle-wait entry was released")
		})
	}
}

// gateStore is an in-memory store that stops each ChargeFailures call that
// finds a gate queued, before the store judges it: it closes the gate's
// entered channel and waits for its release.
type gateStore struct {
	*lockout.MemoryAttemptStore

	gates chan chargeGate
}

type chargeGate struct {
	entered, release chan struct{}
}

func newChargeGate() chargeGate {
	return chargeGate{entered: make(chan struct{}), release: make(chan struct{})}
}

func (s *gateStore) ChargeFailures(
	ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
) (lockout.Charge, error) {
	select {
	case g := <-s.gates:
		close(g.entered)

		select {
		case <-g.release:
		case <-ctx.Done():
			return lockout.Charge{}, ctx.Err()
		}
	default:
	}

	return s.MemoryAttemptStore.ChargeFailures(ctx, key, typed, at, rule)
}

// TestPolicy_SettleWaitIgnoresChargesStartedAfterTheRefusal pins that a
// refused caller waits only for the charges in flight when it was refused,
// which its store read may have counted, and not for charges that start while
// it waits: so a stream of guesses at a locked identifier cannot keep a
// caller waiting out its bound.
//
// Charge A stops in its store call at a genuine lock. Charge B is refused and
// waits for A. Charge C then starts and stops in its store call. When A ends
// refused, B is refused at once, while C is still in its store call.
func TestPolicy_SettleWaitIgnoresChargesStartedAfterTheRefusal(t *testing.T) {
	t.Parallel()

	const watchdog = 10 * time.Second

	parkedOpt, parked := parkedSignal()
	store := &gateStore{MemoryAttemptStore: must.Must(lockout.NewMemoryAttemptStore()), gates: make(chan chargeGate, 1)}
	p := must.Must(lockout.New(lockout.WithAttemptStore(store), parkedOpt, lockout.WithChargeSettleWait(time.Minute)))

	for range 5 {
		require.NoError(t, store.RecordFailure(t.Context(), adaStored, time.Now()))
	}

	charge := func(results chan<- chargeOutcome) {
		c, err := p.Charge(t.Context(), adaKey, adaKey)
		results <- chargeOutcome{charge: c, err: err}
	}

	a, c := newChargeGate(), newChargeGate()
	aResult, bResult, cResult := make(chan chargeOutcome, 1), make(chan chargeOutcome, 1), make(chan chargeOutcome, 1)

	store.gates <- a

	go charge(aResult)

	<-a.entered

	go charge(bResult)

	<-parked

	store.gates <- c

	go charge(cResult)

	<-c.entered

	close(a.release)

	select {
	case b := <-bResult:
		require.ErrorIs(t, b.err, lockout.ErrAccountLocked)
		assert.False(t, b.charge.Admitted)
	case <-time.After(watchdog):
		t.Errorf("B did not return within %s of A ending: it waited for C, which started after it was refused", watchdog)
	}

	close(c.release)

	for _, results := range []chan chargeOutcome{aResult, cResult} {
		o := <-results
		require.ErrorIs(t, o.err, lockout.ErrAccountLocked)
	}

	if t.Failed() {
		<-bResult
	}

	assert.Zero(t, p.SettleEntriesForTest(), "every settle-wait entry was released")
}
