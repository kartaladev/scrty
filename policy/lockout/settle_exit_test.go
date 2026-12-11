package lockout_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy/lockout"
)

var errExitStoreDown = errors.New("store down")

// exitStore wraps the in-memory store so its first ChargeFailures leaves
// without an answer, by error or by panic; later calls reach the real store.
type exitStore struct {
	*lockout.MemoryAttemptStore
	panics bool
	calls  atomic.Int32
}

func (s *exitStore) ChargeFailures(
	ctx context.Context, user, ip string, now time.Time, rule lockout.ChargeRule,
) (lockout.Charge, error) {
	if s.calls.Add(1) == 1 {
		if s.panics {
			panic("store exploded")
		}

		return lockout.Charge{}, errExitStoreDown
	}

	return s.MemoryAttemptStore.ChargeFailures(ctx, user, ip, now, rule)
}

// exitRun is what the first charge did: its error, and the panic value when
// it panicked.
type exitRun struct {
	err      error
	panicked any
}

// TestPolicy_ChargeThatLeavesItsStoreCallWithoutAnAnswerEndsItsSettleWait pins
// that a charge counted as in flight from before its store call stops being
// counted on every way out of that call: the store's error, the store's
// panic, and a caller whose context is already done. A charge left counted
// would make every later refused charge of the identifier park for the whole
// settle wait.
func TestPolicy_ChargeThatLeavesItsStoreCallWithoutAnAnswerEndsItsSettleWait(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		panics bool
		ctx    func(ctx context.Context) context.Context // nil means identity
		assert func(t *testing.T, run exitRun)
	}

	cases := []testCase{
		{
			name: "the store returns an error",
			assert: func(t *testing.T, run exitRun) {
				require.Nil(t, run.panicked)
				require.ErrorIs(t, run.err, errExitStoreDown)
			},
		},
		{
			name:   "the store panics",
			panics: true,
			assert: func(t *testing.T, run exitRun) {
				assert.Equal(t, "store exploded", run.panicked, "the panic reached the caller")
				assert.NoError(t, run.err)
			},
		},
		{
			name: "the caller's context is already cancelled",
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: func(t *testing.T, run exitRun) {
				require.Nil(t, run.panicked)
				require.Error(t, run.err)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := &exitStore{MemoryAttemptStore: must.Must(lockout.NewMemoryAttemptStore()), panics: tc.panics}
			parkedOpt, parked := parkedSignal()
			p := must.Must(lockout.New(lockout.WithAttemptStore(store), parkedOpt,
				lockout.WithChargeSettleWait(time.Minute)))

			// The identifier is locked, so a later charge is refused by the store.
			for range 5 {
				require.NoError(t, store.RecordFailure(t.Context(), adaStored, time.Now()))
			}

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			var run exitRun

			func() {
				defer func() { run.panicked = recover() }()

				_, run.err = p.Charge(ctx, adaKey, adaKey)
			}()

			tc.assert(t, run)
			require.Zero(t, p.SettleEntriesForTest(), "the charge's settle-wait entry was released")

			// A leaked entry would park this refused charge for the minute.
			laterCtx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()

			_, err := p.Charge(laterCtx, adaKey, adaKey)
			require.ErrorIs(t, err, lockout.ErrAccountLocked)

			select {
			case <-parked:
				t.Fatal("the later refused charge parked for a charge that had already ended")
			default:
			}
		})
	}
}
