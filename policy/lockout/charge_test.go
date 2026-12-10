package lockout_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// chargeOutcome is what one call to Policy.Charge returned.
type chargeOutcome struct {
	charge lockout.Charge
	err    error
}

// TestMemoryAttemptStore_ChargeAtLapseRecordsOne pins the atomic charge over
// the default store: charges racing for one identifier are each judged on the
// count the previous one left, so at a lapse exactly one is admitted.
func TestMemoryAttemptStore_ChargeAtLapseRecordsOne(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// seed records failures straight into the store.
		seed func(t *testing.T, store *lockout.MemoryAttemptStore)
		// charges is how many charges race for adaKey at once.
		charges int
		// refund refunds every admitted charge before the count is read.
		refund bool
		// assert sees every charge's outcome and adaKey's count afterwards.
		assert func(t *testing.T, got []chargeOutcome, count int)
	}

	cases := []testCase{
		{
			name:    "32 charges at the moment the wait lapses record exactly one",
			seed:    failuresEndingAt(adaKey, 5, 31*time.Second),
			charges: 32,
			assert: func(t *testing.T, got []chargeOutcome, count int) {
				var admitted int
				for _, o := range got {
					if o.charge.Admitted {
						admitted++
						assert.NoError(t, o.err, "the admitted charge")

						continue
					}
					var locked *lockout.Error
					if assert.ErrorAs(t, o.err, &locked, "a refused charge is refused as locked") {
						assert.Positive(t, locked.Wait, "a refused charge carries the wait owed")
					}
				}
				assert.Equal(t, 1, admitted, "exactly one charge is admitted")
				assert.Equal(t, 6, count, "exactly one failure is recorded")
			},
		},
		{
			name:    "a refund restores the count the charge found",
			seed:    failuresEndingAt(adaKey, 5, 31*time.Second),
			charges: 1,
			refund:  true,
			assert: func(t *testing.T, got []chargeOutcome, count int) {
				require.NoError(t, got[0].err)
				assert.True(t, got[0].charge.Admitted, "the charge after a lapse is admitted")
				assert.Equal(t, 5, count, "the refund removed exactly the charged failure")
			},
		},
		{
			name:    "a charge at the window failure limit is refused however long ago the newest failure was",
			seed:    failuresEndingAt(adaKey, 100, 2*time.Hour),
			charges: 1,
			assert: func(t *testing.T, got []chargeOutcome, count int) {
				assert.False(t, got[0].charge.Admitted, "a charge at the ceiling was admitted")
				var locked *lockout.Error
				require.ErrorAs(t, got[0].err, &locked)
				assert.Zero(t, locked.Wait, "no wait lifts the ceiling")
				assert.Equal(t, 100, count, "a refused charge records nothing")
			},
		},
		{
			// Another replica, whose clock runs ahead, recorded the newest
			// failure after this policy's now: the charge is judged on that
			// stored failure, not on its own lagging instant.
			name: "a charge earlier than the stored newest failure is refused while the wait is owed",
			seed: func(t *testing.T, store *lockout.MemoryAttemptStore) {
				t.Helper()

				failuresEndingAt(adaKey, 4, time.Hour)(t, store)
				failuresAt(t, store, adaKey, lockoutNow.Add(10*time.Second))
			},
			charges: 1,
			assert: func(t *testing.T, got []chargeOutcome, count int) {
				assert.False(t, got[0].charge.Admitted, "a lagging charge was admitted while the wait is owed")
				var locked *lockout.Error
				require.ErrorAs(t, got[0].err, &locked)
				assert.Equal(t, 30*time.Second, locked.Wait)
				assert.Equal(t, 5, count, "a refused charge records nothing")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			store := must.Must(lockout.NewMemoryAttemptStore())
			tc.seed(t, store)
			p := lockoutWith(t, lockout.WithAttemptStore(store))

			got := make([]chargeOutcome, tc.charges)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range got {
				wg.Go(func() {
					<-start
					c, err := p.Charge(ctx, adaKey, adaKey)
					got[i] = chargeOutcome{charge: c, err: err}
				})
			}
			close(start)
			wg.Wait()

			if tc.refund {
				for _, o := range got {
					require.NoError(t, p.Refund(ctx, o.charge))
				}
			}

			count, err := store.FailureCount(ctx, adaStored, lockoutNow.Add(-24*time.Hour))
			require.NoError(t, err)
			tc.assert(t, got, count)
		})
	}
}

// judgeAs calls the rule's Admit with count and newest, as a store holding
// them would, and charges or refuses by its verdict.
func judgeAs(count int, newest time.Time) func(
	context.Context, string, string, time.Time, lockout.ChargeRule,
) (lockout.Charge, error) {
	return func(_ context.Context, _, _ string, _ time.Time, rule lockout.ChargeRule) (lockout.Charge, error) {
		if rule.Admit(count, newest) {
			return lockout.NewCharge("charged"), nil
		}

		return lockout.Charge{}, nil
	}
}

// TestPolicy_Charge pins what the policy makes of its store's charge: the rule
// it hands the store, the refusals it gives, the store failures it surfaces,
// and the streak it advances only for an admitted charge.
func TestPolicy_Charge(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []lockout.Option
		key    policy.AttemptKey
		typed  policy.AttemptKey
		expect func(s *MockStore)
		assert func(t *testing.T, c lockout.Charge, err error)
	}

	userKey := policy.AccountKey("u-ada")

	cases := []testCase{
		{
			name:  "the store is given the pair, the window and a retention of the window",
			key:   userKey,
			typed: adaKey,
			expect: func(s *MockStore) {
				s.EXPECT().ChargeFailures(gomock.Any(), userKey.String(), adaStored, lockoutNow, gomock.Any()).
					DoAndReturn(func(
						ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
					) (lockout.Charge, error) {
						if !rule.Since.Equal(lockoutNow.Add(-24*time.Hour)) ||
							!rule.RetainUntil.Equal(lockoutNow.Add(24*time.Hour)) {
							return lockout.Charge{}, nil
						}

						return judgeAs(0, time.Time{})(ctx, key, typed, at, rule)
					})
			},
			assert: func(t *testing.T, c lockout.Charge, err error) {
				require.NoError(t, err)
				assert.True(t, c.Admitted, "the rule given to the store was not the policy's window and retention")
			},
		},
		{
			name:  "the zero key is refused before the store is called",
			typed: adaKey,
			assert: func(t *testing.T, c lockout.Charge, err error) {
				require.ErrorIs(t, err, lockout.ErrInvalidAttemptKey)
				assert.False(t, c.Admitted)
			},
		},
		{
			name: "the zero identifier as typed is refused before the store is called",
			key:  adaKey,
			assert: func(t *testing.T, c lockout.Charge, err error) {
				require.ErrorIs(t, err, lockout.ErrInvalidAttemptKey)
				assert.False(t, c.Admitted)
			},
		},
		{
			name:  "a store that cannot charge fails the charge behind fixed text, and nothing is admitted",
			key:   adaKey,
			typed: adaKey,
			expect: func(s *MockStore) {
				s.EXPECT().ChargeFailures(gomock.Any(), adaStored, adaStored, lockoutNow, gomock.Any()).
					Return(lockout.Charge{}, errAttemptStoreDown)
			},
			assert: func(t *testing.T, c lockout.Charge, err error) {
				require.ErrorIs(t, err, errAttemptStoreDown)
				assert.NotErrorIs(t, err, lockout.ErrAccountLocked, "an outage was reported as a lock")
				assert.NotContains(t, err.Error(), errAttemptStoreDown.Error(), "the store's text reached the error")
				assert.False(t, c.Admitted, "a failed charge was admitted")
			},
		},
		{
			name:  "a store that admits against the rule is refunded and the charge fails",
			key:   adaKey,
			typed: adaKey,
			expect: func(s *MockStore) {
				charged := lockout.NewCharge("charged")
				s.EXPECT().ChargeFailures(gomock.Any(), adaStored, adaStored, lockoutNow, gomock.Any()).
					DoAndReturn(func(
						_ context.Context, _, _ string, _ time.Time, rule lockout.ChargeRule,
					) (lockout.Charge, error) {
						rule.Admit(100, lockoutNow)

						return charged, nil
					})
				s.EXPECT().Refund(gomock.Any(), charged).Return(nil)
			},
			assert: func(t *testing.T, c lockout.Charge, err error) {
				require.Error(t, err, "a charge admitted against the rule was accepted")
				assert.False(t, c.Admitted)
			},
		},
		{
			name:  "a store that admits without asking the rule is refunded and the charge fails",
			key:   adaKey,
			typed: adaKey,
			expect: func(s *MockStore) {
				charged := lockout.NewCharge("charged")
				s.EXPECT().ChargeFailures(gomock.Any(), adaStored, adaStored, lockoutNow, gomock.Any()).
					Return(charged, nil)
				s.EXPECT().Refund(gomock.Any(), charged).Return(nil)
			},
			assert: func(t *testing.T, c lockout.Charge, err error) {
				require.Error(t, err, "a charge the rule never judged was accepted")
				assert.False(t, c.Admitted)
			},
		},
		{
			name:  "a held identifier is refused as held before anything is charged",
			opts:  []lockout.Option{lockout.WithFailureStreakLimit(10)},
			key:   adaKey,
			typed: adaKey,
			expect: func(s *MockStore) {
				s.EXPECT().FailureStreak(gomock.Any(), adaStored, lockoutNow.Add(-defaultCapRetention)).
					Return(lockout.FailureStreak{Failures: 10, Newest: lockoutNow, HeldAt: lockoutNow}, nil)
			},
			assert: func(t *testing.T, c lockout.Charge, err error) {
				require.ErrorIs(t, err, lockout.ErrAccountHeld)
				assert.False(t, c.Admitted)
			},
		},
		{
			name:  "a streak that cannot be read fails the charge, and nothing is charged",
			opts:  []lockout.Option{lockout.WithFailureStreakLimit(10)},
			key:   adaKey,
			typed: adaKey,
			expect: func(s *MockStore) {
				s.EXPECT().FailureStreak(gomock.Any(), adaStored, gomock.Any()).
					Return(lockout.FailureStreak{}, errAttemptStoreDown)
			},
			assert: func(t *testing.T, c lockout.Charge, err error) {
				require.ErrorIs(t, err, errAttemptStoreDown)
				assert.False(t, c.Admitted)
			},
		},
		{
			name:  "an admitted charge advances the streak under a cap",
			opts:  []lockout.Option{lockout.WithFailureStreakLimit(10)},
			key:   adaKey,
			typed: adaKey,
			expect: func(s *MockStore) {
				s.EXPECT().FailureStreak(gomock.Any(), adaStored, gomock.Any()).Return(lockout.FailureStreak{}, nil)
				s.EXPECT().ChargeFailures(gomock.Any(), adaStored, adaStored, lockoutNow, gomock.Any()).
					DoAndReturn(judgeAs(0, time.Time{}))
				s.EXPECT().AddStreakFailure(gomock.Any(), adaStored, lockoutNow,
					lockoutNow.Add(-defaultCapRetention), 10, gomock.Any()).
					Return(lockout.FailureStreak{Failures: 1, Newest: lockoutNow}, false, nil)
			},
			assert: func(t *testing.T, c lockout.Charge, err error) {
				require.NoError(t, err)
				assert.True(t, c.Admitted)
			},
		},
		{
			name:  "a refused charge advances no streak",
			opts:  []lockout.Option{lockout.WithFailureStreakLimit(10)},
			key:   adaKey,
			typed: adaKey,
			expect: func(s *MockStore) {
				s.EXPECT().FailureStreak(gomock.Any(), adaStored, gomock.Any()).Return(lockout.FailureStreak{}, nil)
				s.EXPECT().ChargeFailures(gomock.Any(), adaStored, adaStored, lockoutNow, gomock.Any()).
					DoAndReturn(judgeAs(5, lockoutNow))
			},
			assert: func(t *testing.T, c lockout.Charge, err error) {
				var locked *lockout.Error
				require.ErrorAs(t, err, &locked)
				assert.Equal(t, 30*time.Second, locked.Wait)
				assert.False(t, c.Admitted)
			},
		},
		{
			name:  "a charge whose identifier as typed was dropped is admitted with the drop reported",
			key:   userKey,
			typed: adaKey,
			expect: func(s *MockStore) {
				s.EXPECT().ChargeFailures(gomock.Any(), userKey.String(), adaStored, lockoutNow, gomock.Any()).
					DoAndReturn(func(
						ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
					) (lockout.Charge, error) {
						c, _ := judgeAs(0, time.Time{})(ctx, key, typed, at, rule)

						return c, lockout.ErrTypedRecordNotStored
					})
			},
			assert: func(t *testing.T, c lockout.Charge, err error) {
				require.ErrorIs(t, err, lockout.ErrTypedRecordNotStored)
				assert.True(t, c.Admitted, "the judged key's failure was charged and counts")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := NewMockStore(gomock.NewController(t))
			if tc.expect != nil {
				tc.expect(s)
			}
			p := lockoutWith(t, append([]lockout.Option{lockout.WithAttemptStore(s)}, tc.opts...)...)

			c, err := p.Charge(t.Context(), tc.key, tc.typed)
			tc.assert(t, c, err)
		})
	}
}

// TestPolicy_Refund pins that a refund reaches the store only for an admitted
// charge, and that a store that cannot refund is surfaced, never swallowed.
func TestPolicy_Refund(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		charge lockout.Charge
		expect func(s *MockStore)
		assert func(t *testing.T, err error)
	}

	charged := lockout.NewCharge("charged")

	cases := []testCase{
		{
			name:   "a charge that was not admitted refunds nothing",
			charge: lockout.Charge{},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name:   "an admitted charge is refunded by the store",
			charge: charged,
			expect: func(s *MockStore) { s.EXPECT().Refund(gomock.Any(), charged).Return(nil) },
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name:   "a store that cannot refund is surfaced behind fixed text",
			charge: charged,
			expect: func(s *MockStore) { s.EXPECT().Refund(gomock.Any(), charged).Return(errAttemptStoreDown) },
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, errAttemptStoreDown)
				assert.NotContains(t, err.Error(), errAttemptStoreDown.Error())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := NewMockStore(gomock.NewController(t))
			if tc.expect != nil {
				tc.expect(s)
			}
			p := lockoutWith(t, lockout.WithAttemptStore(s))

			tc.assert(t, p.Refund(t.Context(), tc.charge))
		})
	}
}

// TestPolicy_ChargeReportsAsRecordFailure pins that an admitted charge that
// takes an identifier to its threshold is reported to the observer as a
// recorded failure is, and that a refused one reports nothing.
func TestPolicy_ChargeReportsAsRecordFailure(t *testing.T) {
	t.Parallel()

	store := must.Must(lockout.NewMemoryAttemptStore())
	failuresEndingAt(adaKey, 4, time.Hour)(t, store)
	var log reportLog
	clk := clockwork.NewFakeClockAt(lockoutNow)
	p, err := lockout.New(lockout.WithClock(clk), lockout.WithAttemptStore(store), lockout.WithObserver(log.observe))
	require.NoError(t, err)

	c, err := p.Charge(t.Context(), adaKey, adaKey)
	require.NoError(t, err)
	require.True(t, c.Admitted)

	_, err = p.Charge(t.Context(), adaKey, adaKey)
	require.ErrorIs(t, err, lockout.ErrAccountLocked, "the charge after the threshold owes the wait")

	assert.Equal(t, []lockout.Report{{Key: adaKey, Kind: lockout.ReportLocked, Failures: 5, At: lockoutNow}}, log.all())
}
