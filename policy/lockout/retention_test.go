package lockout_test

import (
	"context"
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

// TestMemoryAttemptStore_RecordsRetention pins that each failure and each
// streak is kept until its own retention, and that a purge judged at now
// removes exactly what has expired by then: never a held streak, never with a
// zero now, and never what a policy built over the store still counts.
func TestMemoryAttemptStore_RecordsRetention(t *testing.T) {
	t.Parallel()

	// retainUntil is the retention the cases charge or add with.
	retainUntil := lockoutNow.Add(time.Hour)

	admitAll := func(int, time.Time) bool { return true }
	charge := func(t *testing.T, s *lockout.MemoryAttemptStore, key string, at, until time.Time) {
		t.Helper()

		c, err := s.ChargeFailures(t.Context(), key, key, at, lockout.ChargeRule{
			Since: at.Add(-24 * time.Hour), RetainUntil: until, Admit: admitAll,
		})
		require.NoError(t, err)
		require.True(t, c.Admitted)
	}
	streak := func(t *testing.T, s *lockout.MemoryAttemptStore, key string, n int, until time.Time) {
		t.Helper()

		for range n {
			_, _, err := s.AddStreakFailure(t.Context(), key, lockoutNow, lockoutNow.Add(-time.Hour), 3, until)
			require.NoError(t, err)
		}
	}
	count := func(t *testing.T, s *lockout.MemoryAttemptStore, key string) int {
		t.Helper()

		n, err := s.FailureCount(t.Context(), key, lockoutNow.Add(-48*time.Hour))
		require.NoError(t, err)

		return n
	}
	streakOf := func(t *testing.T, s *lockout.MemoryAttemptStore, key string) lockout.FailureStreak {
		t.Helper()

		got, err := s.FailureStreak(t.Context(), key, lockoutNow.Add(-time.Hour))
		require.NoError(t, err)

		return got
	}
	purgeAttempts := func(ctx context.Context, s *lockout.MemoryAttemptStore, now time.Time) (int, error) {
		return s.DeleteExpiredAttempts(ctx, now)
	}
	purgeStreaks := func(ctx context.Context, s *lockout.MemoryAttemptStore, now time.Time) (int, error) {
		return s.DeleteExpiredStreaks(ctx, now)
	}

	type testCase struct {
		name string
		// store builds the store; nil is a bare store no policy was built over.
		store  func(t *testing.T) *lockout.MemoryAttemptStore
		seed   func(t *testing.T, s *lockout.MemoryAttemptStore)
		purge  func(ctx context.Context, s *lockout.MemoryAttemptStore, now time.Time) (int, error)
		now    time.Time
		assert func(t *testing.T, s *lockout.MemoryAttemptStore, removed int, err error)
	}

	cases := []testCase{
		{
			name:  "a charged failure survives a purge an instant before its retention",
			seed:  func(t *testing.T, s *lockout.MemoryAttemptStore) { charge(t, s, adaStored, lockoutNow, retainUntil) },
			purge: purgeAttempts,
			now:   retainUntil.Add(-time.Nanosecond),
			assert: func(t *testing.T, s *lockout.MemoryAttemptStore, removed int, err error) {
				require.NoError(t, err)
				assert.Zero(t, removed)
				assert.Equal(t, 1, count(t, s, adaStored))
			},
		},
		{
			name:  "a charged failure is gone after a purge at its retention",
			seed:  func(t *testing.T, s *lockout.MemoryAttemptStore) { charge(t, s, adaStored, lockoutNow, retainUntil) },
			purge: purgeAttempts,
			now:   retainUntil,
			assert: func(t *testing.T, s *lockout.MemoryAttemptStore, removed int, err error) {
				require.NoError(t, err)
				assert.Equal(t, 1, removed)
				assert.Zero(t, count(t, s, adaStored))
			},
		},
		{
			name: "failures of two retentions each keep their own",
			seed: func(t *testing.T, s *lockout.MemoryAttemptStore) {
				charge(t, s, "name:hourly", lockoutNow, lockoutNow.Add(time.Hour))
				charge(t, s, "name:daily", lockoutNow, lockoutNow.Add(24*time.Hour))
			},
			purge: purgeAttempts,
			now:   lockoutNow.Add(2 * time.Hour),
			assert: func(t *testing.T, s *lockout.MemoryAttemptStore, removed int, err error) {
				require.NoError(t, err)
				assert.Equal(t, 1, removed)
				assert.Zero(t, count(t, s, "name:hourly"))
				assert.Equal(t, 1, count(t, s, "name:daily"), "a purge took a failure its own retention still keeps")
			},
		},
		{
			name: "a failure recorded without a rule is kept for the default retention",
			seed: func(t *testing.T, s *lockout.MemoryAttemptStore) {
				require.NoError(t, s.RecordFailure(t.Context(), adaStored, lockoutNow))
			},
			purge: purgeAttempts,
			now:   lockoutNow.Add(lockout.DefaultAttemptRetention - time.Nanosecond),
			assert: func(t *testing.T, s *lockout.MemoryAttemptStore, removed int, err error) {
				require.NoError(t, err)
				assert.Zero(t, removed)
				assert.Equal(t, 1, count(t, s, adaStored))
			},
		},
		{
			// A policy built over the store keeps its clamp: the store keeps what
			// that policy's window counts, whatever retention a charge carried.
			name: "a failure a policy built over the store still counts survives its own retention",
			store: func(t *testing.T) *lockout.MemoryAttemptStore {
				t.Helper()

				s := must.Must(lockout.NewMemoryAttemptStore())
				_, err := lockout.New(lockout.WithAttemptStore(s), lockout.WithClock(clockwork.NewFakeClockAt(lockoutNow)))
				require.NoError(t, err)

				return s
			},
			seed:  func(t *testing.T, s *lockout.MemoryAttemptStore) { charge(t, s, adaStored, lockoutNow, retainUntil) },
			purge: purgeAttempts,
			now:   retainUntil,
			assert: func(t *testing.T, s *lockout.MemoryAttemptStore, removed int, err error) {
				require.NoError(t, err)
				assert.Zero(t, removed)
				assert.Equal(t, 1, count(t, s, adaStored))
			},
		},
		{
			name:  "a purge of failures refuses a zero now and deletes nothing",
			seed:  func(t *testing.T, s *lockout.MemoryAttemptStore) { charge(t, s, adaStored, lockoutNow, retainUntil) },
			purge: purgeAttempts,
			assert: func(t *testing.T, s *lockout.MemoryAttemptStore, removed int, err error) {
				require.ErrorIs(t, err, lockout.ErrRetainSinceRequired)
				assert.Zero(t, removed)
				assert.Equal(t, 1, count(t, s, adaStored))
			},
		},
		{
			name:  "a streak survives a purge an instant before its retention",
			seed:  func(t *testing.T, s *lockout.MemoryAttemptStore) { streak(t, s, adaStored, 1, retainUntil) },
			purge: purgeStreaks,
			now:   retainUntil.Add(-time.Nanosecond),
			assert: func(t *testing.T, s *lockout.MemoryAttemptStore, removed int, err error) {
				require.NoError(t, err)
				assert.Zero(t, removed)
				assert.Equal(t, 1, streakOf(t, s, adaStored).Failures)
			},
		},
		{
			name:  "a streak is gone after a purge at its retention",
			seed:  func(t *testing.T, s *lockout.MemoryAttemptStore) { streak(t, s, adaStored, 1, retainUntil) },
			purge: purgeStreaks,
			now:   retainUntil,
			assert: func(t *testing.T, s *lockout.MemoryAttemptStore, removed int, err error) {
				require.NoError(t, err)
				assert.Equal(t, 1, removed)
				assert.Zero(t, streakOf(t, s, adaStored).Failures)
			},
		},
		{
			name: "a later add never shortens a streak's retention",
			seed: func(t *testing.T, s *lockout.MemoryAttemptStore) {
				streak(t, s, adaStored, 1, lockoutNow.Add(30*24*time.Hour))
				streak(t, s, adaStored, 1, retainUntil)
			},
			purge: purgeStreaks,
			now:   retainUntil,
			assert: func(t *testing.T, s *lockout.MemoryAttemptStore, removed int, err error) {
				require.NoError(t, err)
				assert.Zero(t, removed)
				assert.Equal(t, 2, streakOf(t, s, adaStored).Failures)
			},
		},
		{
			name:  "a held streak survives any now",
			seed:  func(t *testing.T, s *lockout.MemoryAttemptStore) { streak(t, s, adaStored, 3, retainUntil) },
			purge: purgeStreaks,
			now:   lockoutNow.Add(100 * 365 * 24 * time.Hour),
			assert: func(t *testing.T, s *lockout.MemoryAttemptStore, removed int, err error) {
				require.NoError(t, err)
				assert.Zero(t, removed)
				assert.True(t, streakOf(t, s, adaStored).Held(), "a purge released a hold")
			},
		},
		{
			name:  "a purge of streaks refuses a zero now and deletes nothing",
			seed:  func(t *testing.T, s *lockout.MemoryAttemptStore) { streak(t, s, adaStored, 1, retainUntil) },
			purge: purgeStreaks,
			assert: func(t *testing.T, s *lockout.MemoryAttemptStore, removed int, err error) {
				require.ErrorIs(t, err, lockout.ErrRetainSinceRequired)
				assert.Zero(t, removed)
				assert.Equal(t, 1, streakOf(t, s, adaStored).Failures)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var s *lockout.MemoryAttemptStore
			if tc.store != nil {
				s = tc.store(t)
			} else {
				s = must.Must(lockout.NewMemoryAttemptStore())
			}
			tc.seed(t, s)

			removed, err := tc.purge(t.Context(), s, tc.now)
			tc.assert(t, s, removed, err)
		})
	}
}

// TestPolicy_RecordsWithItsOwnRetention pins that a failure recorded through
// the policy's view is kept for as long as the policy counts it. A window no
// longer than DefaultAttemptRetention is covered by the plain writes'
// retention, so they are used as before; a longer one records through the
// store's charge with an always-admitting rule, so the row carries the
// window as its retention and no purge, by this policy or another, removes a
// failure the window still counts.
func TestPolicy_RecordsWithItsOwnRetention(t *testing.T) {
	t.Parallel()

	const longWindow = 7 * 24 * time.Hour
	userKey := policy.AccountKey("u-ada")

	// retainedFor expects one charge of key and typed at lockoutNow whose rule
	// retains for longWindow and admits whatever the store holds.
	retainedFor := func(s *MockStore, key, typed string) {
		s.EXPECT().ChargeFailures(gomock.Any(), key, typed, lockoutNow, gomock.Any()).
			DoAndReturn(func(
				_ context.Context, _, _ string, _ time.Time, rule lockout.ChargeRule,
			) (lockout.Charge, error) {
				if !rule.RetainUntil.Equal(lockoutNow.Add(longWindow)) || !rule.Admit(1000, lockoutNow) {
					return lockout.Charge{}, errAttemptStoreDown
				}

				return lockout.NewCharge("recorded"), nil
			})
	}

	type testCase struct {
		name   string
		window time.Duration
		expect func(s *MockStore)
		record func(ctx context.Context, p *lockout.Policy) error
	}

	recordOne := func(ctx context.Context, p *lockout.Policy) error { return p.RecordFailure(ctx, adaKey) }
	recordPair := func(ctx context.Context, p *lockout.Policy) error {
		pair, ok := p.Attempts().(policy.AttemptPairRecorder)
		if !ok {
			return errAttemptStoreDown
		}

		return pair.RecordFailures(ctx, userKey.String(), adaStored, lockoutNow)
	}
	recordUnreported := func(ctx context.Context, p *lockout.Policy) error {
		unreported, ok := p.Attempts().(policy.UnreportedAttemptRecorder)
		if !ok {
			return errAttemptStoreDown
		}

		return unreported.RecordFailureUnreported(ctx, adaStored, lockoutNow)
	}

	cases := []testCase{
		{
			name:   "a default window records a failure through the plain write",
			window: 24 * time.Hour,
			expect: func(s *MockStore) { s.EXPECT().RecordFailure(gomock.Any(), adaStored, lockoutNow).Return(nil) },
			record: recordOne,
		},
		{
			name:   "a window longer than the default retention records a failure with the window's retention",
			window: longWindow,
			expect: func(s *MockStore) { retainedFor(s, adaStored, adaStored) },
			record: recordOne,
		},
		{
			name:   "a window longer than the default retention records a pair with the window's retention",
			window: longWindow,
			expect: func(s *MockStore) { retainedFor(s, userKey.String(), adaStored) },
			record: recordPair,
		},
		{
			name:   "a window longer than the default retention records an unreported failure with its retention",
			window: longWindow,
			expect: func(s *MockStore) { retainedFor(s, adaStored, adaStored) },
			record: recordUnreported,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := NewMockStore(gomock.NewController(t))
			tc.expect(s)
			p := lockoutWith(t, lockout.WithAttemptStore(s), lockout.WithFailureWindow(tc.window))

			require.NoError(t, tc.record(t.Context(), p))
		})
	}
}

// TestMemoryAttemptStore_HeldIdentifiersFillTheStore pins the documented
// behaviour of the default store under a failure-streak limit: holds never age
// out, so held identifiers fill a store at its maximum, and a new identifier
// is then refused however much later it arrives, which the policy denies as
// any store error.
func TestMemoryAttemptStore_HeldIdentifiersFillTheStore(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	clk := clockwork.NewFakeClockAt(lockoutNow)
	store := must.Must(lockout.NewMemoryAttemptStore(lockout.WithAttemptStoreMaxIdentifiers(3)))
	p, err := lockout.New(lockout.WithClock(clk), lockout.WithAttemptStore(store), lockout.WithFailureStreakLimit(6))
	require.NoError(t, err)

	for _, name := range []string{"ada", "bob", "cy"} {
		key := policy.IdentifierKey(name)
		for range 6 {
			require.NoError(t, p.RecordFailure(ctx, key))
		}
		deniedAsHeld(t, p.Evaluate(ctx, lockoutInput(name)), 6)
	}

	clk.Advance(365 * 24 * time.Hour)
	newcomer := policy.IdentifierKey("dee")

	d := p.Evaluate(ctx, lockoutInput("dee"))
	assert.Equal(t, policy.Deny, d.Outcome, "a new identifier was judged although the store is full of holds")
	require.ErrorIs(t, d.Reason, lockout.ErrAttemptStoreFull)

	_, err = p.Charge(ctx, newcomer, newcomer)
	require.ErrorIs(t, err, lockout.ErrAttemptStoreFull, "a new identifier was charged although the store is full of holds")

	deniedAsHeld(t, p.Evaluate(ctx, lockoutInput("ada")), 6)
}
