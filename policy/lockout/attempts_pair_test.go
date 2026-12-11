package lockout_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// errTypedDropped is a store's RecordFailures having written the key and
// dropped the identifier as typed for want of room.
var errTypedDropped = fmt.Errorf("%w: %w", lockout.ErrTypedRecordNotStored, lockout.ErrAttemptStoreFull)

// TestPolicy_ViewRecordsPair pins how the view records a login's pair of keys:
// one store call for both, the key's streak advanced under a cap and the typed
// identifier's never, the key's lock reported once, and the store's error
// returned as it is.
// isOnlyDrop matches lockout.ErrTypedRecordNotStored through Is and has no
// Unwrap.
type isOnlyDrop struct{}

func (isOnlyDrop) Error() string { return "test: dropped, matched by Is only" }

func (isOnlyDrop) Is(target error) bool { return target == lockout.ErrTypedRecordNotStored } //nolint:errorlint // identity

func TestPolicy_ViewRecordsPair(t *testing.T) {
	t.Parallel()

	account := policy.AccountKey("u-ada")
	accountStored := account.String()

	type fixture struct {
		store  lockout.Store
		mem    *lockout.MemoryAttemptStore // set when store is a memory store
		events *eventLog
		got    *reportLog
	}

	type testCase struct {
		name string
		opts func(f *fixture) []lockout.Option
		mock func(s *MockStore) // nil: a memory store
		// mem builds the memory store when mock is nil; nil means the default.
		mem    func() *lockout.MemoryAttemptStore
		act    func(t *testing.T, view policy.AttemptPairRecorder) error
		assert func(t *testing.T, f *fixture, err error)
	}

	pairs := func(key, typed string, n int, at time.Time) func(*testing.T, policy.AttemptPairRecorder) error {
		return func(t *testing.T, view policy.AttemptPairRecorder) error {
			for range n {
				if err := view.RecordFailures(t.Context(), key, typed, at); err != nil {
					return err
				}
			}

			return nil
		}
	}
	capped := func(limit int) func(*fixture) []lockout.Option {
		return func(f *fixture) []lockout.Option {
			return []lockout.Option{lockout.WithFailureStreakLimit(limit), lockout.WithObserver(f.got.observe)}
		}
	}
	streakOf := func(t *testing.T, f *fixture, key string) lockout.FailureStreak {
		t.Helper()

		s, err := f.mem.FailureStreak(t.Context(), key, lockoutNow.Add(-defaultCapRetention))
		require.NoError(t, err)

		return s
	}
	countOf := func(t *testing.T, f *fixture, key string) int {
		t.Helper()

		n, err := f.mem.FailureCount(t.Context(), key, lockoutCutoff)
		require.NoError(t, err)

		return n
	}

	cases := []testCase{
		{
			name: "the pair is one store call",
			mock: func(s *MockStore) {
				s.EXPECT().RecordFailuresUntil(gomock.Any(), accountStored, adaStored, lockoutNow, gomock.Any()).Return(nil).Times(1)
			},
			act: pairs(accountStored, adaStored, 1, lockoutNow),
			assert: func(t *testing.T, _ *fixture, err error) {
				require.NoError(t, err)
			},
		},
		{
			name: "under a cap the key's streak is added to and the typed identifier's is not",
			opts: capped(20),
			mock: func(s *MockStore) {
				gomock.InOrder(
					s.EXPECT().AddStreakFailure(gomock.Any(), accountStored, lockoutNow,
						lockoutNow.Add(-defaultCapRetention), 20, gomock.Any()).Return(lockout.FailureStreak{Failures: 1, Newest: lockoutNow}, false, nil),
					s.EXPECT().RecordFailuresUntil(gomock.Any(), accountStored, adaStored, lockoutNow, gomock.Any()).Return(nil),
					s.EXPECT().FailureCount(gomock.Any(), accountStored, gomock.Any()).Return(1, nil),
				)
			},
			act: pairs(accountStored, adaStored, 1, lockoutNow),
			assert: func(t *testing.T, _ *fixture, err error) {
				require.NoError(t, err)
			},
		},
		{
			name: "a cap holds the account and never the identifier as typed",
			opts: capped(6),
			act:  pairs(accountStored, adaStored, 6, lockoutNow),
			assert: func(t *testing.T, f *fixture, err error) {
				require.NoError(t, err)
				assert.True(t, streakOf(t, f, accountStored).Held(), "the account is not held")
				assert.Equal(t, 6, streakOf(t, f, accountStored).Failures)
				assert.Zero(t, streakOf(t, f, adaStored), "the identifier as typed has a streak")
				assert.Equal(t, 6, countOf(t, f, adaStored), "the identifier as typed is counted in its window")
				assert.Equal(t, []lockout.Report{
					{Key: account, Kind: lockout.ReportLocked, Failures: 5, At: lockoutNow},
					{Key: account, Kind: lockout.ReportHeld, Failures: 6, At: lockoutNow},
				}, f.got.all())
			},
		},
		{
			name: "a pair of equal keys under a cap is one failure",
			opts: capped(6),
			act:  pairs(adaStored, adaStored, 6, lockoutNow),
			assert: func(t *testing.T, f *fixture, err error) {
				require.NoError(t, err)
				assert.Equal(t, 6, streakOf(t, f, adaStored).Failures)
				assert.Equal(t, 6, countOf(t, f, adaStored))
				assert.Equal(t, []lockout.Report{
					{Key: adaKey, Kind: lockout.ReportLocked, Failures: 5, At: lockoutNow},
					{Key: adaKey, Kind: lockout.ReportHeld, Failures: 6, At: lockoutNow},
				}, f.got.all())
			},
		},
		{
			name: "the key's lock is reported as a security event once",
			opts: func(f *fixture) []lockout.Option {
				return []lockout.Option{lockout.WithSecurityEvents(f.events.sink)}
			},
			act: pairs(accountStored, adaStored, 6, lockoutNow),
			assert: func(t *testing.T, f *fixture, err error) {
				require.NoError(t, err)
				// lockEvents carries no user: an event that named the account
				// would not equal it.
				assert.Equal(t, lockEvents(lockoutNow, ""), f.events.all())
			},
		},
		{
			name: "a zero instant is recorded at the policy's clock",
			mock: func(s *MockStore) {
				s.EXPECT().RecordFailuresUntil(gomock.Any(), accountStored, adaStored, lockoutNow, gomock.Any()).Return(nil).Times(1)
			},
			act: pairs(accountStored, adaStored, 1, time.Time{}),
			assert: func(t *testing.T, _ *fixture, err error) {
				require.NoError(t, err)
			},
		},
		{
			// The store wrote the key and dropped the identifier as typed: the
			// key's failure is recorded, so its transitions are reported, and the
			// store's error is returned for the caller to log.
			name: "a dropped typed record is a recorded failure for the key",
			opts: func(f *fixture) []lockout.Option {
				return []lockout.Option{lockout.WithObserver(f.got.observe)}
			},
			mock: func(s *MockStore) {
				gomock.InOrder(
					s.EXPECT().RecordFailuresUntil(gomock.Any(), accountStored, adaStored, lockoutNow, gomock.Any()).Return(errTypedDropped),
					s.EXPECT().FailureCount(gomock.Any(), accountStored, gomock.Any()).Return(5, nil),
				)
			},
			act: pairs(accountStored, adaStored, 1, lockoutNow),
			assert: func(t *testing.T, f *fixture, err error) {
				require.ErrorIs(t, err, lockout.ErrTypedRecordNotStored)
				require.ErrorIs(t, err, lockout.ErrAttemptStoreFull)
				assert.Equal(t, []lockout.Report{
					{Key: account, Kind: lockout.ReportLocked, Failures: 5, At: lockoutNow},
				}, f.got.all())
			},
		},
		{
			// Under a cap the streak write's own error and the dropped typed
			// record are both returned, and the key still counts.
			name: "a dropped typed record under a failing streak write returns both errors",
			opts: capped(20),
			mock: func(s *MockStore) {
				gomock.InOrder(
					s.EXPECT().AddStreakFailure(gomock.Any(), accountStored, lockoutNow,
						lockoutNow.Add(-defaultCapRetention), 20, gomock.Any()).Return(lockout.FailureStreak{}, false, errAttemptStoreDown),
					s.EXPECT().RecordFailuresUntil(gomock.Any(), accountStored, adaStored, lockoutNow, gomock.Any()).Return(errTypedDropped),
					s.EXPECT().FailureCount(gomock.Any(), accountStored, gomock.Any()).Return(5, nil),
				)
			},
			act: pairs(accountStored, adaStored, 1, lockoutNow),
			assert: func(t *testing.T, f *fixture, err error) {
				require.ErrorIs(t, err, errAttemptStoreDown)
				require.ErrorIs(t, err, lockout.ErrTypedRecordNotStored)
				assert.Equal(t, []lockout.Report{
					{Key: account, Kind: lockout.ReportLocked, Failures: 5, At: lockoutNow},
				}, f.got.all())
			},
		},
		{
			// A consumer store may return the bare sentinel, with no reason. The
			// view gives it a node of its own before joining it to the streak
			// error, so the drop that reaches a logger is never the join: no
			// direct child of the returned error is the bare sentinel.
			name: "a bare dropped typed record beside a failing streak write is not a join child",
			opts: capped(20),
			mock: func(s *MockStore) {
				gomock.InOrder(
					s.EXPECT().AddStreakFailure(gomock.Any(), accountStored, lockoutNow,
						lockoutNow.Add(-defaultCapRetention), 20, gomock.Any()).Return(lockout.FailureStreak{}, false, errAttemptStoreDown),
					s.EXPECT().RecordFailuresUntil(gomock.Any(), accountStored, adaStored, lockoutNow, gomock.Any()).Return(lockout.ErrTypedRecordNotStored),
					s.EXPECT().FailureCount(gomock.Any(), accountStored, gomock.Any()).Return(5, nil),
				)
			},
			act: pairs(accountStored, adaStored, 1, lockoutNow),
			assert: func(t *testing.T, _ *fixture, err error) {
				require.ErrorIs(t, err, errAttemptStoreDown)
				require.ErrorIs(t, err, lockout.ErrTypedRecordNotStored)
				assert.NotEqual(t, lockout.ErrTypedRecordNotStored, err, "the drop is the sentinel itself")

				joined, ok := err.(interface{ Unwrap() []error })
				require.True(t, ok, "the two failures are joined")
				for _, child := range joined.Unwrap() {
					assert.NotEqual(t, lockout.ErrTypedRecordNotStored, child,
						"a bare sentinel beside the streak error reads as the whole join being the drop")
				}
			},
		},
		{
			// A consumer store may return a type that matches the sentinel
			// through Is and has no Unwrap. The view gives every drop a node of
			// its own, so no direct child of the returned join is a leaf that
			// matches the sentinel: a logger reads such a child as the whole
			// join being the drop.
			name: "an Is-only dropped typed record beside a failing streak write is not a join child",
			opts: capped(20),
			mock: func(s *MockStore) {
				gomock.InOrder(
					s.EXPECT().AddStreakFailure(gomock.Any(), accountStored, lockoutNow,
						lockoutNow.Add(-defaultCapRetention), 20, gomock.Any()).Return(lockout.FailureStreak{}, false, errAttemptStoreDown),
					s.EXPECT().RecordFailuresUntil(gomock.Any(), accountStored, adaStored, lockoutNow, gomock.Any()).Return(isOnlyDrop{}),
					s.EXPECT().FailureCount(gomock.Any(), accountStored, gomock.Any()).Return(5, nil),
				)
			},
			act: pairs(accountStored, adaStored, 1, lockoutNow),
			assert: func(t *testing.T, _ *fixture, err error) {
				require.ErrorIs(t, err, errAttemptStoreDown)
				require.ErrorIs(t, err, lockout.ErrTypedRecordNotStored)

				joined, ok := err.(interface{ Unwrap() []error })
				require.True(t, ok, "the two failures are joined")
				for _, child := range joined.Unwrap() {
					_, multi := child.(interface{ Unwrap() []error })
					_, single := child.(interface{ Unwrap() error })
					assert.False(t, !multi && !single && errors.Is(child, lockout.ErrTypedRecordNotStored),
						"a leaf drop beside the streak error reads as the whole join being the drop: %T", child)
				}
			},
		},
		{
			// A real full memory store that holds the account: the key counts
			// toward its lock however many new typed identifiers are dropped.
			name: "a full memory store holding the key locks it while dropping each new typed identifier",
			opts: func(f *fixture) []lockout.Option {
				return []lockout.Option{lockout.WithObserver(f.got.observe)}
			},
			mem: func() *lockout.MemoryAttemptStore {
				return must.Must(lockout.NewMemoryAttemptStore(lockout.WithAttemptStoreMaxIdentifiers(1)))
			},
			act: func(t *testing.T, view policy.AttemptPairRecorder) error {
				var errs []error
				for i := range 5 {
					typed := policy.IdentifierKey(fmt.Sprintf("variant-%d", i)).String()
					errs = append(errs, view.RecordFailures(t.Context(), accountStored, typed, lockoutNow))
				}

				return errors.Join(errs...)
			},
			assert: func(t *testing.T, f *fixture, err error) {
				// The first pair fills the store with the key; each later one
				// drops its new typed identifier.
				require.ErrorIs(t, err, lockout.ErrTypedRecordNotStored)
				assert.Equal(t, 5, countOf(t, f, accountStored))
				assert.Equal(t, []lockout.Report{
					{Key: account, Kind: lockout.ReportLocked, Failures: 5, At: lockoutNow},
				}, f.got.all())
			},
		},
		{
			name: "the store's error comes back as itself and nothing is reported",
			opts: func(f *fixture) []lockout.Option {
				return []lockout.Option{lockout.WithObserver(f.got.observe)}
			},
			mock: func(s *MockStore) {
				s.EXPECT().RecordFailuresUntil(gomock.Any(), accountStored, adaStored, lockoutNow, gomock.Any()).Return(errAttemptStoreDown)
			},
			act: pairs(accountStored, adaStored, 1, lockoutNow),
			assert: func(t *testing.T, f *fixture, err error) {
				assert.True(t, err == errAttemptStoreDown, "got %v, want the store's own error", err) //nolint:errorlint // identity is the point
				assert.Empty(t, f.got.all())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := &fixture{events: &eventLog{}, got: &reportLog{}}
			if tc.mock != nil {
				m := NewMockStore(gomock.NewController(t))
				tc.mock(m)
				f.store = m
			} else {
				f.mem = must.Must(lockout.NewMemoryAttemptStore())
				if tc.mem != nil {
					f.mem = tc.mem()
				}
				f.store = f.mem
			}
			opts := []lockout.Option{lockout.WithAttemptStore(f.store)}
			if tc.opts != nil {
				opts = append(opts, tc.opts(f)...)
			}
			p := lockoutWith(t, opts...)

			view, ok := p.Attempts().(policy.AttemptPairRecorder)
			require.True(t, ok, "the view does not record pairs")

			tc.assert(t, f, tc.act(t, view))
		})
	}
}
