package lockout_test

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// failFixture is a policy over an in-memory store, with the observer's reports
// and the security events it emitted collected for the assertions.
type failFixture struct {
	p       *lockout.Policy
	clk     *clockwork.FakeClock
	store   *lockout.MemoryAttemptStore
	reports *reportLog
	events  *eventLog
}

// newFailFixture builds a failFixture whose policy counts in a fresh in-memory
// store, wrapped by wrap when it is not nil, with opts applied last.
func newFailFixture(t *testing.T, wrap func(*lockout.MemoryAttemptStore) lockout.Store, opts ...lockout.Option) failFixture {
	t.Helper()

	f := failFixture{
		clk:     clockwork.NewFakeClockAt(lockoutNow),
		store:   must.Must(lockout.NewMemoryAttemptStore()),
		reports: &reportLog{},
		events:  &eventLog{},
	}
	var store lockout.Store = f.store
	if wrap != nil {
		store = wrap(f.store)
	}
	f.p = lockoutWith(t, append([]lockout.Option{
		lockout.WithClock(f.clk),
		lockout.WithAttemptStore(store),
		lockout.WithObserver(f.reports.observe),
		lockout.WithSecurityEvents(f.events.sink),
	}, opts...)...)

	return f
}

// streak reads adaKey's consecutive count from the fixture's store.
func (f failFixture) streak(t *testing.T) lockout.FailureStreak {
	t.Helper()

	s, err := f.store.FailureStreak(t.Context(), adaStored, lockoutNow.Add(-defaultCapRetention))
	require.NoError(t, err)

	return s
}

// next moves the fixture's clock two hours on, past the longest default wait,
// so the next charge is admitted whatever the window holds below its limit.
func (f failFixture) next() { f.clk.Advance(2 * time.Hour) }

// charge charges adaKey and requires the charge to be admitted.
func (f failFixture) charge(ctx context.Context, t *testing.T) lockout.Charge {
	t.Helper()

	c, err := f.p.Charge(ctx, adaKey, adaKey)
	require.NoError(t, err)
	require.True(t, c.Admitted, "the charge was not admitted")

	return c
}

// streakFaultStore is an in-memory store whose AddStreakFailure fails with
// err, or, when ctxStrict is set, with the error of a context that has ended,
// as a store that honours cancellation would.
type streakFaultStore struct {
	*lockout.MemoryAttemptStore

	err       error
	ctxStrict bool
}

func (s streakFaultStore) AddStreakFailure(
	ctx context.Context, key string, at, since time.Time, limit int, retainUntil time.Time,
) (lockout.FailureStreak, bool, error) {
	if s.err != nil {
		return lockout.FailureStreak{}, false, s.err
	}
	if s.ctxStrict && ctx.Err() != nil {
		return lockout.FailureStreak{}, false, ctx.Err()
	}

	return s.MemoryAttemptStore.AddStreakFailure(ctx, key, at, since, limit, retainUntil)
}

// TestPolicy_RefundedChargesDoNotHold pins that the consecutive count advances
// only on a judged-wrong password: charges that are refunded, as an abandoned
// login's are, leave the count, its hold and its reports unchanged.
func TestPolicy_RefundedChargesDoNotHold(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	f := newFailFixture(t, nil, lockout.WithFailureStreakLimit(6))

	for range 6 {
		require.NoError(t, f.p.Refund(ctx, f.charge(ctx, t)))
	}

	c, err := f.p.Charge(ctx, adaKey, adaKey)
	require.NoError(t, err, "the seventh login after six abandoned ones was refused")
	assert.True(t, c.Admitted, "the seventh login after six abandoned ones was not admitted")
	assert.Zero(t, f.streak(t), "abandoned logins advanced the consecutive count")
	assert.Empty(t, f.reports.all(), "abandoned logins were reported")
	assert.Empty(t, f.events.all(), "abandoned logins emitted security events")
}

// TestPolicy_FailAdvancesTheStreak pins Fail: it advances the consecutive
// count and reports and emits what a recorded failure does, exactly once per
// admitted charge, and refuses every charge it cannot fail, advancing nothing.
func TestPolicy_FailAdvancesTheStreak(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// wrap wraps the fixture's store, when not nil.
		wrap func(*lockout.MemoryAttemptStore) lockout.Store
		opts []lockout.Option
		// seed records failures straight into the fixture's store first.
		seed func(t *testing.T, store *lockout.MemoryAttemptStore)
		// act charges and fails through the fixture, and returns the error of
		// the Fail the case is about.
		act    func(t *testing.T, ctx context.Context, f failFixture) error
		assert func(t *testing.T, f failFixture, err error)
	}

	// A one-hour window lets each step of the fixture's clock start with an
	// empty window, so up to the threshold's worth of charges are admitted at
	// one instant.
	capped := []lockout.Option{lockout.WithFailureStreakLimit(6), lockout.WithFailureWindow(time.Hour)}
	sixth := lockoutNow.Add(12 * time.Hour)

	cases := []testCase{
		{
			name: "six judged-wrong passwords hold at the cap and report the hold once",
			opts: capped,
			act: func(t *testing.T, ctx context.Context, f failFixture) error {
				for range 6 {
					f.next()
					if err := f.p.Fail(ctx, f.charge(ctx, t)); err != nil {
						return err
					}
				}

				return nil
			},
			assert: func(t *testing.T, f failFixture, err error) {
				require.NoError(t, err)
				s := f.streak(t)
				assert.True(t, s.Held(), "six judged-wrong passwords did not hold at a cap of 6")
				assert.Equal(t, 6, s.Failures)
				assert.Equal(t, []lockout.Report{{Key: adaKey, Kind: lockout.ReportHeld, Failures: 6, At: sixth}},
					f.reports.all())
				assert.Equal(t, lockEvents(sixth, ""), f.events.all())

				f.next()
				_, err = f.p.Charge(t.Context(), adaKey, adaKey)
				require.ErrorIs(t, err, lockout.ErrAccountHeld, "the login after the hold was charged")
			},
		},
		{
			name: "the charge is not reported, and its Fail reports the lock its count reached",
			opts: []lockout.Option{lockout.WithFailureStreakLimit(50)},
			seed: failuresEndingAt(adaKey, 4, time.Hour),
			act: func(t *testing.T, ctx context.Context, f failFixture) error {
				c := f.charge(ctx, t)
				assert.Empty(t, f.reports.all(), "the charge reported before its password was judged")
				assert.Empty(t, f.events.all(), "the charge emitted before its password was judged")

				return f.p.Fail(ctx, c)
			},
			assert: func(t *testing.T, f failFixture, err error) {
				require.NoError(t, err)
				assert.Equal(t, []lockout.Report{{Key: adaKey, Kind: lockout.ReportLocked, Failures: 5, At: lockoutNow}},
					f.reports.all())
				assert.Equal(t, lockEvents(lockoutNow, ""), f.events.all())
				assert.Equal(t, 1, f.streak(t).Failures)
			},
		},
		{
			name: "a second Fail of one charge errors and advances nothing",
			opts: capped,
			act: func(t *testing.T, ctx context.Context, f failFixture) error {
				f.next()
				c := f.charge(ctx, t)
				require.NoError(t, f.p.Fail(ctx, c))
				copied := c

				return f.p.Fail(ctx, copied)
			},
			assert: func(t *testing.T, f failFixture, err error) {
				require.ErrorIs(t, err, lockout.ErrChargeSettledForTest)
				assert.Equal(t, 1, f.streak(t).Failures, "a second Fail advanced the count")
			},
		},
		{
			name: "a Fail of a refunded charge errors and advances nothing",
			opts: capped,
			act: func(t *testing.T, ctx context.Context, f failFixture) error {
				c := f.charge(ctx, t)
				require.NoError(t, f.p.Refund(ctx, c))

				return f.p.Fail(ctx, c)
			},
			assert: func(t *testing.T, f failFixture, err error) {
				require.ErrorIs(t, err, lockout.ErrChargeSettledForTest)
				assert.Zero(t, f.streak(t), "a refunded charge advanced the count")
				assert.Empty(t, f.reports.all())
			},
		},
		{
			name: "a refund of a failed charge errors and gives nothing back",
			opts: capped,
			act: func(t *testing.T, ctx context.Context, f failFixture) error {
				c := f.charge(ctx, t)
				require.NoError(t, f.p.Fail(ctx, c))

				return f.p.Refund(ctx, c)
			},
			assert: func(t *testing.T, f failFixture, err error) {
				require.ErrorIs(t, err, lockout.ErrChargeSettledForTest)
				count, cerr := f.store.FailureCount(t.Context(), adaStored, lockoutNow.Add(-time.Hour))
				require.NoError(t, cerr)
				assert.Equal(t, 1, count, "a judged-wrong password was given back")
			},
		},
		{
			name: "a Fail of the zero charge errors and advances nothing",
			opts: capped,
			act: func(_ *testing.T, ctx context.Context, f failFixture) error {
				return f.p.Fail(ctx, lockout.Charge{})
			},
			assert: func(t *testing.T, f failFixture, err error) {
				require.ErrorIs(t, err, lockout.ErrChargeNotAdmittedForTest)
				assert.Zero(t, f.streak(t))
			},
		},
		{
			name: "a Fail of a refused charge errors and advances nothing",
			opts: capped,
			seed: failuresEndingAt(adaKey, 100, 0),
			act: func(t *testing.T, ctx context.Context, f failFixture) error {
				c, err := f.p.Charge(ctx, adaKey, adaKey)
				require.ErrorIs(t, err, lockout.ErrAccountLocked)

				return f.p.Fail(ctx, c)
			},
			assert: func(t *testing.T, f failFixture, err error) {
				require.ErrorIs(t, err, lockout.ErrChargeNotAdmittedForTest)
				assert.Zero(t, f.streak(t))
			},
		},
		{
			name: "a Fail of a charge the policy did not take errors and advances nothing",
			opts: capped,
			act: func(_ *testing.T, ctx context.Context, f failFixture) error {
				return f.p.Fail(ctx, lockout.NewCharge("x"))
			},
			assert: func(t *testing.T, f failFixture, err error) {
				require.ErrorIs(t, err, lockout.ErrChargeNotIssuedForTest)
				assert.Zero(t, f.streak(t))
			},
		},
		{
			name: "a Fail of another policy's charge errors and advances nothing",
			opts: capped,
			act: func(t *testing.T, ctx context.Context, f failFixture) error {
				other := lockoutWith(t, lockout.WithAttemptStore(f.store), lockout.WithFailureStreakLimit(6))
				c, err := other.Charge(ctx, adaKey, adaKey)
				require.NoError(t, err)

				return f.p.Fail(ctx, c)
			},
			assert: func(t *testing.T, f failFixture, err error) {
				require.ErrorIs(t, err, lockout.ErrChargeNotIssuedForTest)
				assert.Zero(t, f.streak(t))
			},
		},
		{
			name: "a Fail whose caller's context has ended still counts the judged-wrong password",
			wrap: func(s *lockout.MemoryAttemptStore) lockout.Store {
				return streakFaultStore{MemoryAttemptStore: s, ctxStrict: true}
			},
			opts: capped,
			act: func(t *testing.T, ctx context.Context, f failFixture) error {
				c := f.charge(ctx, t)
				ended, cancel := context.WithCancel(ctx)
				cancel()

				return f.p.Fail(ended, c)
			},
			assert: func(t *testing.T, f failFixture, err error) {
				require.NoError(t, err)
				assert.Equal(t, 1, f.streak(t).Failures, "a caller that ended its request skipped the count")
			},
		},
		{
			name: "a store that cannot advance the count is surfaced behind fixed text, and nothing is reported",
			wrap: func(s *lockout.MemoryAttemptStore) lockout.Store {
				return streakFaultStore{MemoryAttemptStore: s, err: errAttemptStoreDown}
			},
			opts: capped,
			act: func(t *testing.T, ctx context.Context, f failFixture) error {
				return f.p.Fail(ctx, f.charge(ctx, t))
			},
			assert: func(t *testing.T, f failFixture, err error) {
				require.ErrorIs(t, err, errAttemptStoreDown)
				assert.NotContains(t, err.Error(), errAttemptStoreDown.Error(), "the store's text reached the error")
				assert.Empty(t, f.reports.all())
				assert.Empty(t, f.events.all())
			},
		},
		{
			name: "Fails racing at one below the cap set one hold and report it once",
			opts: capped,
			act: func(t *testing.T, ctx context.Context, f failFixture) error {
				for range 5 {
					f.next()
					require.NoError(t, f.p.Fail(ctx, f.charge(ctx, t)))
				}
				f.next()
				charges := make([]lockout.Charge, 5)
				for i := range charges {
					charges[i] = f.charge(ctx, t)
				}

				errs := make([]error, len(charges))
				start := make(chan struct{})
				var wg sync.WaitGroup
				for i, c := range charges {
					wg.Go(func() {
						<-start
						errs[i] = f.p.Fail(ctx, c)
					})
				}
				close(start)
				wg.Wait()

				var succeeded int
				for _, err := range errs {
					if err == nil {
						succeeded++

						continue
					}
					assert.ErrorIs(t, err, lockout.ErrAccountHeld, "a racing Fail was not refused as held")
				}
				assert.Equal(t, 1, succeeded, "exactly one Fail sets the hold")

				return nil
			},
			assert: func(t *testing.T, f failFixture, _ error) {
				assert.True(t, f.streak(t).Held())
				var held int
				for _, r := range f.reports.all() {
					if r.Kind == lockout.ReportHeld {
						held++
					}
				}
				assert.Equal(t, 1, held, "the hold was reported other than once")
				assert.Len(t, f.events.all(), 2, "the hold emitted other than one lock")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFailFixture(t, tc.wrap, tc.opts...)
			if tc.seed != nil {
				tc.seed(t, f.store)
			}
			err := tc.act(t, t.Context(), f)
			tc.assert(t, f, err)
		})
	}
}

// TestPolicy_ChargeRefusedWhenHeldMeanwhile pins that a charge admitted before
// another attempt's Fail held its identifier is refused as held at its own
// Fail, so the hold check made before charging lets no racing attempt past it.
func TestPolicy_ChargeRefusedWhenHeldMeanwhile(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	f := newFailFixture(t, nil, lockout.WithFailureStreakLimit(6), lockout.WithFailureWindow(time.Hour))
	for range 5 {
		f.next()
		require.NoError(t, f.p.Fail(ctx, f.charge(ctx, t)))
	}
	f.next()

	a := f.charge(ctx, t)
	b := f.charge(ctx, t)
	require.NoError(t, f.p.Fail(ctx, a))

	err := f.p.Fail(ctx, b)
	var locked *lockout.Error
	require.ErrorAs(t, err, &locked, "a charge whose identifier was held meanwhile was not refused")
	require.ErrorIs(t, err, lockout.ErrAccountHeld)
	assert.Zero(t, locked.Wait, "a hold carries a wait")
	assert.Len(t, f.reports.all(), 1, "the refused Fail was reported")
}

// TestCharge_FormatsWithoutIdentifiers pins that a Charge, however it is
// printed or logged, and the reference the in-memory store gives it, carry no
// identifier.
func TestCharge_FormatsWithoutIdentifiers(t *testing.T) {
	t.Parallel()

	const secret = "ada.secret@example.test"
	typed := policy.IdentifierKey(secret)
	userKey := policy.AccountKey("u-ada-secret")

	type testCase struct {
		name   string
		render func(c lockout.Charge) string
	}

	cases := []testCase{
		{name: "%v", render: func(c lockout.Charge) string { return fmt.Sprintf("%v", c) }},
		{name: "%+v", render: func(c lockout.Charge) string { return fmt.Sprintf("%+v", c) }},
		{name: "%#v", render: func(c lockout.Charge) string { return fmt.Sprintf("%#v", c) }},
		{name: "%s", render: func(c lockout.Charge) string { return fmt.Sprintf("%s", c) }},
		{name: "%q", render: func(c lockout.Charge) string { return fmt.Sprintf("%q", c) }},
		{name: "pointer %+v", render: func(c lockout.Charge) string { return fmt.Sprintf("%+v", &c) }},
		{name: "Ref", render: func(c lockout.Charge) string { return c.Ref() }},
		{name: "slog text", render: func(c lockout.Charge) string {
			var b strings.Builder
			slog.New(slog.NewTextHandler(&b, nil)).Info("charged", "charge", c)

			return b.String()
		}},
		{name: "slog json", render: func(c lockout.Charge) string {
			var b strings.Builder
			slog.New(slog.NewJSONHandler(&b, nil)).Info("charged", "charge", c)

			return b.String()
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := lockoutWith(t)
			c, err := p.Charge(t.Context(), userKey, typed)
			require.NoError(t, err)
			require.True(t, c.Admitted)

			out := tc.render(c)
			assert.NotContains(t, out, secret, "the identifier as typed was printed")
			assert.NotContains(t, out, "u-ada-secret", "the account key was printed")
		})
	}
}

// TestPolicy_FailReportsNoLockARefundedRacingChargeUndid pins that Fail judges
// its lock report from the window as it stands when it runs, not from the
// count its charge found: a racing charge that was refunded in between no
// longer counts, so a Fail whose failure leaves the identifier below the
// threshold reports no lock, while two racing charges that are both failed
// still report the lock they decide once. A window that cannot be read at Fail
// loses only the report: the failure still counts.
func TestPolicy_FailReportsNoLockARefundedRacingChargeUndid(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		wrap   func(*lockout.MemoryAttemptStore) lockout.Store
		act    func(t *testing.T, ctx context.Context, f failFixture)
		assert func(t *testing.T, ctx context.Context, f failFixture)
	}

	locked := func(f failFixture) int {
		var n int
		for _, r := range f.reports.all() {
			if r.Kind == lockout.ReportLocked || r.Kind == lockout.ReportAtWindowFailureLimit {
				n++
			}
		}

		return n
	}

	cases := []testCase{
		{
			name: "a charge refunded after a racing charge was admitted leaves that charge's Fail unlocked",
			act: func(t *testing.T, ctx context.Context, f failFixture) {
				a := f.charge(ctx, t) // finds 0
				b := f.charge(ctx, t) // finds 1: its own failure would reach the threshold
				require.NoError(t, f.p.Refund(ctx, a))
				require.NoError(t, f.p.Fail(ctx, b))
			},
			assert: func(t *testing.T, ctx context.Context, f failFixture) {
				assert.Zero(t, locked(f), "a lock was reported for an identifier that is not locked")
				assert.Empty(t, f.events.all(), "a lock was reported for an identifier that is not locked")

				c, err := f.p.Charge(ctx, adaKey, adaKey)
				require.NoError(t, err, "the identifier is locked after all")
				assert.True(t, c.Admitted)
			},
		},
		{
			name: "two racing charges both failed report the lock they decide once",
			act: func(t *testing.T, ctx context.Context, f failFixture) {
				a := f.charge(ctx, t)
				b := f.charge(ctx, t)
				require.NoError(t, f.p.Fail(ctx, a))
				require.NoError(t, f.p.Fail(ctx, b))
			},
			assert: func(t *testing.T, _ context.Context, f failFixture) {
				assert.Equal(t, 1, locked(f), "the lock was reported other than once")
				assert.Len(t, f.events.all(), 2, "the lock emitted other than one lock")
			},
		},
		{
			name: "a window that cannot be read at Fail loses the report and keeps the failure",
			wrap: func(s *lockout.MemoryAttemptStore) lockout.Store {
				return countFaultStore{MemoryAttemptStore: s}
			},
			act: func(t *testing.T, ctx context.Context, f failFixture) {
				a := f.charge(ctx, t)
				b := f.charge(ctx, t)
				require.NoError(t, f.p.Fail(ctx, a))
				require.NoError(t, f.p.Fail(ctx, b), "a lost report failed the attempt")
			},
			assert: func(t *testing.T, ctx context.Context, f failFixture) {
				assert.Zero(t, locked(f), "a report was made from a window that could not be read")
				assert.Empty(t, f.events.all())

				n, err := f.store.FailureCount(ctx, adaStored, lockoutNow.Add(-time.Hour))
				require.NoError(t, err)
				assert.Equal(t, 2, n, "the failed charges were not kept")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newFailFixture(t, tc.wrap, lockout.WithWaitThreshold(2))
			tc.act(t, t.Context(), f)
			tc.assert(t, t.Context(), f)
		})
	}
}

// countFaultStore is an in-memory store whose window count cannot be read.
type countFaultStore struct{ *lockout.MemoryAttemptStore }

func (countFaultStore) FailureCount(context.Context, string, time.Time) (int, error) {
	return 0, errAttemptStoreDown
}
