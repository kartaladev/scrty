package storetest

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// recordFailures records a failure for username at each instant.
func recordFailures(ctx context.Context, t *testing.T, s policy.AttemptStore, username string, at ...time.Time) {
	t.Helper()

	for _, when := range at {
		require.NoError(t, s.RecordFailure(ctx, username, when), "record a failure for %q at %v", username, when)
	}
}

// assertFailureCount requires username's failures strictly after since to
// number want.
func assertFailureCount(
	ctx context.Context, t *testing.T, s policy.AttemptStore, username string, since time.Time, want int,
) {
	t.Helper()

	n, err := s.FailureCount(ctx, username, since)
	require.NoError(t, err)
	assert.Equal(t, want, n, "failures of %q after %v", username, since)
}

// The attempt suite's charge values: the lockout's default rule, its threshold
// and first wait, and the instant every charge is made at.
const (
	// attemptRacers is how many callers race for one identifier.
	attemptRacers = 32

	// chargeThreshold is how many failures in the window are free; from it on
	// a charge owes chargeWait after the newest failure.
	chargeThreshold = 5
	chargeWait      = 30 * time.Second
)

// attemptChargeAt is the instant the suite charges at.
var attemptChargeAt = suiteStart.Add(2 * time.Hour)

// lockoutRule is the rule the lockout's defaults give a charge at at: below
// the threshold it is admitted, and from it on only when the newest failure is
// at least chargeWait behind at. It retains a failure for the default window.
func lockoutRule(at time.Time) lockout.ChargeRule {
	return lockout.ChargeRule{
		Since:       at.Add(-24 * time.Hour),
		RetainUntil: at.Add(24 * time.Hour),
		Admit: func(count int, newest time.Time) bool {
			return count < chargeThreshold || !newest.After(at.Add(-chargeWait))
		},
	}
}

// unstorableCanary is the text every unstorable key carries, so a refusal that
// echoes the key can be caught.
const unstorableCanary = "canary-3b8e"

// unstorableKeys are attempt keys a PostgreSQL text column cannot hold: one
// with a NUL byte, one with invalid UTF-8. A store may refuse each, or keep it
// exactly as given.
func unstorableKeys() []string {
	return []string{"name:alice\x00" + unstorableCanary, "name:alice\xff" + unstorableCanary}
}

// assertCountAsGiven requires username's failures to number want, or, for a
// store that refuses to count an identifier it cannot hold, a refusal that
// does not echo it, which then counts nothing.
func assertCountAsGiven(ctx context.Context, t *testing.T, s policy.AttemptStore, username string, want int) {
	t.Helper()

	n, err := s.FailureCount(ctx, username, suiteStart)
	if err != nil {
		assert.NotContains(t, err.Error(), unstorableCanary, "the refusal must not echo the identifier")
		assert.Zero(t, want, "an identifier that cannot be counted was expected to hold failures")

		return
	}
	assert.Equal(t, want, n, "failures of the unstorable identifier")
}

// assertNeverAltered requires that no failure was recorded under username
// altered into another identifier: stripped of its unstorable byte, or cut at
// it.
func assertNeverAltered(ctx context.Context, t *testing.T, s policy.AttemptStore, username string) {
	t.Helper()

	for _, altered := range []string{
		"name:alice", unstorableCanary, "name:alice" + unstorableCanary, "name:alice " + unstorableCanary,
		strings.ToValidUTF8(username, ""), strings.ToValidUTF8(username, "\uFFFD"),
	} {
		if altered == username {
			continue
		}
		assertFailureCount(ctx, t, s, altered, suiteStart, 0)
	}
}

// admitAll is a rule at at that admits every charge, retaining it for the
// default window.
func admitAll(at time.Time) lockout.ChargeRule {
	rule := lockoutRule(at)
	rule.Admit = func(int, time.Time) bool { return true }

	return rule
}

// seedLapsed records chargeThreshold failures for key a minute before
// attemptChargeAt, so a charge at attemptChargeAt owes no wait.
func seedLapsed(ctx context.Context, t *testing.T, s policy.AttemptStore, key string) {
	t.Helper()

	recordFailures(ctx, t, s, key, repeat(attemptChargeAt.Add(-time.Minute), chargeThreshold)...)
}

// chargeRace charges key at attemptChargeAt by the lockout's rule n times at
// once, racer i through storeFor(i), and returns how many were admitted. A
// charge that fails fails t.
func chargeRace(
	ctx context.Context, t *testing.T, n int, key string, storeFor func(i int) lockout.Store,
) int {
	t.Helper()

	ctx, cancel := context.WithTimeout(ctx, defaultRaceTimeout)
	defer cancel()

	var (
		mu       sync.Mutex
		admitted int
	)
	errs := raceAll(ctx, n, func(ctx context.Context, i int) error {
		c, err := storeFor(i).ChargeFailures(ctx, key, key, attemptChargeAt, lockoutRule(attemptChargeAt))
		if c.Admitted {
			mu.Lock()
			admitted++
			mu.Unlock()
		}

		return err
	})
	for i, err := range errs {
		require.NoError(t, err, "charge %d", i)
	}

	return admitted
}

// attemptChargeRule is RunAttemptChargeRace's rule: one charge admitted per
// lapse, out of attemptRacers.
var attemptChargeRule = raceRule{
	name:   "exactly one charge is admitted at a lapse of the wait",
	noun:   "charge",
	racers: attemptRacers,
}

// RunAttemptChargeRace holds a durable lockout.Store to the charge being one
// atomic step per identifier across store instances: for each of a few
// identifiers whose wait has just lapsed, Racers (32 by default) charges by
// the lockout's default rule race at once, alternating between harness.New's
// store and harness.NewReplica's, two instances on one database. Exactly one
// charge of each identifier must be admitted, and the identifier must then
// hold exactly one failure more than it was seeded with.
//
// Its inputs are checked as RunConsumeRace checks them; harness.PoolSize must
// be at least the racer count.
func RunAttemptChargeRace(t *testing.T, harness DurableHarness[lockout.Store]) {
	t.Helper()

	runRace(t, harness, Race[lockout.Store]{
		Records: 4,
		Seed: func(ctx context.Context, t *testing.T, s lockout.Store, i int) string {
			key := "name:charge-race-" + strconv.Itoa(i)
			seedLapsed(ctx, t, s, key)

			return key
		},
		Attempt: func(ctx context.Context, s lockout.Store, key string, _ int) (bool, error) {
			c, err := s.ChargeFailures(ctx, key, key, attemptChargeAt, lockoutRule(attemptChargeAt))

			return c.Admitted, err
		},
		Check: func(ctx context.Context, t *testing.T, s lockout.Store, key string) {
			assertFailureCount(ctx, t, s, key, suiteStart, chargeThreshold+1)
		},
	}, attemptChargeRule)
}

// RunAttemptStoreSuite checks a policy.AttemptStore against the contract the
// account-lockout policy relies on: a failure count is exact and counts
// strictly after its since, so a failure exactly as old as the window is out
// of it; failures recorded concurrently for one identifier are all counted;
// Reset clears one identifier and is not an error for one with no failures;
// identifiers are matched byte for byte, never folded; and one holding a NUL
// byte, which a PostgreSQL text column cannot hold, is either refused, with
// errors that do not echo it, or counted as given, and never altered into
// another.
//
// When the store also implements lockout.Store, the suite checks the lockout's
// charge (lockout.Store.ChargeFailures): of charges racing for one identifier
// at the moment its wait lapses exactly one is admitted and recorded; a charge
// is judged on the newest failure the store holds, not on its own instant; a
// refund removes exactly the charge's failures; a charge records the pair, one
// failure when both keys are the same; and a rule without Admit is refused.
// For a store that is only a policy.AttemptStore those cases log that they did
// not run and pass.
//
// When the store also implements lockout.AttemptReaper, the suite checks that a
// zero now is refused and deletes nothing, and that a purge removes exactly
// the failures whose retention has ended, whoever they belong to: a failure
// recorded without a rule is kept for lockout.DefaultAttemptRetention, and,
// for a lockout.Store, a charged one until its rule's RetainUntil and one
// written through RecordFailureUntil or RecordFailuresUntil until the
// retainUntil it was given, so failures of different retentions each keep
// their own. For a store without a reaper, those
// cases log that they did not run and pass, since the reaper is optional in
// the contract; under RequireReaper they fail instead. A durable store passes
// RequireReaper, as scrty's own durable adapters do, so that losing its reaper
// fails the suite instead of running fewer cases.
//
// Durable declares the store durable: the suite then also runs the cases a
// durable store alone can answer, such as a charge whose context ends being
// counted nowhere. Those cases need a lockout.Store, and fail, naming Durable,
// for a store that is not one.
//
// The race cases run within one store instance. A durable store proves its
// charge across instances on one database, through a DurableHarness, with
// RunAttemptChargeRace.
//
// newStore is called once per case and must return an empty store. The store
// takes every instant from its caller, so it needs no clock.
func RunAttemptStoreSuite(t *testing.T, newStore func(t *testing.T) policy.AttemptStore, opts ...SuiteOption) {
	t.Helper()

	cfg := newSuiteConfig(opts)
	since := suiteStart.Add(time.Hour)

	cases := []suiteCase[policy.AttemptStore]{
		{
			name: "the failure count is exact and excludes a failure recorded at since",
			assert: func(t *testing.T, ctx context.Context, s policy.AttemptStore, _ *clockwork.FakeClock) {
				recordFailures(ctx, t, s, "alice",
					since.Add(-time.Second), since, since.Add(time.Microsecond), since.Add(time.Minute))

				assertFailureCount(ctx, t, s, "alice", since, 2)
				assertFailureCount(ctx, t, s, "alice", suiteStart, 4)
				assertFailureCount(ctx, t, s, "alice", since.Add(time.Minute), 0)
			},
		},
		{
			name: "an identifier with no failures counts zero",
			assert: func(t *testing.T, ctx context.Context, s policy.AttemptStore, _ *clockwork.FakeClock) {
				recordFailures(ctx, t, s, "alice", since.Add(time.Minute))

				assertFailureCount(ctx, t, s, "bob", suiteStart, 0)
			},
		},
		{
			name: "a reset clears that identifier's failures and no other's",
			assert: func(t *testing.T, ctx context.Context, s policy.AttemptStore, _ *clockwork.FakeClock) {
				recordFailures(ctx, t, s, "alice", since.Add(time.Minute), since.Add(2*time.Minute))
				recordFailures(ctx, t, s, "bob", since.Add(time.Minute))

				require.NoError(t, s.Reset(ctx, "alice"))

				assertFailureCount(ctx, t, s, "alice", suiteStart, 0)
				assertFailureCount(ctx, t, s, "bob", suiteStart, 1)
			},
		},
		{
			name: "resetting an identifier with no failures is not an error",
			assert: func(t *testing.T, ctx context.Context, s policy.AttemptStore, _ *clockwork.FakeClock) {
				require.NoError(t, s.Reset(ctx, "nobody"))

				recordFailures(ctx, t, s, "nobody", since.Add(time.Minute))
				assertFailureCount(ctx, t, s, "nobody", suiteStart, 1)
			},
		},
		{
			name: "identifiers differing only in case or spacing are distinct",
			assert: func(t *testing.T, ctx context.Context, s policy.AttemptStore, _ *clockwork.FakeClock) {
				recordFailures(ctx, t, s, "alice", since.Add(time.Minute))
				recordFailures(ctx, t, s, "Alice", since.Add(time.Minute), since.Add(2*time.Minute))
				recordFailures(ctx, t, s, "alice ", since.Add(time.Minute), since.Add(2*time.Minute),
					since.Add(3*time.Minute))

				assertFailureCount(ctx, t, s, "alice", suiteStart, 1)
				assertFailureCount(ctx, t, s, "Alice", suiteStart, 2)
				assertFailureCount(ctx, t, s, "alice ", suiteStart, 3)

				require.NoError(t, s.Reset(ctx, "alice"))
				assertFailureCount(ctx, t, s, "alice", suiteStart, 0)
				assertFailureCount(ctx, t, s, "Alice", suiteStart, 2)
				assertFailureCount(ctx, t, s, "alice ", suiteStart, 3)
			},
		},
		{
			// The identifier is the caller's, matched exactly as given, but a
			// PostgreSQL text column cannot hold a NUL byte. A store may refuse
			// one, with errors that do not echo it, or keep it exactly; it may
			// never alter it into another identifier.
			name: "a username holding a NUL byte is refused or counted as given, never altered",
			assert: func(t *testing.T, ctx context.Context, s policy.AttemptStore, _ *clockwork.FakeClock) {
				const canary = "canary-3b8e"
				username := "alice\x00" + canary

				recordErr := s.RecordFailure(ctx, username, since.Add(time.Minute))
				n, countErr := s.FailureCount(ctx, username, suiteStart)
				if recordErr == nil {
					require.NoError(t, countErr, "a recorded identifier must be countable")
					assert.Equal(t, 1, n, "the recorded failure counts under the identifier given")
				} else {
					assert.NotContains(t, recordErr.Error(), canary, "the refusal must not echo the identifier")
					if countErr != nil {
						assert.NotContains(t, countErr.Error(), canary, "the refusal must not echo the identifier")
					} else {
						assert.Zero(t, n, "a refused failure must not count")
					}
				}

				for _, altered := range []string{"alice", canary, "alice" + canary, "alice " + canary} {
					assertFailureCount(ctx, t, s, altered, suiteStart, 0)
				}
			},
		},
		{
			name: "failures recorded concurrently for one identifier are all counted",
			assert: func(t *testing.T, ctx context.Context, s policy.AttemptStore, _ *clockwork.FakeClock) {
				raceCtx, cancel := context.WithTimeout(ctx, defaultRaceTimeout)
				defer cancel()
				errs := raceAll(raceCtx, attemptRacers, func(ctx context.Context, i int) error {
					return s.RecordFailure(ctx, "alice", since.Add(time.Duration(i)*time.Microsecond))
				})
				for i, err := range errs {
					require.NoError(t, err, "racer %d", i)
				}

				assertFailureCount(ctx, t, s, "alice", suiteStart, attemptRacers)
			},
		},
		optionalCase("", "racing charges at the moment a wait lapses admit and record exactly one",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, ls lockout.Store, _ *clockwork.FakeClock) {
				seedLapsed(ctx, t, s, "alice")

				admitted := chargeRace(ctx, t, attemptRacers, "alice", func(int) lockout.Store { return ls })

				assert.Equal(t, 1, admitted, "charges admitted at one lapse")
				assertFailureCount(ctx, t, s, "alice", suiteStart, chargeThreshold+1)
			}),
		optionalCase("", "a charge is judged on the newest failure stored, not on its own earlier instant",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, ls lockout.Store, _ *clockwork.FakeClock) {
				recordFailures(ctx, t, s, "alice", repeat(attemptChargeAt.Add(-time.Hour), chargeThreshold-1)...)
				recordFailures(ctx, t, s, "alice", attemptChargeAt.Add(10*time.Second))

				c, err := ls.ChargeFailures(ctx, "alice", "alice", attemptChargeAt, lockoutRule(attemptChargeAt))
				require.NoError(t, err)
				assert.False(t, c.Admitted, "a charge whose clock lags the stored newest failure was admitted")
				assertFailureCount(ctx, t, s, "alice", suiteStart, chargeThreshold)
			}),
		optionalCase("", "a refund removes exactly the failures its charge recorded",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, ls lockout.Store, _ *clockwork.FakeClock) {
				seedLapsed(ctx, t, s, "alice")
				recordFailures(ctx, t, s, "alice", attemptChargeAt.Add(-time.Minute))
				recordFailures(ctx, t, s, "name:alice", attemptChargeAt)

				c, err := ls.ChargeFailures(ctx, "alice", "name:alice", attemptChargeAt, admitAll(attemptChargeAt))
				require.NoError(t, err)
				require.True(t, c.Admitted)
				assertFailureCount(ctx, t, s, "alice", suiteStart, chargeThreshold+2)
				assertFailureCount(ctx, t, s, "name:alice", suiteStart, 2)

				require.NoError(t, ls.Refund(ctx, c))
				assertFailureCount(ctx, t, s, "alice", suiteStart, chargeThreshold+1)
				assertFailureCount(ctx, t, s, "name:alice", suiteStart, 1)

				require.NoError(t, ls.Refund(ctx, c), "a second refund of one charge")
				require.NoError(t, ls.Refund(ctx, lockout.Charge{}), "a refund of a charge never admitted")
				assertFailureCount(ctx, t, s, "alice", suiteStart, chargeThreshold+1)
				assertFailureCount(ctx, t, s, "name:alice", suiteStart, 1)
			}),
		optionalCase("", "a charge records the pair, and one failure when both keys are the same",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, ls lockout.Store, _ *clockwork.FakeClock) {
				c, err := ls.ChargeFailures(ctx, "user:u-alice", "name:alice", attemptChargeAt, admitAll(attemptChargeAt))
				require.NoError(t, err)
				require.True(t, c.Admitted)
				c, err = ls.ChargeFailures(ctx, "name:bob", "name:bob", attemptChargeAt, admitAll(attemptChargeAt))
				require.NoError(t, err)
				require.True(t, c.Admitted)

				assertFailureCount(ctx, t, s, "user:u-alice", suiteStart, 1)
				assertFailureCount(ctx, t, s, "name:alice", suiteStart, 1)
				assertFailureCount(ctx, t, s, "name:bob", suiteStart, 1)
			}),
		optionalCase("", "a charge for a key the store cannot hold is refused and writes nothing, or is charged as given",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, ls lockout.Store, _ *clockwork.FakeClock) {
				for i, key := range unstorableKeys() {
					typed := "name:typed-" + strconv.Itoa(i)

					c, err := ls.ChargeFailures(ctx, key, typed, attemptChargeAt, admitAll(attemptChargeAt))
					if err != nil {
						assert.NotErrorIs(t, err, lockout.ErrTypedRecordNotStored,
							"a key the store cannot hold was reported as a dropped identifier as typed")
						assert.NotContains(t, err.Error(), unstorableCanary, "the refusal must not echo the key")
						assert.False(t, c.Admitted, "a refused charge was admitted")
						assertFailureCount(ctx, t, s, typed, suiteStart, 0)
						t.Logf("key %d refused: nothing may be written", i)
					} else {
						assert.True(t, c.Admitted, "a charge the rule admitted was not admitted")
						assertCountAsGiven(ctx, t, s, key, 1)
						assertFailureCount(ctx, t, s, typed, suiteStart, 1)
						t.Logf("key %d charged as given", i)
					}
					assertNeverAltered(ctx, t, s, key)
				}
			}),
		optionalCase("",
			"an identifier as typed the store cannot hold is dropped and the key charged alone, or charged as given, and a refund removes exactly the charge",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, ls lockout.Store, _ *clockwork.FakeClock) {
				for i, typed := range unstorableKeys() {
					key := "user:u-alice-" + strconv.Itoa(i)
					recordFailures(ctx, t, s, key, attemptChargeAt.Add(-time.Minute))

					c, err := ls.ChargeFailures(ctx, key, typed, attemptChargeAt, admitAll(attemptChargeAt))
					require.True(t, c.Admitted, "the key's failure was not charged")
					if err != nil {
						require.ErrorIs(t, err, lockout.ErrTypedRecordNotStored)
						assert.NotContains(t, err.Error(), unstorableCanary, "the drop must not echo the identifier")
						assertCountAsGiven(ctx, t, s, typed, 0)
						t.Logf("identifier %d dropped: the charge holds the key's failure alone", i)
					} else {
						assertCountAsGiven(ctx, t, s, typed, 1)
						t.Logf("identifier %d charged as given", i)
					}
					assertFailureCount(ctx, t, s, key, suiteStart, 2)

					require.NoError(t, ls.Refund(ctx, c))
					assertFailureCount(ctx, t, s, key, suiteStart, 1)
					assertCountAsGiven(ctx, t, s, typed, 0)
					assertNeverAltered(ctx, t, s, typed)
				}
			}),
		optionalCase("", "a refund of a charge the store did not take errors and deletes nothing",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, ls lockout.Store, _ *clockwork.FakeClock) {
				recordFailures(ctx, t, s, "name:alice", attemptChargeAt.Add(-time.Minute))
				c, err := ls.ChargeFailures(ctx, "name:alice", "name:alice", attemptChargeAt, admitAll(attemptChargeAt))
				require.NoError(t, err)
				require.True(t, c.Admitted)

				other, err := lockout.NewMemoryAttemptStore()
				require.NoError(t, err)
				foreign, err := other.ChargeFailures(ctx, "name:alice", "name:alice", attemptChargeAt, admitAll(attemptChargeAt))
				require.NoError(t, err)
				require.True(t, foreign.Admitted)

				for name, bad := range map[string]lockout.Charge{
					"a reference no store wrote":   lockout.NewCharge("x"),
					"a reference of three charges": lockout.NewCharge(strings.Join([]string{c.Ref(), c.Ref(), c.Ref()}, ",")),
					"another store's charge":       foreign,
				} {
					assert.Error(t, ls.Refund(ctx, bad), "%s was refunded", name)
					assertFailureCount(ctx, t, s, "name:alice", suiteStart, 2)
				}

				require.NoError(t, ls.Refund(ctx, c), "the store's own charge")
				assertFailureCount(ctx, t, s, "name:alice", suiteStart, 1)
			}),
		optionalCase("", "a charge whose rule has no Admit is refused and records nothing",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, ls lockout.Store, _ *clockwork.FakeClock) {
				rule := admitAll(attemptChargeAt)
				rule.Admit = nil

				c, err := ls.ChargeFailures(ctx, "alice", "alice", attemptChargeAt, rule)
				require.Error(t, err)
				assert.False(t, c.Admitted)
				assertFailureCount(ctx, t, s, "alice", suiteStart, 0)
			}),
		optionalCase(
			cfg.reaperDemand(),
			"a purge with a zero now is refused and deletes nothing",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, reaper lockout.AttemptReaper, _ *clockwork.FakeClock) {
				recordFailures(ctx, t, s, "alice", suiteStart, since)

				n, err := reaper.DeleteExpiredAttempts(ctx, time.Time{})
				require.ErrorIs(t, err, lockout.ErrRetainSinceRequired)
				assert.Zero(t, n)
				assertFailureCount(ctx, t, s, "alice", suiteStart.Add(-time.Second), 2)
			},
		),
		optionalCase(
			cfg.reaperDemand(),
			"a purge removes exactly the failures whose retention has ended, for every identifier",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, reaper lockout.AttemptReaper, _ *clockwork.FakeClock) {
				// Recorded without a rule, each is kept for the default
				// retention: the purge at since plus that retention removes
				// the failures at or before since, and keeps the one a
				// microsecond later.
				recordFailures(ctx, t, s, "alice", since.Add(-time.Second), since, since.Add(time.Microsecond))
				recordFailures(ctx, t, s, "bob", since.Add(-time.Minute))

				n, err := reaper.DeleteExpiredAttempts(ctx, since.Add(lockout.DefaultAttemptRetention))
				require.NoError(t, err)
				assert.Equal(t, 3, n, "the failures whose retention ended at or before now")

				assertFailureCount(ctx, t, s, "alice", suiteStart, 1)
				assertFailureCount(ctx, t, s, "bob", suiteStart, 0)
			},
		),
		optionalCase(
			cfg.reaperDemand(),
			"failures charged with two retentions each keep their own through a purge",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, reaper lockout.AttemptReaper, _ *clockwork.FakeClock) {
				ls, ok := s.(lockout.Store)
				if !ok {
					t.Logf("store does not implement lockout.Store: case not run")
					return
				}

				hourly, daily := admitAll(attemptChargeAt), admitAll(attemptChargeAt)
				hourly.RetainUntil = attemptChargeAt.Add(time.Hour)
				daily.RetainUntil = attemptChargeAt.Add(48 * time.Hour)
				for key, rule := range map[string]lockout.ChargeRule{"name:hourly": hourly, "name:daily": daily} {
					c, err := ls.ChargeFailures(ctx, key, key, attemptChargeAt, rule)
					require.NoError(t, err)
					require.True(t, c.Admitted)
				}
				recordFailures(ctx, t, s, "name:plain", attemptChargeAt)

				n, err := reaper.DeleteExpiredAttempts(ctx, hourly.RetainUntil.Add(-time.Microsecond))
				require.NoError(t, err)
				assert.Zero(t, n, "a purge before any retention ended removed a failure")

				n, err = reaper.DeleteExpiredAttempts(ctx, attemptChargeAt.Add(2*time.Hour))
				require.NoError(t, err)
				assert.Equal(t, 1, n, "only the hourly failure's retention has ended")
				assertFailureCount(ctx, t, s, "name:hourly", suiteStart, 0)
				assertFailureCount(ctx, t, s, "name:daily", suiteStart, 1)
				assertFailureCount(ctx, t, s, "name:plain", suiteStart, 1)

				n, err = reaper.DeleteExpiredAttempts(ctx, attemptChargeAt.Add(lockout.DefaultAttemptRetention))
				require.NoError(t, err)
				assert.Equal(t, 1, n, "the failure recorded without a rule is kept for the default retention")
				assertFailureCount(ctx, t, s, "name:daily", suiteStart, 1)
			},
		),
		optionalCase(
			cfg.reaperDemand(),
			"failures written with their own retention each keep it through a purge",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, reaper lockout.AttemptReaper, _ *clockwork.FakeClock) {
				ls, ok := s.(lockout.Store)
				if !ok {
					t.Logf("store does not implement lockout.Store: case not run")
					return
				}

				// A 15-minute window's failure, and a pair kept for a 48-hour
				// window: each is kept for exactly its own retention, shorter
				// and longer than the default.
				short, long := attemptChargeAt.Add(15*time.Minute), attemptChargeAt.Add(48*time.Hour)
				require.NoError(t, ls.RecordFailureUntil(ctx, "name:short", attemptChargeAt, short))
				require.NoError(t, ls.RecordFailuresUntil(ctx, "user:long", "name:long", attemptChargeAt, long))
				require.NoError(t, ls.RecordFailuresUntil(ctx, "name:same", "name:same", attemptChargeAt, long))
				assertFailureCount(ctx, t, s, "name:same", suiteStart, 1)

				n, err := reaper.DeleteExpiredAttempts(ctx, short.Add(-time.Microsecond))
				require.NoError(t, err)
				assert.Zero(t, n, "a purge before any retention ended removed a failure")

				n, err = reaper.DeleteExpiredAttempts(ctx, short)
				require.NoError(t, err)
				assert.Equal(t, 1, n, "the 15-minute failure goes exactly at its retention")
				assertFailureCount(ctx, t, s, "name:short", suiteStart, 0)

				// Past the default retention, the 48-hour pair is still kept.
				n, err = reaper.DeleteExpiredAttempts(ctx, attemptChargeAt.Add(30*time.Hour))
				require.NoError(t, err)
				assert.Zero(t, n, "a failure kept for 48 hours was removed after 30")
				assertFailureCount(ctx, t, s, "user:long", suiteStart, 1)
				assertFailureCount(ctx, t, s, "name:long", suiteStart, 1)

				n, err = reaper.DeleteExpiredAttempts(ctx, long)
				require.NoError(t, err)
				assert.Equal(t, 3, n, "the pair and the single 48-hour failure go at their retention")
			},
		),
		optionalCase(
			cfg.reaperDemand(),
			"a failure written with a zero retention is recorded and counted, and the next purge removes it",
			func(t *testing.T, ctx context.Context, s policy.AttemptStore, reaper lockout.AttemptReaper, _ *clockwork.FakeClock) {
				ls, ok := s.(lockout.Store)
				if !ok {
					t.Logf("store does not implement lockout.Store: case not run")
					return
				}

				// The caller's obligation is a retention after at, and the
				// store does not refuse one that breaks it: the failure is
				// written and counted, as AddStreakFailure takes its own.
				require.NoError(t, ls.RecordFailureUntil(ctx, "name:zero-retention", attemptChargeAt, time.Time{}))
				assertFailureCount(ctx, t, s, "name:zero-retention", suiteStart, 1)

				n, err := reaper.DeleteExpiredAttempts(ctx, attemptChargeAt)
				require.NoError(t, err)
				assert.Equal(t, 1, n, "the failure kept until the zero time outlived the next purge")
				assertFailureCount(ctx, t, s, "name:zero-retention", suiteStart, 0)
			},
		),
	}

	if cfg.durable {
		cases = append(cases,
			cancelledChargeCase("a charge whose context ended before it ran writes nothing",
				func(ctx context.Context) context.Context {
					cctx, cancel := context.WithCancel(ctx)
					cancel()
					return cctx
				},
				func(context.CancelFunc) func(int, time.Time) bool { return func(int, time.Time) bool { return true } }),
			// The context ends inside Admit, with the key locked and the window
			// read. A database driver meets the ended context at the insert, so
			// this row does not reach the commit-time path.
			cancelledChargeCase("a charge whose context ended once it was admitted rolls back",
				nil,
				func(cancel context.CancelFunc) func(int, time.Time) bool {
					return func(int, time.Time) bool { cancel(); return true }
				}),
		)
	}

	runSuite(t, cases, withoutClock(newStore))
}

// cancelledChargeCase is a durable-store case: a charge whose context ends
// reports the context's error, admits nothing, and leaves no failure counted.
// ctxFor ends the charge's context before it runs (nil leaves it alone); admit
// builds the rule's Admit from the cancel of the charge's context.
func cancelledChargeCase(
	name string, ctxFor func(context.Context) context.Context,
	admit func(cancel context.CancelFunc) func(int, time.Time) bool,
) suiteCase[policy.AttemptStore] {
	return optionalCase(optionDurable, name,
		func(t *testing.T, ctx context.Context, s policy.AttemptStore, ls lockout.Store, _ *clockwork.FakeClock) {
			chargeCtx := ctx
			if ctxFor != nil {
				chargeCtx = ctxFor(chargeCtx)
			}
			chargeCtx, cancel := context.WithCancel(chargeCtx)
			defer cancel()

			c, err := ls.ChargeFailures(chargeCtx, "alice", "alice", attemptChargeAt, lockout.ChargeRule{
				Since: attemptChargeAt.Add(-time.Hour), RetainUntil: attemptChargeAt.Add(time.Hour), Admit: admit(cancel),
			})
			require.ErrorIs(t, err, context.Canceled)
			assert.False(t, c.Admitted)
			assertFailureCount(ctx, t, s, "alice", suiteStart, 0)
		})
}
