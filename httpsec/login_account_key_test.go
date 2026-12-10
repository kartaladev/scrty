package httpsec_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// emailLoginAdaID is ada's user identifier, the account key her failures are
// judged under.
const emailLoginAdaID identity.UserID = "u-1"

// acctKey is the attempt key's text for the account id.
func acctKey(id identity.UserID) string { return policy.AccountKey(id).String() }

// failuresUnder counts the failures recorded under key in the last hour.
func failuresUnder(t *testing.T, store policy.AttemptStore, key string) int {
	t.Helper()

	n, err := store.FailureCount(t.Context(), key, time.Now().Add(-time.Hour))
	require.NoError(t, err)

	return n
}

// TestLogin_ResolvesBeforeLockout pins that both password endpoints resolve
// the identifier through the provider before the pre-authentication phase,
// with or without login by email: one load per attempt, a found account
// judged and counted under its account key and the identifier as typed
// counted for the automation challenge, and a lookup that fails refused as
// unavailable after one decoy, with the lockout never consulted and nothing
// written to any attempt store.
func TestLogin_ResolvesBeforeLockout(t *testing.T) {
	t.Parallel()

	errUsersDown := errors.New("test: user store connection refused")

	type testCase struct {
		name       string
		endpoint   emailLoginEndpoint
		emailLogin bool
		identifier string
		// strictStore puts the lockout over a store mock that expects no
		// call, so any read or write of lockout state fails the row.
		strictStore bool
		expect      func(f *emailLoginFixture)
		assert      func(t *testing.T, f *emailLoginFixture, out served)
	}

	var cases []testCase
	for _, ep := range emailLoginEndpoints {
		cases = append(cases,
			testCase{
				name: ep.name + ": one load without login by email, counted under the account", endpoint: ep,
				identifier: emailLoginUsername,
				expect: func(f *emailLoginFixture) {
					f.users.EXPECT().LoadByUsername(gomock.Any(), emailLoginUsername).Return(emailLoginAda(), nil).Times(1)
				},
				assert: func(t *testing.T, f *emailLoginFixture, out served) {
					require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed)
					assert.Equal(t, int32(1), f.matched.Load(), "verified against ada's hash, once")
					assert.Zero(t, f.referenced.Load())
					assert.Equal(t, 1, failuresUnder(t, f.attempts, acctKey(emailLoginAdaID)), "judged and counted under the account")
					assert.Equal(t, 1, failuresUnder(t, f.attempts, identKey(emailLoginUsername)),
						"the identifier as typed is counted for the automation challenge")
				},
			},
			testCase{
				name: ep.name + ": lookup fails before the lockout, nothing consulted or recorded", endpoint: ep,
				identifier: emailLoginUsername, strictStore: true,
				expect: func(f *emailLoginFixture) {
					f.users.EXPECT().LoadByUsername(gomock.Any(), emailLoginUsername).Return(nil, errUsersDown).Times(1)
				},
				assert: func(t *testing.T, f *emailLoginFixture, out served) {
					require.ErrorIs(t, out.err, authenticate.ErrUnavailable)
					assert.NotErrorIs(t, out.err, errUsersDown, "the store's own error stays inside the provider")
					assert.Equal(t, int32(1), f.referenced.Load(), "one decoy verification")
					assert.Zero(t, f.matched.Load())
				},
			},
			testCase{
				name: ep.name + ": an account without a user identifier is counted under the identifier", endpoint: ep,
				identifier: emailLoginUsername,
				expect: func(f *emailLoginFixture) {
					idless := emailLoginAda()
					idless.ID = ""
					f.users.EXPECT().LoadByUsername(gomock.Any(), emailLoginUsername).Return(idless, nil).Times(1)
				},
				assert: func(t *testing.T, f *emailLoginFixture, out served) {
					require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed)
					assert.Equal(t, int32(1), f.referenced.Load(), "refused as an unknown identifier is")
					assert.Zero(t, f.matched.Load())
					assert.Equal(t, 1, failuresUnder(t, f.attempts, identKey(emailLoginUsername)))
					assert.Zero(t, failuresUnder(t, f.attempts, policy.AccountKeyPrefix), "never the shared key user:")
				},
			},
		)
	}

	// Basic cannot carry a colon in the username, so the key-shaped identifier
	// is presented to form login alone.
	cases = append(cases,
		testCase{
			name: "form login: an identifier shaped like an account key is an identifier", endpoint: emailLoginEndpoints[0],
			identifier: policy.AccountKeyPrefix + string(emailLoginAdaID),
			expect: func(f *emailLoginFixture) {
				f.users.EXPECT().LoadByUsername(gomock.Any(), policy.AccountKeyPrefix+string(emailLoginAdaID)).
					Return(nil, identity.ErrUserNotFound).Times(1)
			},
			assert: func(t *testing.T, f *emailLoginFixture, out served) {
				require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed)
				assert.Equal(t, 1, failuresUnder(t, f.attempts, "name:user:"+string(emailLoginAdaID)))
				assert.Zero(t, failuresUnder(t, f.attempts, acctKey(emailLoginAdaID)), "the account is never touched")
			},
		},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var lockOpts []lockout.Option
			if tc.strictStore {
				lockOpts = append(lockOpts, lockout.WithAttemptStore(NewMockLockoutStore(gomock.NewController(t))))
			}

			// Strict loaders: any lookup the row does not expect fails it.
			f := newEmailLoginFixture(t, append([]lockout.Option{lockout.WithSliding(5, time.Hour)}, lockOpts...)...)
			tc.expect(f)
			c := f.chain(t, tc.emailLogin)

			tc.assert(t, f, tc.endpoint.present(t, c, tc.identifier, emailLoginWrong))
		})
	}
}

// TestLogin_AccountLockedWhicheverIdentifier pins that five refused passwords
// lock the account they resolved to, under its account key: by its username
// alone without login by email, and by username and email sharing one budget
// with it. An identifier shaped like the account's key never reaches it.
func TestLogin_AccountLockedWhicheverIdentifier(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name       string
		endpoint   emailLoginEndpoint
		emailLogin bool
		// guesses are the five identifiers presented with a wrong password.
		guesses []string
		assert  func(t *testing.T, f *emailLoginFixture, c *httpsec.Chain, endpoint emailLoginEndpoint)
	}

	locked := func(t *testing.T, f *emailLoginFixture, c *httpsec.Chain, endpoint emailLoginEndpoint) {
		t.Helper()

		out := endpoint.present(t, c, emailLoginUsername, emailLoginRight)
		require.ErrorIs(t, out.err, lockout.ErrAccountLocked)
		assert.Equal(t, 5, failuresUnder(t, f.attempts, acctKey(emailLoginAdaID)))
	}

	attacker := policy.AccountKeyPrefix + string(emailLoginAdaID)

	var cases []testCase
	for _, ep := range emailLoginEndpoints {
		cases = append(cases,
			testCase{
				name: ep.name + ": username only", endpoint: ep,
				guesses: []string{emailLoginUsername, emailLoginUsername, emailLoginUsername, emailLoginUsername, emailLoginUsername},
				assert:  locked,
			},
			testCase{
				name: ep.name + ": username and email share the budget", endpoint: ep, emailLogin: true,
				guesses: []string{emailLoginUsername, emailLoginAddress, emailLoginUsername, emailLoginAddress, emailLoginUsername},
				assert: func(t *testing.T, f *emailLoginFixture, c *httpsec.Chain, endpoint emailLoginEndpoint) {
					t.Helper()

					locked(t, f, c, endpoint)
					out := endpoint.present(t, c, emailLoginAddress, emailLoginRight)
					require.ErrorIs(t, out.err, lockout.ErrAccountLocked, "locked by its email too")
				},
			},
		)
	}

	// Basic cannot carry a colon in the username.
	cases = append(cases,
		testCase{
			name: "form login: the identifier user:<id> locks itself, never the account", endpoint: emailLoginEndpoints[0],
			guesses: []string{attacker, attacker, attacker, attacker, attacker},
			assert: func(t *testing.T, f *emailLoginFixture, c *httpsec.Chain, endpoint emailLoginEndpoint) {
				t.Helper()

				assert.Equal(t, 5, failuresUnder(t, f.attempts, "name:"+attacker))
				assert.Zero(t, failuresUnder(t, f.attempts, acctKey(emailLoginAdaID)))

				out := endpoint.present(t, c, emailLoginUsername, emailLoginWrong)
				require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed)
				assert.NotErrorIs(t, out.err, lockout.ErrAccountLocked, "ada's account is not locked")
			},
		},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newEmailLoginFixture(t, lockout.WithSliding(5, time.Hour))
			f.knowsAda()
			f.users.EXPECT().LoadByUsername(gomock.Any(), attacker).Return(nil, identity.ErrUserNotFound).AnyTimes()
			c := f.chain(t, tc.emailLogin)

			for i, identifier := range tc.guesses {
				out := tc.endpoint.present(t, c, identifier, emailLoginWrong)
				require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed, "failure %d", i+1)
				require.NotErrorIs(t, out.err, lockout.ErrAccountLocked, "failure %d is within the budget", i+1)
			}

			tc.assert(t, f, c, tc.endpoint)
		})
	}
}

// recordingLockoutStore is a lockout store that records the name of every
// method called on it, in order, before forwarding to the memory store it
// embeds. Every method of lockout.Store is overridden, so none is promoted
// past the record.
type recordingLockoutStore struct {
	lockout.Store

	mu    sync.Mutex
	calls []string
}

func newRecordingLockoutStore(t *testing.T) *recordingLockoutStore {
	t.Helper()

	return &recordingLockoutStore{Store: must.Must(lockout.NewMemoryAttemptStore())}
}

func (s *recordingLockoutStore) record(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.calls = append(s.calls, name)
}

func (s *recordingLockoutStore) sequence() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]string(nil), s.calls...)
}

func (s *recordingLockoutStore) RecordFailure(ctx context.Context, key string, at time.Time) error {
	s.record("RecordFailure")

	return s.Store.RecordFailure(ctx, key, at)
}

func (s *recordingLockoutStore) RecordFailures(ctx context.Context, key, typed string, at time.Time) error {
	s.record("RecordFailures")

	return s.Store.RecordFailures(ctx, key, typed, at)
}

func (s *recordingLockoutStore) RecordFailureUntil(ctx context.Context, key string, at, retainUntil time.Time) error {
	s.record("RecordFailureUntil")

	return s.Store.RecordFailureUntil(ctx, key, at, retainUntil)
}

func (s *recordingLockoutStore) RecordFailuresUntil(ctx context.Context, key, typed string, at, retainUntil time.Time) error {
	s.record("RecordFailuresUntil")

	return s.Store.RecordFailuresUntil(ctx, key, typed, at, retainUntil)
}

func (s *recordingLockoutStore) Reset(ctx context.Context, key string) error {
	s.record("Reset")

	return s.Store.Reset(ctx, key)
}

func (s *recordingLockoutStore) FailureCount(ctx context.Context, key string, since time.Time) (int, error) {
	s.record("FailureCount")

	return s.Store.FailureCount(ctx, key, since)
}

func (s *recordingLockoutStore) AddStreakFailure(
	ctx context.Context, key string, at, since time.Time, limit int, retainUntil time.Time,
) (lockout.FailureStreak, bool, error) {
	s.record("AddStreakFailure")

	return s.Store.AddStreakFailure(ctx, key, at, since, limit, retainUntil)
}

func (s *recordingLockoutStore) FailureStreak(ctx context.Context, key string, since time.Time) (lockout.FailureStreak, error) {
	s.record("FailureStreak")

	return s.Store.FailureStreak(ctx, key, since)
}

func (s *recordingLockoutStore) DeleteExpiredStreaks(ctx context.Context, now time.Time) (int, error) {
	s.record("DeleteExpiredStreaks")

	return s.Store.DeleteExpiredStreaks(ctx, now)
}

func (s *recordingLockoutStore) ChargeFailures(
	ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
) (lockout.Charge, error) {
	s.record("ChargeFailures")

	return s.Store.ChargeFailures(ctx, key, typed, at, rule)
}

func (s *recordingLockoutStore) Refund(ctx context.Context, c lockout.Charge) error {
	s.record("Refund")

	return s.Store.Refund(ctx, c)
}

// TestLogin_KnownAndUnknownCostTheSame pins that a refused password makes the
// same lockout-store calls, in the same order, whether its identifier names an
// account or not, with exactly one charge each, the same number of user
// lookups and one password verification each: with and without login by
// email, a failure-streak cap, an observer and a security-event sink.
func TestLogin_KnownAndUnknownCostTheSame(t *testing.T) {
	t.Parallel()

	type config struct {
		name       string
		emailLogin bool
		lockOpts   []lockout.Option
		sink       bool
	}

	type testCase struct {
		name     string
		endpoint emailLoginEndpoint
		config   config
		// known and unknown are the identifiers presented.
		known, unknown string
	}

	observer := lockout.WithObserver(func(context.Context, lockout.Report) {})
	configs := []config{
		{name: "plain"},
		{name: "streak cap", lockOpts: []lockout.Option{lockout.WithFailureStreakLimit(10)}},
		{name: "observer", lockOpts: []lockout.Option{observer}},
		{name: "event sink", sink: true},
		{name: "cap, observer and sink", lockOpts: []lockout.Option{lockout.WithFailureStreakLimit(10), observer}, sink: true},
		{name: "email login, cap, observer and sink", emailLogin: true,
			lockOpts: []lockout.Option{lockout.WithFailureStreakLimit(10), observer}, sink: true},
	}

	var cases []testCase
	for _, ep := range emailLoginEndpoints {
		for _, cfg := range configs {
			cases = append(cases, testCase{
				name: ep.name + ": " + cfg.name + ", by username", endpoint: ep, config: cfg,
				known: emailLoginUsername, unknown: "nobody",
			})
			if cfg.emailLogin {
				cases = append(cases, testCase{
					name: ep.name + ": " + cfg.name + ", by email", endpoint: ep, config: cfg,
					known: emailLoginAddress, unknown: "nobody@example.com",
				})
			}
		}
	}

	// run presents identifier once with a wrong password and returns the
	// lockout-store calls it made, the user lookups and the verifications.
	run := func(t *testing.T, tc testCase, identifier string) (calls []string, loads int, verified int32) {
		t.Helper()

		store := newRecordingLockoutStore(t)
		f := newEmailLoginFixture(t, append([]lockout.Option{
			lockout.WithSliding(5, time.Hour), lockout.WithAttemptStore(store),
		}, tc.config.lockOpts...)...)

		var mu sync.Mutex
		count := func() { mu.Lock(); loads++; mu.Unlock() }

		ada := func(string) (*identity.Details, error) { count(); return emailLoginAda(), nil }
		missing := func(string) (*identity.Details, error) { count(); return nil, identity.ErrUserNotFound }

		switch identifier {
		case emailLoginUsername:
			f.users.EXPECT().LoadByUsername(gomock.Any(), identifier).DoAndReturn(
				func(_ context.Context, id string) (*identity.Details, error) { return ada(id) }).AnyTimes()
		case emailLoginAddress:
			f.users.EXPECT().LoadByUsername(gomock.Any(), identifier).DoAndReturn(
				func(_ context.Context, id string) (*identity.Details, error) { return missing(id) }).AnyTimes()
			f.emails.EXPECT().LoadByEmail(gomock.Any(), identifier).DoAndReturn(
				func(_ context.Context, id string) (*identity.Details, error) { return ada(id) }).AnyTimes()
		default:
			f.users.EXPECT().LoadByUsername(gomock.Any(), identifier).DoAndReturn(
				func(_ context.Context, id string) (*identity.Details, error) { return missing(id) }).AnyTimes()
			f.emails.EXPECT().LoadByEmail(gomock.Any(), identifier).DoAndReturn(
				func(_ context.Context, id string) (*identity.Details, error) { return missing(id) }).AnyTimes()
		}

		var opts []httpsec.Option
		if tc.config.sink {
			opts = append(opts, httpsec.EnableSecurityEvents(func(context.Context, event.Event) {}))
		}
		c := f.chain(t, tc.config.emailLogin, opts...)

		out := tc.endpoint.present(t, c, identifier, emailLoginWrong)
		require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed)

		return store.sequence(), loads, f.matched.Load() + f.referenced.Load()
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			knownCalls, knownLoads, knownVerified := run(t, tc, tc.known)
			unknownCalls, unknownLoads, unknownVerified := run(t, tc, tc.unknown)

			assert.Equal(t, knownCalls, unknownCalls, "the same lockout-store calls in the same order")

			charges := 0
			for _, c := range knownCalls {
				// The lockout charges the pair before the password check.
				if c == "ChargeFailures" {
					charges++
				}
			}
			assert.Equal(t, 1, charges, "exactly one charge records the refusal: %v", knownCalls)
			for _, write := range []string{"RecordFailures", "RecordFailuresUntil", "RecordFailure", "RecordFailureUntil"} {
				assert.NotContains(t, knownCalls, write, "no write beside the charge")
			}

			assert.Equal(t, knownLoads, unknownLoads, "the same user lookups")
			assert.Equal(t, int32(1), knownVerified, "one verification for the known identifier")
			assert.Equal(t, int32(1), unknownVerified, "one verification (the decoy) for the unknown identifier")
		})
	}
}

// TestLogin_FullStoreStillLocksTheAccount pins that an in-memory attempt store
// that is full, and already holds ada's account, still counts every refused
// password under her account when each is typed as a new case variant of her
// email: the store drops the typed identifiers it has no room for, never the
// account's failure, so five guesses lock her at both endpoints.
func TestLogin_FullStoreStillLocksTheAccount(t *testing.T) {
	t.Parallel()

	variants := []string{
		"Ada@example.com", "aDa@example.com", "adA@example.com", "ADA@example.com", "ada@Example.com",
	}

	type testCase struct {
		name     string
		endpoint emailLoginEndpoint
	}

	var cases []testCase
	for _, ep := range emailLoginEndpoints {
		cases = append(cases, testCase{name: ep.name, endpoint: ep})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newEmailLoginFixture(t)
			f.knowsAda()
			for _, v := range variants {
				f.users.EXPECT().LoadByUsername(gomock.Any(), v).Return(nil, identity.ErrUserNotFound).AnyTimes()
				f.emails.EXPECT().LoadByEmail(gomock.Any(), v).Return(emailLoginAda(), nil).AnyTimes()
			}

			// A store of two identifiers, filled by ada's account and one other
			// identifier. Her account's failure is older than the window, so it
			// does not count toward the five, and inside the failure-streak
			// retention, so the store still holds it.
			f.attempts = must.Must(lockout.NewMemoryAttemptStore(lockout.WithAttemptStoreMaxIdentifiers(2)))
			f.lockout = must.Must(lockout.New(lockout.WithAttemptStore(f.attempts),
				lockout.WithSliding(5, time.Hour), lockout.WithFailureStreakLimit(100)))
			require.NoError(t, f.attempts.RecordFailure(t.Context(), acctKey(emailLoginAdaID), time.Now().Add(-2*time.Hour)))
			require.NoError(t, f.attempts.RecordFailure(t.Context(), identKey("filler"), time.Now()))
			require.ErrorIs(t, f.attempts.RecordFailure(t.Context(), identKey("probe"), time.Now()),
				lockout.ErrAttemptStoreFull, "the store is not full")

			c := f.chain(t, true)

			for i, v := range variants {
				out := tc.endpoint.present(t, c, v, emailLoginWrong)
				require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed, "failure %d", i+1)
				require.NotErrorIs(t, out.err, lockout.ErrAccountLocked, "failure %d is within the budget", i+1)
			}

			assert.Equal(t, 5, failuresUnder(t, f.attempts, acctKey(emailLoginAdaID)), "the failures counted under her account")
			require.ErrorIs(t, f.attempts.RecordFailure(t.Context(), identKey("probe"), time.Now()),
				lockout.ErrAttemptStoreFull, "the store made room it did not have")

			out := tc.endpoint.present(t, c, emailLoginUsername, emailLoginWrong)
			require.ErrorIs(t, out.err, lockout.ErrAccountLocked, "a full store kept her account from locking")
		})
	}
}

// joinedPairStore is a store whose charge records both keys and then
// returns one error that joins a failure to the dropped typed record. The
// lockout's view reads what a store joins to the sentinel as part of the
// drop's reason.
type joinedPairStore struct {
	*lockout.MemoryAttemptStore
}

// bareDropStore is a consumer store that charges the pair and reports the
// typed record dropped with the bare lockout.ErrTypedRecordNotStored, giving
// no reason, while its streak write fails when the charge is failed.
type bareDropStore struct {
	*lockout.MemoryAttemptStore
}

func (s bareDropStore) ChargeFailures(
	ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
) (lockout.Charge, error) {
	c, err := s.MemoryAttemptStore.ChargeFailures(ctx, key, typed, at, rule)
	if err != nil || !c.Admitted {
		return c, err
	}

	return c, lockout.ErrTypedRecordNotStored
}

func (bareDropStore) AddStreakFailure(
	context.Context, string, time.Time, time.Time, int, time.Time,
) (lockout.FailureStreak, bool, error) {
	return lockout.FailureStreak{}, false, errJoinedStreakDown
}

// isOnlyDrop is an error type that matches lockout.ErrTypedRecordNotStored
// through an Is method and has no Unwrap.
type isOnlyDrop struct{}

func (isOnlyDrop) Error() string { return "test: dropped, matched by Is only" }

func (isOnlyDrop) Is(target error) bool { return target == lockout.ErrTypedRecordNotStored } //nolint:errorlint // identity

// isOnlyDropStore is a consumer store that charges the pair and reports the
// typed record dropped with an isOnlyDrop, while its streak write fails.
type isOnlyDropStore struct {
	*lockout.MemoryAttemptStore
}

func (s isOnlyDropStore) ChargeFailures(
	ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
) (lockout.Charge, error) {
	c, err := s.MemoryAttemptStore.ChargeFailures(ctx, key, typed, at, rule)
	if err != nil || !c.Admitted {
		return c, err
	}

	return c, isOnlyDrop{}
}

func (isOnlyDropStore) AddStreakFailure(
	context.Context, string, time.Time, time.Time, int, time.Time,
) (lockout.FailureStreak, bool, error) {
	return lockout.FailureStreak{}, false, errJoinedStreakDown
}

// refusingPairStore is a store whose charge refuses the judged key, as a
// store does for text it cannot hold: nothing is recorded, and the error is
// not a dropped typed record.
type refusingPairStore struct {
	*lockout.MemoryAttemptStore
}

func (refusingPairStore) ChargeFailures(
	context.Context, string, string, time.Time, lockout.ChargeRule,
) (lockout.Charge, error) {
	return lockout.Charge{}, lockout.ErrAttemptStoreFull
}

var (
	errJoinedStreakDown = errors.New("test: streak store down")
	errJoinedAlsoFailed = errors.New("test: the typed write failed")
)

func (s joinedPairStore) ChargeFailures(
	ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
) (lockout.Charge, error) {
	c, err := s.MemoryAttemptStore.ChargeFailures(ctx, key, typed, at, rule)
	if err != nil || !c.Admitted {
		return c, err
	}

	return c, errors.Join(errJoinedStreakDown, fmt.Errorf("%w: %w", lockout.ErrTypedRecordNotStored, errJoinedAlsoFailed))
}

// TestLogin_LogsADroppedTypedRecordAsWhatItIs pins how a store's refusal to
// record a failed login is logged at both endpoints: a failure counted under
// the judged key whose record under the identifier as typed was dropped is a
// warning of its own, in place of the error that a failure was not recorded;
// a charge the store could not take at all is an error, and the attempt is
// denied unchecked; and a drop joined with another failure still reaches an
// error record for the other.
// No record carries the identifier.
func TestLogin_LogsADroppedTypedRecordAsWhatItIs(t *testing.T) {
	t.Parallel()

	const (
		notRecorded = "httpsec: a failed login attempt could not be recorded"
		dropped     = "httpsec: a failed login was counted; its record under the identifier as typed was dropped"
	)

	type testCase struct {
		name  string
		store func(t *testing.T) lockout.Store
		// refusal is what the attempt is refused with, and nil a wrong
		// password's refusal (authenticate.ErrAuthenticationFailed).
		refusal error
		assert  func(t *testing.T, recs map[string][]slog.Level)
	}

	tests := []testCase{
		{
			name: "typed record dropped by a full store",
			store: func(t *testing.T) lockout.Store {
				t.Helper()

				// Holds ada's account, so her failure is counted, and has no room
				// for the identifier as typed.
				s := must.Must(lockout.NewMemoryAttemptStore(lockout.WithAttemptStoreMaxIdentifiers(2)))
				require.NoError(t, s.RecordFailure(t.Context(), acctKey(emailLoginAdaID), time.Now().Add(-2*time.Hour)))
				require.NoError(t, s.RecordFailure(t.Context(), identKey("filler"), time.Now()))

				return s
			},
			assert: func(t *testing.T, recs map[string][]slog.Level) {
				t.Helper()

				assert.Equal(t, []slog.Level{slog.LevelWarn}, recs[dropped], "the drop is a warning")
				assert.Empty(t, recs[notRecorded], "the failure was counted, so it is not reported as unrecorded")
			},
		},
		{
			// A charge the store refuses is denied before the password is
			// checked: a guess the store could not count is not checked.
			name: "judged key refused by a full store",
			store: func(t *testing.T) lockout.Store {
				t.Helper()

				return refusingPairStore{MemoryAttemptStore: must.Must(lockout.NewMemoryAttemptStore())}
			},
			refusal: policy.ErrDenied,
			assert: func(t *testing.T, recs map[string][]slog.Level) {
				t.Helper()

				assert.Equal(t, []slog.Level{slog.LevelError},
					recs["httpsec: a login attempt could not be charged to the lockout"], "an uncounted charge is an error")
				assert.Empty(t, recs[dropped], "nothing was counted, so no drop is reported")
			},
		},
		{
			name: "a failure a store joins to the dropped typed record is part of the drop",
			store: func(t *testing.T) lockout.Store {
				t.Helper()

				return joinedPairStore{MemoryAttemptStore: must.Must(lockout.NewMemoryAttemptStore())}
			},
			assert: func(t *testing.T, recs map[string][]slog.Level) {
				t.Helper()

				assert.Equal(t, []slog.Level{slog.LevelWarn}, recs[dropped], "the drop is a warning")
				assert.Empty(t, recs[notRecorded], "the joined failure is the drop's reason, not a separate failure")
			},
		},
		{
			name: "bare drop from a consumer store beside a failed streak write",
			store: func(t *testing.T) lockout.Store {
				t.Helper()

				return bareDropStore{MemoryAttemptStore: must.Must(lockout.NewMemoryAttemptStore())}
			},
			assert: func(t *testing.T, recs map[string][]slog.Level) {
				t.Helper()

				assert.Equal(t, []slog.Level{slog.LevelWarn}, recs[dropped], "the drop is a warning")
				assert.Equal(t, []slog.Level{slog.LevelError}, recs[notRecorded],
					"the failed streak write still reaches an error record")
			},
		},
		{
			name: "an Is-only drop type from a consumer store beside a failed streak write",
			store: func(t *testing.T) lockout.Store {
				t.Helper()

				return isOnlyDropStore{MemoryAttemptStore: must.Must(lockout.NewMemoryAttemptStore())}
			},
			assert: func(t *testing.T, recs map[string][]slog.Level) {
				t.Helper()

				assert.Equal(t, []slog.Level{slog.LevelWarn}, recs[dropped], "the drop is a warning")
				assert.Equal(t, []slog.Level{slog.LevelError}, recs[notRecorded],
					"the failed streak write still reaches an error record")
			},
		},
	}

	for _, tc := range tests {
		for _, ep := range emailLoginEndpoints {
			t.Run(tc.name+": "+ep.name, func(t *testing.T) {
				t.Parallel()

				store := tc.store(t)
				logs := &capturingHandler{}

				f := newEmailLoginFixture(t)
				f.knowsAda()
				f.logger = slog.New(logs)
				f.lockout = must.Must(lockout.New(lockout.WithAttemptStore(store),
					lockout.WithSliding(5, time.Hour), lockout.WithFailureStreakLimit(100)))

				c := f.chain(t, true)

				refusal := tc.refusal
				if refusal == nil {
					refusal = authenticate.ErrAuthenticationFailed
				}

				out := ep.present(t, c, emailLoginAddress, emailLoginWrong)
				require.ErrorIs(t, out.err, refusal, "the refusal is unchanged")

				recs := map[string][]slog.Level{}
				for _, r := range logs.records() {
					recs[r.Message] = append(recs[r.Message], r.Level)

					assert.NotContains(t, strings.ToLower(r.Message), emailLoginAddress)
					r.Attrs(func(a slog.Attr) bool {
						assert.NotContains(t, strings.ToLower(a.Value.String()), emailLoginAddress,
							"no record carries the identifier: %s", a.Key)

						return true
					})
				}

				tc.assert(t, recs)
			})
		}
	}
}

// TestLogin_SuccessByEmailClearsUsernameRecord pins that a login by email that
// succeeds also clears the failures the account's username carries from before:
// failures typed as the username, then a success typed as the email, leave no
// window failure under the username's identifier key, at both endpoints.
func TestLogin_SuccessByEmailClearsUsernameRecord(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		endpoint emailLoginEndpoint
	}

	var cases []testCase
	for _, ep := range emailLoginEndpoints {
		cases = append(cases, testCase{name: ep.name, endpoint: ep})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newEmailLoginFixture(t, lockout.WithSliding(5, time.Hour))
			f.allowLogin = true
			f.knowsAda()
			c := f.chain(t, true)

			for i := range 2 {
				out := tc.endpoint.present(t, c, emailLoginUsername, emailLoginWrong)
				require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed, "failure %d", i+1)
			}

			require.Equal(t, 2, failuresUnder(t, f.attempts, identKey(emailLoginUsername)), "seeded under the username")
			require.Equal(t, 2, failuresUnder(t, f.attempts, acctKey(emailLoginAdaID)))

			out := tc.endpoint.present(t, c, emailLoginAddress, emailLoginRight)
			require.NoError(t, out.err)

			assert.Zero(t, failuresUnder(t, f.attempts, acctKey(emailLoginAdaID)), "the account's failures are cleared")
			assert.Zero(t, failuresUnder(t, f.attempts, identKey(emailLoginUsername)), "the username's record is cleared too")
			assert.Zero(t, failuresUnder(t, f.attempts, identKey(emailLoginAddress)), "the email's record is cleared")
		})
	}
}

// TestLogin_LockedKnownAndUnknownCostTheSame pins that a locked account and a
// locked unknown identifier are refused alike: the same lockout-store calls in
// the same order, one load of the user per attempt, one password verification
// (the decoy) each, and the same refusal. The correct password is presented,
// so a lock that answered differently for a right guess would show.
func TestLogin_LockedKnownAndUnknownCostTheSame(t *testing.T) {
	t.Parallel()

	type config struct {
		name       string
		emailLogin bool
		lockOpts   []lockout.Option
		sink       bool
	}

	type testCase struct {
		name     string
		endpoint emailLoginEndpoint
		config   config
		// known and unknown are the identifiers presented.
		known, unknown string
	}

	observer := lockout.WithObserver(func(context.Context, lockout.Report) {})
	configs := []config{
		{name: "plain"},
		{name: "streak cap", lockOpts: []lockout.Option{lockout.WithFailureStreakLimit(10)}},
		{name: "observer", lockOpts: []lockout.Option{observer}},
		{name: "email login, cap, observer and sink", emailLogin: true,
			lockOpts: []lockout.Option{lockout.WithFailureStreakLimit(10), observer}, sink: true},
	}

	var cases []testCase
	for _, ep := range emailLoginEndpoints {
		for _, cfg := range configs {
			cases = append(cases, testCase{
				name: ep.name + ": " + cfg.name + ", by username", endpoint: ep, config: cfg,
				known: emailLoginUsername, unknown: "nobody",
			})
			if cfg.emailLogin {
				cases = append(cases, testCase{
					name: ep.name + ": " + cfg.name + ", by email", endpoint: ep, config: cfg,
					known: emailLoginAddress, unknown: "nobody@example.com",
				})
			}
		}
	}

	type outcome struct {
		calls    []string
		loads    int
		verified int32
		err      error
	}

	// run locks the identifier's key with five failures written under the
	// store's own record, then presents the right password once.
	run := func(t *testing.T, tc testCase, identifier, lockedKey string) outcome {
		t.Helper()

		store := newRecordingLockoutStore(t)
		f := newEmailLoginFixture(t, append([]lockout.Option{
			lockout.WithSliding(5, time.Hour), lockout.WithAttemptStore(store),
		}, tc.config.lockOpts...)...)

		for i := range 5 {
			require.NoError(t, store.Store.RecordFailure(t.Context(), lockedKey, time.Now().Add(-time.Duration(i)*time.Second)))
		}

		var mu sync.Mutex
		loads := 0
		count := func() { mu.Lock(); loads++; mu.Unlock() }

		ada := func() (*identity.Details, error) { count(); return emailLoginAda(), nil }
		missing := func() (*identity.Details, error) { count(); return nil, identity.ErrUserNotFound }

		switch identifier {
		case emailLoginUsername:
			f.users.EXPECT().LoadByUsername(gomock.Any(), identifier).DoAndReturn(
				func(context.Context, string) (*identity.Details, error) { return ada() }).AnyTimes()
		case emailLoginAddress:
			f.users.EXPECT().LoadByUsername(gomock.Any(), identifier).DoAndReturn(
				func(context.Context, string) (*identity.Details, error) { return missing() }).AnyTimes()
			f.emails.EXPECT().LoadByEmail(gomock.Any(), identifier).DoAndReturn(
				func(context.Context, string) (*identity.Details, error) { return ada() }).AnyTimes()
		default:
			f.users.EXPECT().LoadByUsername(gomock.Any(), identifier).DoAndReturn(
				func(context.Context, string) (*identity.Details, error) { return missing() }).AnyTimes()
			f.emails.EXPECT().LoadByEmail(gomock.Any(), identifier).DoAndReturn(
				func(context.Context, string) (*identity.Details, error) { return missing() }).AnyTimes()
		}

		var opts []httpsec.Option
		if tc.config.sink {
			opts = append(opts, httpsec.EnableSecurityEvents(func(context.Context, event.Event) {}))
		}
		c := f.chain(t, tc.config.emailLogin, opts...)

		store.mu.Lock()
		store.calls = nil
		store.mu.Unlock()

		out := tc.endpoint.present(t, c, identifier, emailLoginRight)

		return outcome{calls: store.sequence(), loads: loads, verified: f.matched.Load() + f.referenced.Load(), err: out.err}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			known := run(t, tc, tc.known, acctKey(emailLoginAdaID))
			unknown := run(t, tc, tc.unknown, identKey(tc.unknown))

			require.ErrorIs(t, known.err, lockout.ErrAccountLocked, "the known account is locked")
			require.ErrorIs(t, unknown.err, lockout.ErrAccountLocked, "the unknown identifier is locked")
			assert.Equal(t, known.err.Error(), unknown.err.Error(), "the same refusal")

			assert.Equal(t, known.calls, unknown.calls, "the same lockout-store calls in the same order")
			assert.NotContains(t, known.calls, "RecordFailures", "a lock records nothing: it is refused before the password")
			assert.NotContains(t, known.calls, "RecordFailuresUntil", "a lock records nothing: it is refused before the password")
			assert.Equal(t, 1, occurrences(known.calls, "FailureCount"), "one load of the window: %v", known.calls)
			assert.LessOrEqual(t, occurrences(known.calls, "FailureStreak"), 1, "at most one load of the streak: %v", known.calls)

			assert.Equal(t, known.loads, unknown.loads, "the same user lookups")
			assert.Equal(t, int32(1), known.verified, "one verification (the decoy) for the known account")
			assert.Equal(t, int32(1), unknown.verified, "one verification (the decoy) for the unknown identifier")
		})
	}
}

// occurrences is how many times name appears in calls.
func occurrences(calls []string, name string) int {
	n := 0
	for _, c := range calls {
		if c == name {
			n++
		}
	}

	return n
}

// TestLogin_RenamedAccountOldUsernameHoldsNoAccount pins that, once ada is
// renamed to ada.lovelace, five wrong passwords typed as the old username,
// which now names no user, lock that identifier as they would any unknown one,
// while the account under its new username and the right password is let in:
// the old username's failures never reach the account.
func TestLogin_RenamedAccountOldUsernameHoldsNoAccount(t *testing.T) {
	t.Parallel()

	const renamed = "ada.lovelace"

	type testCase struct {
		name     string
		endpoint emailLoginEndpoint
	}

	var cases []testCase
	for _, ep := range emailLoginEndpoints {
		cases = append(cases, testCase{name: ep.name, endpoint: ep})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newEmailLoginFixture(t, lockout.WithSliding(5, time.Hour))
			f.allowLogin = true

			details := emailLoginAda()
			details.Username = renamed
			f.users.EXPECT().LoadByUsername(gomock.Any(), emailLoginUsername).Return(nil, identity.ErrUserNotFound).AnyTimes()
			f.users.EXPECT().LoadByUsername(gomock.Any(), renamed).Return(details, nil).AnyTimes()
			c := f.chain(t, false)

			for i := range 5 {
				out := tc.endpoint.present(t, c, emailLoginUsername, emailLoginWrong)
				require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed, "failure %d", i+1)
				require.NotErrorIs(t, out.err, lockout.ErrAccountLocked, "failure %d is within the budget", i+1)
			}

			out := tc.endpoint.present(t, c, emailLoginUsername, emailLoginRight)
			require.ErrorIs(t, out.err, lockout.ErrAccountLocked, "the old username is locked as any unknown identifier is")
			assert.False(t, out.handlerRan)

			assert.Zero(t, failuresUnder(t, f.attempts, acctKey(emailLoginAdaID)), "nothing counted against the account")

			out = tc.endpoint.present(t, c, renamed, emailLoginRight)
			require.NoError(t, out.err, "the renamed account is not affected")
		})
	}
}
