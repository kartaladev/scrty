package httpsec_test

// The two tests in this file build structurally different chains: one judged
// and reported by a lockout policy's view, the other over a plain attempt
// store with no lockout at all, so they are kept as separate tables.

import (
	"context"
	"errors"
	"log/slog"
	"slices"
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
	"github.com/kartaladev/scrty/session"
)

// emailReportOutcome is what a row of TestLogin_EmailReportedOnceUnderAccount
// observed: the lockout observer's reports, the security events and the
// fixture's attempt store.
type emailReportOutcome struct {
	reports []lockout.Report
	events  []event.Event
	f       *emailLoginFixture
}

// reportKeysOf lists the keys reports name, in order.
func reportKeysOf(reports []lockout.Report) []policy.AttemptKey {
	keys := make([]policy.AttemptKey, 0, len(reports))
	for _, r := range reports {
		keys = append(keys, r.Key)
	}

	return keys
}

// TestLogin_EmailReportedOnceUnderAccount pins that one account gives one
// report: failures and a success presented as the account's verified email
// are told to the lockout observer, and a lock to the security-event sink,
// under the account alone, at both endpoints. The email still carries its own
// failures, for the automation challenge, but writing them reports nothing.
func TestLogin_EmailReportedOnceUnderAccount(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		endpoint emailLoginEndpoint
		run      func(t *testing.T, ep emailLoginEndpoint, c *httpsec.Chain)
		assert   func(t *testing.T, got emailReportOutcome)
	}

	// failures presents n wrong passwords as the email.
	failures := func(t *testing.T, ep emailLoginEndpoint, c *httpsec.Chain, n int) {
		t.Helper()

		for i := range n {
			out := ep.present(t, c, emailLoginAddress, emailLoginWrong)
			require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed, "failure %d", i+1)
		}
	}

	emailCount := func(t *testing.T, f *emailLoginFixture) int {
		t.Helper()

		n, err := f.attempts.FailureCount(t.Context(), identKey(emailLoginAddress), time.Now().Add(-time.Hour))
		require.NoError(t, err)

		return n
	}

	var cases []testCase
	for _, ep := range emailLoginEndpoints {
		cases = append(cases,
			testCase{
				name: ep.name + ": five failures by email lock the account once", endpoint: ep,
				run: func(t *testing.T, ep emailLoginEndpoint, c *httpsec.Chain) {
					t.Helper()
					failures(t, ep, c, 5)
				},
				assert: func(t *testing.T, got emailReportOutcome) {
					assert.Len(t, eventsNamed(got.events, event.AuthnLoginLock), 1,
						"one lock event: events %v", namesOf(got.events))
					assert.Len(t, eventsNamed(got.events, event.AuthnLoginFailMax), 1,
						"one fail-max event: events %v", namesOf(got.events))
					assert.Equal(t, 5, emailCount(t, got.f), "the email still carries its failures for the challenge")

					assert.Equal(t, []policy.AttemptKey{policy.AccountKey(emailLoginAdaID)}, reportKeysOf(got.reports),
						"the lock is reported under the account, and not again under the email")
					require.Len(t, got.reports, 1)
					assert.Equal(t, lockout.ReportLocked, got.reports[0].Kind)
					assert.Equal(t, 5, got.reports[0].Failures)
				},
			},
			testCase{
				name: ep.name + ": a success by email clears the account once", endpoint: ep,
				run: func(t *testing.T, ep emailLoginEndpoint, c *httpsec.Chain) {
					t.Helper()
					failures(t, ep, c, 4)
					require.NoError(t, ep.present(t, c, emailLoginAddress, emailLoginRight).err)
				},
				assert: func(t *testing.T, got emailReportOutcome) {
					assert.Equal(t, []policy.AttemptKey{policy.AccountKey(emailLoginAdaID)}, reportKeysOf(got.reports),
						"the clearing is reported under the account, and not again under the email")
					require.Len(t, got.reports, 1)
					assert.Equal(t, lockout.ReportCleared, got.reports[0].Kind)
					assert.Equal(t, 4, got.reports[0].Failures)

					assert.Zero(t, emailCount(t, got.f), "the success clears the email's failures too")
				},
			},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				mu      sync.Mutex
				reports []lockout.Report
				events  []event.Event
			)

			observer := func(_ context.Context, r lockout.Report) {
				mu.Lock()
				defer mu.Unlock()
				reports = append(reports, r)
			}
			sink := func(_ context.Context, e event.Event) {
				mu.Lock()
				defer mu.Unlock()
				events = append(events, e)
			}

			f := newEmailLoginFixture(t, lockout.WithSliding(5, time.Hour), lockout.WithObserver(observer))
			f.allowLogin = true
			f.knowsAda()
			c := f.chain(t, true, httpsec.EnableSecurityEvents(sink))

			tc.run(t, tc.endpoint, c)

			mu.Lock()
			got := emailReportOutcome{reports: slices.Clone(reports), events: slices.Clone(events), f: f}
			mu.Unlock()

			tc.assert(t, got)
		})
	}
}

// unjudgedChain builds form login and Basic, with email login on, over the
// fixture's provider and recording into store, with no lockout policy
// registered, so the chain records straight into store.
func (f *emailLoginFixture) unjudgedChain(t *testing.T, store policy.AttemptStore, log *slog.Logger) *httpsec.Chain {
	t.Helper()

	provider, err := authenticate.NewUsernamePasswordAuthenticator(
		emailUserLoader{MockUserLoader: f.users, MockEmailLoader: f.emails},
		authenticate.WithPasswordEncoder(f.enc),
		authenticate.WithPasswordLogger(slog.New(slog.DiscardHandler)),
		authenticate.WithEmailLogin())
	require.NoError(t, err)

	ctrl := gomock.NewController(t)
	tokens := newMockGenerator(ctrl)
	tokens.EXPECT().Generate(gomock.Any(), gomock.Any(), gomock.Any()).Return("a-token", nil).AnyTimes()
	sessions, err := session.New(session.WithStore(must.Must(session.NewMemoryStore())))
	require.NoError(t, err)

	c, err := httpsec.New(
		httpsec.WithLogger(log),
		httpsec.EnableFormLogin(httpsec.FormLoginDeps{
			Authenticator: provider, Sessions: sessions, Tokens: tokens, Attempts: store,
		}),
		httpsec.EnableBasicAuth(httpsec.BasicAuthDeps{Authenticator: provider, Attempts: store}),
	)
	require.NoError(t, err)

	return c
}

// TestLogin_EmailCountedUnderBothWithPlainStore pins that with an attempt
// store that reports nothing, and so has nothing to report twice, a failure by
// email is still counted under the account and under the email as typed, and
// a success by email clears both, at both endpoints.
func TestLogin_EmailCountedUnderBothWithPlainStore(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		endpoint emailLoginEndpoint
		success  bool
		assert   func(t *testing.T, attempts *lockout.MemoryAttemptStore)
	}

	countsAre := func(want int) func(t *testing.T, attempts *lockout.MemoryAttemptStore) {
		return func(t *testing.T, attempts *lockout.MemoryAttemptStore) {
			t.Helper()

			for _, key := range []string{acctKey(emailLoginAdaID), identKey(emailLoginAddress)} {
				n, err := attempts.FailureCount(t.Context(), key, time.Now().Add(-time.Hour))
				require.NoError(t, err)
				assert.Equal(t, want, n, "failures under %s", key)
			}
		}
	}

	var cases []testCase
	for _, ep := range emailLoginEndpoints {
		cases = append(cases,
			testCase{name: ep.name + ": a failure counts under both", endpoint: ep, assert: countsAre(2)},
			testCase{name: ep.name + ": a success clears both", endpoint: ep, success: true, assert: countsAre(0)},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// The fixture's lockout is not wired: the chain records straight
			// into the plain memory store.
			f := newEmailLoginFixture(t)
			f.knowsAda()

			c := f.unjudgedChain(t, f.attempts, slog.New(slog.DiscardHandler))

			for range 2 {
				out := tc.endpoint.present(t, c, emailLoginAddress, emailLoginWrong)
				require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed)
			}
			if tc.success {
				require.NoError(t, tc.endpoint.present(t, c, emailLoginAddress, emailLoginRight).err)
			}

			tc.assert(t, f.attempts)
		})
	}
}

// unreportedSpyStore is a consumer's attempt store that offers the unreported
// record (policy.UnreportedAttemptRecorder) over a memory store, noting the
// identifiers written through it and failing those writes when told to.
//
// It embeds the memory store as a policy.AttemptStore, so it offers no pair
// write (policy.AttemptPairRecorder) and the chain falls back to two writes:
// embedding the memory store itself would promote its RecordFailures past the
// overrides below.
type unreportedSpyStore struct {
	policy.AttemptStore

	recordErr, resetErr error
	// accountRecordErr fails RecordFailure, the account's write, and leaves
	// RecordFailureUnreported, the identifier as typed, alone.
	accountRecordErr error

	mu                sync.Mutex
	recorded, cleared []string
}

func (s *unreportedSpyStore) RecordFailure(ctx context.Context, username string, at time.Time) error {
	if s.accountRecordErr != nil {
		return s.accountRecordErr
	}

	return s.AttemptStore.RecordFailure(ctx, username, at)
}

func (s *unreportedSpyStore) RecordFailureUnreported(ctx context.Context, identifier string, at time.Time) error {
	s.mu.Lock()
	s.recorded = append(s.recorded, identifier)
	s.mu.Unlock()

	if s.recordErr != nil {
		return s.recordErr
	}

	return s.AttemptStore.RecordFailure(ctx, identifier, at)
}

func (s *unreportedSpyStore) ResetUnreported(ctx context.Context, identifier string) error {
	s.mu.Lock()
	s.cleared = append(s.cleared, identifier)
	s.mu.Unlock()

	if s.resetErr != nil {
		return s.resetErr
	}

	return s.Reset(ctx, identifier)
}

var _ policy.UnreportedAttemptRecorder = (*unreportedSpyStore)(nil)

// pairSpyStore is a consumer's attempt store that offers the pair write
// (policy.AttemptPairRecorder) over a memory store, noting the keys of every
// pair written through it and failing those writes when told to.
type pairSpyStore struct {
	policy.AttemptStore
	pairs policy.AttemptPairRecorder

	pairErr error

	mu    sync.Mutex
	calls [][2]string
}

func (s *pairSpyStore) RecordFailures(ctx context.Context, key, typed string, at time.Time) error {
	s.mu.Lock()
	s.calls = append(s.calls, [2]string{key, typed})
	s.mu.Unlock()

	if s.pairErr != nil {
		return s.pairErr
	}

	return s.pairs.RecordFailures(ctx, key, typed, at)
}

var _ policy.AttemptPairRecorder = (*pairSpyStore)(nil)

// TestLogin_PairWriteThroughConsumerPort pins that the chain records a refused
// password through a consumer store's pair write when the store offers one, at
// both endpoints: one call with the account's key and the identifier as typed,
// or the unknown identifier's key twice, and that a pair write that fails
// changes nothing the client sees and is logged with its fixed record.
func TestLogin_PairWriteThroughConsumerPort(t *testing.T) {
	t.Parallel()

	errStoreDown := errors.New("test: attempt store unavailable")

	type testCase struct {
		name       string
		endpoint   emailLoginEndpoint
		identifier string
		pairErr    error
		assert     func(t *testing.T, s *pairSpyStore, logs string)
	}

	var cases []testCase
	for _, ep := range emailLoginEndpoints {
		cases = append(cases,
			testCase{
				name: ep.name + ": a known email is one pair, the account and the email", endpoint: ep,
				identifier: emailLoginAddress,
				assert: func(t *testing.T, s *pairSpyStore, _ string) {
					assert.Equal(t, [][2]string{{acctKey(emailLoginAdaID), identKey(emailLoginAddress)}}, s.calls)
					assert.Equal(t, 1, failuresUnder(t, s, acctKey(emailLoginAdaID)))
					assert.Equal(t, 1, failuresUnder(t, s, identKey(emailLoginAddress)))
				},
			},
			testCase{
				name: ep.name + ": an unknown identifier is one pair of the same key", endpoint: ep,
				identifier: "nobody@example.com",
				assert: func(t *testing.T, s *pairSpyStore, _ string) {
					assert.Equal(t, [][2]string{{identKey("nobody@example.com"), identKey("nobody@example.com")}}, s.calls)
					assert.Equal(t, 1, failuresUnder(t, s, identKey("nobody@example.com")), "recorded once")
				},
			},
			testCase{
				name: ep.name + ": a failed pair write is logged, the response unchanged", endpoint: ep,
				identifier: emailLoginAddress, pairErr: errStoreDown,
				assert: func(t *testing.T, s *pairSpyStore, logs string) {
					assert.Len(t, s.calls, 1)
					assert.Zero(t, failuresUnder(t, s, acctKey(emailLoginAdaID)), "neither key is written")
					assert.Contains(t, logs, "httpsec: a failed login attempt could not be recorded")
					assert.NotContains(t, logs, errStoreDown.Error(), "the store's text stays out of the log")
				},
			},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newEmailLoginFixture(t)
			f.knowsAda()
			f.users.EXPECT().LoadByUsername(gomock.Any(), "nobody@example.com").Return(nil, identity.ErrUserNotFound).AnyTimes()
			f.emails.EXPECT().LoadByEmail(gomock.Any(), "nobody@example.com").Return(nil, identity.ErrUserNotFound).AnyTimes()

			mem := must.Must(lockout.NewMemoryAttemptStore())
			store := &pairSpyStore{AttemptStore: mem, pairs: mem, pairErr: tc.pairErr}

			var logs syncBuffer
			c := f.unjudgedChain(t, store, slog.New(slog.NewTextHandler(&logs, nil)))

			out := tc.endpoint.present(t, c, tc.identifier, emailLoginWrong)
			require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed, "the response is unchanged")

			store.mu.Lock()
			defer store.mu.Unlock()
			tc.assert(t, store, logs.String())
		})
	}
}

// TestLogin_EmailTypedRecordThroughConsumerPort pins that the chain writes the
// identifier as typed through a consumer store's unreported record when the
// store offers one, and that a store failing either write changes nothing the
// client sees: the account's own record still lands, and the failure is
// logged with its fixed record, at both endpoints.
func TestLogin_EmailTypedRecordThroughConsumerPort(t *testing.T) {
	t.Parallel()

	errStoreDown := errors.New("test: attempt store unavailable")

	type testCase struct {
		name     string
		endpoint emailLoginEndpoint
		store    *unreportedSpyStore
		success  bool
		assert   func(t *testing.T, s *unreportedSpyStore, logs string)
	}

	countOf := func(t *testing.T, s *unreportedSpyStore, id string) int {
		t.Helper()

		n, err := s.FailureCount(t.Context(), id, time.Now().Add(-time.Hour))
		require.NoError(t, err)

		return n
	}

	var cases []testCase
	for _, ep := range emailLoginEndpoints {
		cases = append(cases,
			testCase{
				name: ep.name + ": a failed unreported record is logged, the account's still counts", endpoint: ep,
				store: &unreportedSpyStore{recordErr: errStoreDown},
				assert: func(t *testing.T, s *unreportedSpyStore, logs string) {
					assert.Equal(t, []string{identKey(emailLoginAddress), identKey(emailLoginAddress)}, s.recorded,
						"the email is written through the store's unreported record")
					assert.Equal(t, 2, countOf(t, s, acctKey(emailLoginAdaID)), "the account's failures still count")
					assert.Zero(t, countOf(t, s, identKey(emailLoginAddress)))
					assert.Contains(t, logs, "httpsec: a failed login attempt could not be recorded")
					assert.NotContains(t, logs, errStoreDown.Error(), "the store's text stays out of the log")
				},
			},
			testCase{
				name: ep.name + ": a failed account write is logged, the typed record still lands", endpoint: ep,
				store: &unreportedSpyStore{accountRecordErr: errStoreDown},
				assert: func(t *testing.T, s *unreportedSpyStore, logs string) {
					assert.Equal(t, []string{identKey(emailLoginAddress), identKey(emailLoginAddress)}, s.recorded,
						"the email is still written through the store's unreported record")
					assert.Equal(t, 2, countOf(t, s, identKey(emailLoginAddress)), "the typed record lands")
					assert.Zero(t, countOf(t, s, acctKey(emailLoginAdaID)), "the account's write failed")
					assert.Contains(t, logs, "httpsec: a failed login attempt could not be recorded")
					assert.NotContains(t, logs, errStoreDown.Error(), "the store's text stays out of the log")
				},
			},
			testCase{
				name: ep.name + ": a failed unreported reset is logged, the account's still clears", endpoint: ep,
				store: &unreportedSpyStore{resetErr: errStoreDown}, success: true,
				assert: func(t *testing.T, s *unreportedSpyStore, logs string) {
					assert.Equal(t, []string{identKey(emailLoginAddress), identKey(emailLoginUsername)}, s.cleared,
						"the email and the account's username are cleared through the store's unreported reset")
					assert.Zero(t, countOf(t, s, acctKey(emailLoginAdaID)), "the account's failures are cleared")
					assert.Equal(t, 2, countOf(t, s, identKey(emailLoginAddress)), "the email's failures outlive the failed reset")
					assert.Contains(t, logs, "httpsec: failed login attempts could not be cleared")
					assert.NotContains(t, logs, errStoreDown.Error(), "the store's text stays out of the log")
				},
			},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newEmailLoginFixture(t)
			f.knowsAda()
			tc.store.AttemptStore = must.Must(lockout.NewMemoryAttemptStore())

			var logs syncBuffer
			c := f.unjudgedChain(t, tc.store, slog.New(slog.NewTextHandler(&logs, nil)))

			for range 2 {
				out := tc.endpoint.present(t, c, emailLoginAddress, emailLoginWrong)
				require.ErrorIs(t, out.err, authenticate.ErrAuthenticationFailed, "the response is unchanged")
			}
			if tc.success {
				require.NoError(t, tc.endpoint.present(t, c, emailLoginAddress, emailLoginRight).err,
					"the login succeeds whatever the store's reset did")
			}

			tc.store.mu.Lock()
			defer tc.store.mu.Unlock()
			tc.assert(t, tc.store, logs.String())
		})
	}
}
