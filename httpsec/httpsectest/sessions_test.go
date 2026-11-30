package httpsectest

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/recovery"
	"github.com/kartaladev/scrty/session"
)

// sessionsFixedTime is the instant the session tests' fake clocks start at.
var sessionsFixedTime = time.Date(2026, 3, 4, 10, 0, 0, 0, time.UTC)

// sessionsRealmTime is the instant the realm's own clock reads in the session
// tests, distinct from the session manager's so the two cannot be mistaken.
var sessionsRealmTime = sessionsFixedTime.Add(72 * time.Hour)

// sessionConstructionCases are the session-option mistakes that must end the
// consumer's test. TestChild_NewRealm builds each in a child process.
var sessionConstructionCases = []constructionCase{
	{
		name:    "session_option_without_session_manager",
		build:   func(t *testing.T) { NewRealm(t, User("u", PendingSecondFactor())) },
		message: []string{"session manager"},
	},
	{
		name:    "signed_in_ago_without_session_manager",
		build:   func(t *testing.T) { NewRealm(t, User("u", SignedInAgo(time.Minute))) },
		message: []string{"session manager"},
	},
	{
		name:    "nil_session_manager",
		build:   func(t *testing.T) { NewRealm(t, User("u"), WithSessions(nil)) },
		message: []string{"nil"},
	},
	{
		name: "session_manager_given_twice",
		build: func(t *testing.T) {
			sessions := newSessionManager(t, clockwork.NewFakeClock())
			NewRealm(t, User("u"), WithSessions(sessions), WithSessions(sessions))
		},
		message: []string{"session manager", "twice"},
	},
	{
		name: "both_pending_states",
		build: func(t *testing.T) {
			NewRealm(t, User("u", PendingSecondFactor(), PendingPasswordChange()),
				WithSessions(newSessionManager(t, clockwork.NewFakeClock())))
		},
		message: []string{"contradict"},
	},
	{
		name: "signed_in_ago_twice",
		build: func(t *testing.T) {
			NewRealm(t, User("u", SignedInAgo(time.Minute), SignedInAgo(time.Hour)),
				WithSessions(newSessionManager(t, clockwork.NewFakeClock())))
		},
		message: []string{"SignedInAgo", "twice"},
	},
	{
		name: "pending_second_factor_twice",
		build: func(t *testing.T) {
			NewRealm(t, User("u", PendingSecondFactor(), PendingSecondFactor()),
				WithSessions(newSessionManager(t, clockwork.NewFakeClock())))
		},
		message: []string{"PendingSecondFactor", "twice"},
	},
	{
		name: "pending_password_change_twice",
		build: func(t *testing.T) {
			NewRealm(t, User("u", PendingPasswordChange(), PendingPasswordChange()),
				WithSessions(newSessionManager(t, clockwork.NewFakeClock())))
		},
		message: []string{"PendingPasswordChange", "twice"},
	},
	{
		name: "negative_signed_in_ago",
		build: func(t *testing.T) {
			NewRealm(t, User("u", SignedInAgo(-time.Second)),
				WithSessions(newSessionManager(t, clockwork.NewFakeClock())))
		},
		message: []string{"SignedInAgo", "negative"},
	},
}

func TestNewRealm_SessionOptionFailures(t *testing.T) {
	t.Parallel()

	runConstructionCases(t, sessionConstructionCases)
}

func TestRealm_SessionStates(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []UserOption
		assert func(t *testing.T, code int, probe *routeProbe, sessions *session.Sessions, clk clockwork.Clock)
	}

	// refusedWith asserts the gate refused the request with a challenge of
	// kind, on a session of the realm user, and that the route did not run.
	refusedWith := func(t *testing.T, code int, probe *routeProbe, kind policy.ChallengeKind) *httpsec.ChallengeError {
		t.Helper()

		var ce *httpsec.ChallengeError
		require.ErrorAs(t, probe.surfaced(), &ce)
		assert.Equal(t, kind, ce.Kind)
		require.NotNil(t, ce.Session)
		assert.Equal(t, "u", string(ce.Session.UserID))
		assert.Equal(t, httpsec.StatusForError(probe.surfaced()), code)
		assert.Zero(t, probe.ran(), "the route must not run")

		return ce
	}

	cases := []testCase{
		{
			name: "pending_second_factor_gets_the_second_factor_challenge",
			opts: []UserOption{PendingSecondFactor()},
			assert: func(t *testing.T, code int, probe *routeProbe, _ *session.Sessions, clk clockwork.Clock) {
				ce := refusedWith(t, code, probe, policy.ChallengeMFA)
				assert.Equal(t, session.MFAPending, ce.Session.MFA)
				assert.True(t, ce.Session.AuthenticatedAt.Equal(clk.Now()), "signed in at the request's time")
			},
		},
		{
			name: "pending_password_change_gets_the_password_change_challenge",
			opts: []UserOption{PendingPasswordChange()},
			assert: func(t *testing.T, code int, probe *routeProbe, _ *session.Sessions, _ clockwork.Clock) {
				ce := refusedWith(t, code, probe, policy.ChallengePasswordChange)
				assert.True(t, ce.Session.PasswordChangePending)
			},
		},
		{
			name: "pending_second_factor_carries_the_signed_in_distance",
			opts: []UserOption{PendingSecondFactor(), SignedInAgo(5 * time.Minute)},
			assert: func(t *testing.T, code int, probe *routeProbe, _ *session.Sessions, clk clockwork.Clock) {
				ce := refusedWith(t, code, probe, policy.ChallengeMFA)
				assert.True(t, ce.Session.AuthenticatedAt.Equal(clk.Now().Add(-5*time.Minute)))
			},
		},
		{
			name: "no_session_option_passes_both_gates_without_a_session",
			assert: func(t *testing.T, code int, probe *routeProbe, _ *session.Sessions, _ clockwork.Clock) {
				require.Equal(t, http.StatusOK, code, "refusal: %v", probe.surfaced())
				assert.Equal(t, 1, probe.ran())
				assert.Nil(t, probe.seenSession())
			},
		},
		{
			name: "signed_in_ago_zero_passes_both_gates_with_a_session",
			opts: []UserOption{SignedInAgo(0)},
			assert: func(t *testing.T, code int, probe *routeProbe, _ *session.Sessions, clk clockwork.Clock) {
				require.Equal(t, http.StatusOK, code, "refusal: %v", probe.surfaced())
				s := probe.seenSession()
				require.NotNil(t, s)
				assert.Equal(t, "u", string(s.UserID))
				assert.True(t, s.AuthenticatedAt.Equal(clk.Now()))

				// The published session is the one the store loaded, not the
				// one Create returned: only a load marks it presented.
				assert.False(t, s.FirstPresentedAt.IsZero(), "the published session is not the loaded one")
			},
		},
		{
			name: "signed_in_ago_ten_minutes_stores_the_distance_on_the_managers_clock",
			opts: []UserOption{SignedInAgo(10 * time.Minute)},
			assert: func(t *testing.T, code int, probe *routeProbe, sessions *session.Sessions, clk clockwork.Clock) {
				require.Equal(t, http.StatusOK, code, "refusal: %v", probe.surfaced())
				s := probe.seenSession()
				require.NotNil(t, s)

				stored, err := sessions.Load(t.Context(), s.ID)
				require.NoError(t, err)

				want := clk.Now().Add(-10 * time.Minute)
				assert.True(t, stored.AuthenticatedAt.Equal(want), "stored %v, want %v", stored.AuthenticatedAt, want)

				// The published authentication time is the realm clock's
				// now, as the chain publishes it for a stored session; the
				// session keeps its own, earlier, AuthenticatedAt.
				_, auth := probe.caller()
				require.NotNil(t, auth)
				assert.True(t, auth.Time.Equal(sessionsRealmTime), "authentication time %v, want the realm clock's %v", auth.Time, sessionsRealmTime)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			clk := clockwork.NewFakeClockAt(sessionsFixedTime)
			sessions := newSessionManager(t, clk)
			realm := NewRealm(t, User("u", tc.opts...), WithSessions(sessions),
				WithClock(clockwork.NewFakeClockAt(sessionsRealmTime)))

			router, probe := newSessionRouter(t, realm, append(
				[]httpsec.Option{realm.Option(), httpsec.WithClock(clk)},
				sessionGateOptions(t, sessions)...))

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil))

			tc.assert(t, rec.Code, probe, sessions, clk)
		})
	}
}

func TestRealm_RecencyBySignedInAgo(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		key    string
		assert func(t *testing.T, send func() int, probe *routeProbe, clk *clockwork.FakeClock)
	}

	// refused asserts the recency guard refused and the route did not run.
	refused := func(t *testing.T, send func() int, probe *routeProbe, _ *clockwork.FakeClock) {
		t.Helper()

		assert.Equal(t, http.StatusForbidden, send())

		var re *httpsec.ReauthenticationRequiredError
		require.ErrorAs(t, probe.surfaced(), &re)
		assert.Equal(t, 15*time.Minute, re.Window)
		assert.Zero(t, probe.ran(), "the route must not run")
	}

	cases := []testCase{
		{
			name: "signed_in_a_minute_ago_is_served_on_every_request",
			key:  "fresh",
			assert: func(t *testing.T, send func() int, probe *routeProbe, clk *clockwork.FakeClock) {
				require.Equal(t, http.StatusOK, send(), "refusal: %v", probe.surfaced())

				// Each request makes a fresh session at the declared
				// distance, so moving every clock past the window changes
				// nothing.
				clk.Advance(time.Hour)
				require.Equal(t, http.StatusOK, send(), "refusal: %v", probe.surfaced())
				assert.Equal(t, 2, probe.ran())
			},
		},
		{
			name:   "signed_in_an_hour_ago_is_refused",
			key:    "stale",
			assert: refused,
		},
		{
			name:   "sessionless_is_refused",
			key:    "plain",
			assert: refused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			clk := clockwork.NewFakeClockAt(sessionsFixedTime)
			sessions := newSessionManager(t, clk)
			realm := NewRealm(t,
				User("fresh", SignedInAgo(time.Minute)),
				User("stale", SignedInAgo(time.Hour)),
				User("plain"),
				WithSessions(sessions),
			)

			router, probe := newSessionRouter(t, realm,
				[]httpsec.Option{realm.Option(), httpsec.WithClock(clk)},
				httpsec.WithGuardClock(clk), httpsec.WithRecentAuthenticationWindow(15*time.Minute))

			send := func() int {
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, realm.As(t, tc.key, httptest.NewRequestWithContext(t.Context(), http.MethodGet, recentPath, nil)))

				return rec.Code
			}

			tc.assert(t, send, probe, clk)
		})
	}
}

func TestRealm_RecoveryCooldownOrder(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		order  func(realm, cooldown httpsec.Option) []httpsec.Option
		assert func(t *testing.T, code int, probe *routeProbe)
	}

	cases := []testCase{
		{
			name:  "realm_before_the_cooldown_is_judged",
			order: func(realm, cooldown httpsec.Option) []httpsec.Option { return []httpsec.Option{realm, cooldown} },
			assert: func(t *testing.T, code int, probe *routeProbe) {
				assert.Equal(t, http.StatusForbidden, code)
				require.ErrorIs(t, probe.surfaced(), recovery.ErrCooldown)
				assert.Zero(t, probe.ran(), "the route must not run")
			},
		},
		{
			// The documented limit: given after the cool-down, the realm
			// publishes behind it and its session is never judged.
			name:  "realm_after_the_cooldown_is_not_judged",
			order: func(realm, cooldown httpsec.Option) []httpsec.Option { return []httpsec.Option{cooldown, realm} },
			assert: func(t *testing.T, code int, probe *routeProbe) {
				require.Equal(t, http.StatusOK, code, "refusal: %v", probe.surfaced())
				assert.Equal(t, 1, probe.ran())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			clk := clockwork.NewFakeClockAt(sessionsFixedTime)
			sessions := newSessionManager(t, clk)
			realm := NewRealm(t, User("u", SignedInAgo(0)), WithSessions(sessions))

			rid, err := id.NewV7Generator().NewID()
			require.NoError(t, err)

			records := recovery.NewMemoryRecordStore()
			require.NoError(t, records.Insert(ctx, recovery.Record{ID: rid, User: "u", StartedAt: clk.Now(), NotBefore: clk.Now()}))
			completed, err := records.Complete(ctx, rid, clk.Now())
			require.NoError(t, err)
			require.True(t, completed)

			cooldown := httpsec.EnableRecoveryCooldown(records, time.Hour, httpsec.Route{Method: http.MethodGet, Path: sensitivePath})

			router, probe := newSessionRouter(t, realm, append(tc.order(realm.Option(), cooldown), httpsec.WithClock(clk)))

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, sensitivePath, nil))

			tc.assert(t, rec.Code, probe)
		})
	}
}

func TestRealm_SessionStoreFailure(t *testing.T) {
	t.Parallel()

	// The key is long and distinctive, so an error text that leaked it would
	// be caught.
	const key = "store-failure-user-key"

	injected := errors.New("session store unavailable")

	// A family of its own, so a foreign session is publishable: only the
	// realm's own check can refuse it.
	foreignFamily, err := id.NewV7Generator().NewID()
	require.NoError(t, err)

	type testCase struct {
		name   string
		expect func(store *MockStore)
		assert func(t *testing.T, code int, probe *routeProbe)
	}

	// failed asserts the port failure reached the chain's error handler, was
	// answered as the chain answers any failing port, and stopped the route.
	failed := func(t *testing.T, code int, probe *routeProbe) {
		t.Helper()

		err := probe.surfaced()
		require.ErrorIs(t, err, injected)
		assert.Equal(t, http.StatusInternalServerError, code)
		assert.Equal(t, httpsec.StatusForError(err), code)
		assert.NotContains(t, err.Error(), key)
		assert.Zero(t, probe.ran(), "the route must not run")
	}

	// refusedAsAnother asserts the realm refused a session that is not the one
	// just created, naming neither of its values, and stopped the route.
	refusedAsAnother := func(t *testing.T, code int, probe *routeProbe) {
		t.Helper()

		err := probe.surfaced()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "another session")
		assert.Equal(t, http.StatusInternalServerError, code)
		assert.NotContains(t, err.Error(), key)
		assert.NotContains(t, err.Error(), "foreign")
		assert.Zero(t, probe.ran(), "the route must not run")
	}

	cases := []testCase{
		{
			name: "create_fails",
			expect: func(store *MockStore) {
				store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(injected)
			},
			assert: failed,
		},
		{
			name: "load_fails",
			expect: func(store *MockStore) {
				store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)
				store.EXPECT().Load(gomock.Any(), gomock.Any()).Return(nil, injected)
			},
			assert: failed,
		},
		{
			// A store whose Load answers another session than the one just
			// created must not sign the user in as that session's owner.
			name: "load_returns_another_session",
			expect: func(store *MockStore) {
				store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)
				store.EXPECT().Load(gomock.Any(), gomock.Any()).Return(&session.Session{ID: "foreign-session", UserID: "foreign-user", FamilyID: foreignFamily}, nil)
				// The manager marks a loaded session presented; the red run
				// shows the foreign session reaching the route when unchecked.
				store.EXPECT().MarkPresented(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			},
			assert: refusedAsAnother,
		},
		{
			// Only the user differs: the guard's ID half passes, so the
			// user half alone must refuse it.
			name: "load_returns_same_id_another_user",
			expect: func(store *MockStore) {
				store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)
				store.EXPECT().Load(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, sid string) (*session.Session, error) {
					return &session.Session{ID: sid, UserID: "foreign-user", FamilyID: foreignFamily}, nil
				})
				store.EXPECT().MarkPresented(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			},
			assert: refusedAsAnother,
		},
		{
			// Only the ID differs: the guard's user half passes, so the ID
			// half alone must refuse it.
			name: "load_returns_same_user_another_id",
			expect: func(store *MockStore) {
				store.EXPECT().Create(gomock.Any(), gomock.Any()).Return(nil)
				store.EXPECT().Load(gomock.Any(), gomock.Any()).Return(&session.Session{ID: "foreign-session", UserID: key, FamilyID: foreignFamily}, nil)
				store.EXPECT().MarkPresented(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
			},
			assert: refusedAsAnother,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := NewMockStore(gomock.NewController(t))
			tc.expect(store)

			sessions, err := session.New(session.WithStore(store))
			require.NoError(t, err)

			realm := NewRealm(t, User(key, SignedInAgo(0)), WithSessions(sessions))
			router, probe := newSessionRouter(t, realm, []httpsec.Option{realm.Option()})

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil))

			tc.assert(t, rec.Code, probe)
		})
	}
}
