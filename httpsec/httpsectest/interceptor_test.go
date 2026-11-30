package httpsectest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token"
	"github.com/kartaladev/scrty/token/signingkey"
)

// TestRealm_ClosedAfterTest and TestRealm_ClosingRacesRequests share a SUT but
// not a shape: one ends the test and then sends a request, the other ends it
// while requests are in flight, so their setup and assertions do not fold into
// one table.

// TestRealm_NilRealmOptionRefused pins spec "A realm whose building failed
// signs nobody in": the option of a nil realm, whether never built or returned
// by a NewRealm that reported a failure, is refused when the chain is built.
func TestRealm_NilRealmOptionRefused(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		realm  func(t *testing.T) *Realm
		assert func(t *testing.T, chain *httpsec.Chain, err error)
	}

	refused := func(t *testing.T, chain *httpsec.Chain, err error) {
		require.ErrorIs(t, err, httpsec.ErrConfig)
		assert.Nil(t, chain)
	}

	cases := []testCase{
		{
			name:   "a nil realm",
			realm:  func(*testing.T) *Realm { return nil },
			assert: refused,
		},
		{
			name: "a realm whose building failed under a failure report that does not stop the test",
			realm: func(t *testing.T) *Realm {
				rec := &recordingTB{TB: t}
				r := NewRealm(rec, User("a"), User("a"))
				require.NotEmpty(t, rec.failures, "the duplicate key is reported")
				require.Nil(t, r)

				return r
			},
			assert: refused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain, err := httpsec.New(tc.realm(t).Option())
			tc.assert(t, chain, err)
		})
	}
}

// TestRealm_SignsInDefaultUser pins spec "A realm user is signed in to the
// consumer's own chain": the realm replaces only the first factor, and the
// chain's real authorizer, guards and logout judge the user it publishes.
func TestRealm_SignsInDefaultUser(t *testing.T) {
	t.Parallel()

	signedAt := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)

	type testCase struct {
		name   string
		build  func(t *testing.T) (http.Handler, *routeProbe)
		method string
		path   string
		assert func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe)
	}

	cases := []testCase{
		{
			name: "a privileged user reaches the route as the caller",
			build: func(t *testing.T) (http.Handler, *routeProbe) {
				return newGuardedRouter(t, NewRealm(t, User("reader", Grants("master", "vessels", "read"))))
			},
			path: vesselsPath,
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe) {
				require.Equal(t, http.StatusOK, rec.Code)
				require.Equal(t, 1, probe.ran())

				principal, auth := probe.caller()
				require.NotNil(t, principal)
				assert.Equal(t, identity.UserID("reader"), principal.ID)
				require.NotNil(t, auth, "the authentication result is published beside the caller")
				assert.Equal(t, identity.UserID("reader"), auth.Principal.ID)
				assert.NotEqual(t, id.Nil, auth.ID, "the authentication event is numbered")
				assert.False(t, auth.Time.IsZero())
			},
		},
		{
			name: "the authentication time is the realm clock's",
			build: func(t *testing.T) (http.Handler, *routeProbe) {
				return newGuardedRouter(t, NewRealm(t,
					User("reader", Grants("master", "vessels", "read")),
					WithClock(clockwork.NewFakeClockAt(signedAt)),
				))
			},
			path: vesselsPath,
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe) {
				require.Equal(t, http.StatusOK, rec.Code)

				_, auth := probe.caller()
				require.NotNil(t, auth)
				assert.True(t, signedAt.Equal(auth.Time), "got %v", auth.Time)
			},
		},
		{
			name: "a user without the privilege is refused by the real guard",
			build: func(t *testing.T) (http.Handler, *routeProbe) {
				return newGuardedRouter(t, NewRealm(t, User("nobody")))
			},
			path: vesselsPath,
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe) {
				assert.Equal(t, http.StatusForbidden, rec.Code)
				assert.Zero(t, probe.ran(), "the route does not run")
			},
		},
		{
			name: "the consumer's own role source judges the realm user",
			build: func(t *testing.T) (http.Handler, *routeProbe) {
				roles := NewMockRoleLoader(gomock.NewController(t))
				roles.EXPECT().LoadPrivileges(gomock.Any(), "operator").Return([]*identity.ResourcePrivileges{{
					Group:      "master",
					Resource:   "vessels",
					Privileges: []identity.Privilege{{Name: "read", Granted: true}},
				}}, nil).MinTimes(1)

				// The realm grants nothing to "operator": only the consumer's
				// source can let the request through.
				realm := NewRealm(t, Role("operator"), User("u", Roles("operator")))

				return newGuardedRouterOver(t, realm, roles)
			},
			path: vesselsPath,
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe) {
				require.Equal(t, http.StatusOK, rec.Code)

				principal, _ := probe.caller()
				require.NotNil(t, principal)
				assert.Equal(t, identity.UserID("u"), principal.ID)
			},
		},
		{
			name: "a sessionless realm user's logout is not refused as unauthenticated",
			build: func(t *testing.T) (http.Handler, *routeProbe) {
				sessions, err := session.New()
				require.NoError(t, err)

				return newGuardedRouter(t, NewRealm(t, User("u")),
					httpsec.EnableLogout(httpsec.LogoutDeps{Sessions: sessions}))
			},
			method: http.MethodPost,
			path:   httpsec.DefaultLogoutPath,
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe) {
				assert.NotErrorIs(t, probe.surfaced(), httpsec.ErrAuthenticationRequired)
				assert.Equal(t, http.StatusOK, rec.Code, "surfaced: %v", probe.surfaced())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			handler, probe := tc.build(t)

			method := tc.method
			if method == "" {
				method = http.MethodGet
			}

			req := httptest.NewRequestWithContext(t.Context(), method, tc.path, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			tc.assert(t, rec, probe)
		})
	}
}

// TestRealm_SelectionWithoutMark pins spec "A realm with one user signs that
// user in by default".
func TestRealm_SelectionWithoutMark(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		entries []Entry
		assert  func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe)
	}

	signedInAs := func(key identity.UserID) func(*testing.T, *httptest.ResponseRecorder, *routeProbe) {
		return func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe) {
			require.Equal(t, http.StatusOK, rec.Code)

			principal, _ := probe.caller()
			require.NotNil(t, principal)
			assert.Equal(t, key, principal.ID)
		}
	}

	cases := []testCase{
		{
			name:    "one user is signed in with no per-request step",
			entries: []Entry{User("a")},
			assert:  signedInAs("a"),
		},
		{
			name:    "several users and no default leave the request anonymous",
			entries: []Entry{User("a"), User("b")},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe) {
				assert.Equal(t, http.StatusUnauthorized, rec.Code)
				assert.ErrorIs(t, probe.surfaced(), httpsec.ErrAuthenticationRequired)
				assert.Zero(t, probe.ran())
			},
		},
		{
			name:    "the named default among several users is signed in",
			entries: []Entry{User("a"), User("b"), DefaultUser("b")},
			assert:  signedInAs("b"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			handler, probe := newGuardedRouter(t, NewRealm(t, tc.entries...))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil))

			tc.assert(t, rec, probe)
		})
	}
}

// TestRealm_RealCredentialWins pins spec "A real credential takes precedence
// over the default user": a caller already on the request when the realm runs,
// from a real first factor or from outside the chain, is left as it is.
func TestRealm_RealCredentialWins(t *testing.T) {
	t.Parallel()

	alice := &identity.Principal{ID: "alice", Username: "alice"}

	type testCase struct {
		name   string
		build  func(t *testing.T) (http.Handler, *http.Request, *routeProbe)
		assert func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe)
	}

	reachedAsAlice := func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe) {
		require.Equal(t, http.StatusOK, rec.Code, "surfaced: %v", probe.surfaced())

		principal, _ := probe.caller()
		require.NotNil(t, principal)
		assert.Equal(t, identity.UserID("alice"), principal.ID, "the real caller, not the realm's default")
	}

	cases := []testCase{
		{
			name: "a valid bearer token for another user",
			build: func(t *testing.T) (http.Handler, *http.Request, *routeProbe) {
				ctx := t.Context()

				sessions, err := session.New()
				require.NoError(t, err)

				keys, err := signingkey.New(ctx, signingkey.WithKeyStore(signingkey.NewMemoryKeyStore()))
				require.NoError(t, err)

				gen, err := token.NewGenerator(keys, token.WithoutIssuer(), token.WithoutAudience())
				require.NoError(t, err)

				sess, err := sessions.Create(ctx, alice.ID)
				require.NoError(t, err)

				tok, err := gen.Generate(ctx, sess.ID, alice)
				require.NoError(t, err)

				users := NewMockUserLoader(gomock.NewController(t))
				users.EXPECT().LoadByUserID(gomock.Any(), alice.ID).
					Return(&identity.Details{ID: alice.ID, Username: alice.Username, Active: true}, nil).AnyTimes()

				handler, probe := newGuardedRouter(t, NewRealm(t, User("u")),
					httpsec.EnableBearerToken(httpsec.BearerTokenDeps{Verifier: gen, Sessions: sessions, Users: users}))

				req := httptest.NewRequestWithContext(ctx, http.MethodGet, mePath, nil)
				req.Header.Set("Authorization", "Bearer "+tok)

				return handler, req, probe
			},
			assert: reachedAsAlice,
		},
		{
			name: "a caller the consumer's own middleware put on the request's context",
			build: func(t *testing.T) (http.Handler, *http.Request, *routeProbe) {
				handler, probe := newGuardedRouter(t, NewRealm(t, User("u")))

				ctx := httpsec.WithCaller(t.Context(), &authenticate.Authentication{Principal: alice, Time: time.Now()})

				return handler, httptest.NewRequestWithContext(ctx, http.MethodGet, mePath, nil), probe
			},
			assert: reachedAsAlice,
		},
		{
			name: "an authentication result a consumer interceptor set on the exchange alone",
			build: func(t *testing.T) (http.Handler, *http.Request, *routeProbe) {
				setsResultOnly := interceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
					ex.Authentication = &authenticate.Authentication{Principal: alice, Time: time.Now()}

					return next(ex)
				})

				handler, probe := newGuardedRouter(t, NewRealm(t, User("u")),
					httpsec.RegisterInterceptor(setsResultOnly, httpsec.OrderBearerToken))

				return handler, httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil), probe
			},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe) {
				// The consumer published no caller, so the guard refuses; the
				// realm must not replace the result with its default user.
				assert.Equal(t, http.StatusUnauthorized, rec.Code)
				assert.Zero(t, probe.ran())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			handler, req, probe := tc.build(t)

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			tc.assert(t, rec, probe)
		})
	}
}

// interceptorFunc adapts a function to httpsec.Interceptor.
type interceptorFunc func(ex *httpsec.Exchange, next httpsec.Next) error

func (f interceptorFunc) Intercept(ex *httpsec.Exchange, next httpsec.Next) error { return f(ex, next) }

// TestRealm_ClosedAfterTest pins spec "A realm closes when its test ends": a
// subtest builds the realm and its router, and the parent sends the request
// after that subtest has ended.
func TestRealm_ClosedAfterTest(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		request func(ctx context.Context) *http.Request
	}

	cases := []testCase{
		{
			name: "a request with no caller",
			request: func(ctx context.Context) *http.Request {
				return httptest.NewRequestWithContext(ctx, http.MethodGet, mePath, nil)
			},
		},
		{
			name: "a request already carrying a caller",
			request: func(ctx context.Context) *http.Request {
				ctx = httpsec.WithCaller(ctx, &authenticate.Authentication{
					Principal: &identity.Principal{ID: "alice"}, Time: time.Now(),
				})

				return httptest.NewRequestWithContext(ctx, http.MethodGet, mePath, nil)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				handler http.Handler
				probe   *routeProbe
			)

			t.Run("build", func(t *testing.T) {
				handler, probe = newGuardedRouter(t, NewRealm(t, User("u")))
			})
			require.NotNil(t, handler)

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, tc.request(t.Context()))

			// Every request reaching a closed realm is refused alike, whatever
			// it already carries.
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			require.ErrorIs(t, probe.surfaced(), ErrRealmClosed)
			assert.ErrorIs(t, probe.surfaced(), httpsec.ErrConfig)
			assert.Zero(t, probe.ran(), "the route does not run")
		})
	}
}

// TestRealm_ClosingRacesRequests pins that a request in flight while the
// realm's test ends either completes as the user or is refused as closed,
// never a data race (run under -race). Every worker has been served once before
// the building subtest returns, so the closing lands while all of them are
// sending.
func TestRealm_ClosingRacesRequests(t *testing.T) {
	t.Parallel()

	const (
		workers = 50
		maxSent = 10_000 // bounds a worker that never sees the realm close
	)

	type outcome struct {
		first     int // the status of the worker's first request, sent before the realm closed
		statuses  map[int]int
		sawClosed bool
		sent      int
	}

	var (
		ready     = make(chan struct{})
		start     = sync.OnceFunc(func() { close(ready) })
		handler   http.Handler
		probe     *routeProbe
		firstSent sync.WaitGroup
		wg        sync.WaitGroup
		outcomes  = make([]outcome, workers)
	)

	ctx := t.Context()

	firstSent.Add(workers)

	for w := range workers {
		wg.Go(func() {
			<-ready

			if handler == nil {
				firstSent.Done()

				return // building failed, and the subtest reported it
			}

			o := outcome{statuses: map[int]int{}}

			for range maxSent {
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, mePath, nil))
				o.statuses[rec.Code]++
				o.sent++

				if o.sent == 1 {
					o.first = rec.Code
					firstSent.Done()
				}

				if rec.Code == http.StatusInternalServerError {
					o.sawClosed = true

					break
				}
			}

			outcomes[w] = o
		})
	}

	t.Run("build", func(t *testing.T) {
		handler, probe = newGuardedRouter(t, NewRealm(t, User("u")))
		start()
		firstSent.Wait() // the realm closes as this subtest returns, with every worker sending
	})
	start() // releases the workers even when building failed

	wg.Wait()
	require.NotNil(t, probe)

	for w, o := range outcomes {
		assert.Equal(t, http.StatusOK, o.first, "worker %d: a request before the close is served", w)

		for status := range o.statuses {
			assert.Contains(t, []int{http.StatusOK, http.StatusInternalServerError}, status, "worker %d", w)
		}

		assert.True(t, o.sawClosed, "worker %d never saw the realm closed after %d requests", w, o.sent)
	}

	assert.ErrorIs(t, probe.surfaced(), ErrRealmClosed)
}
