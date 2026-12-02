package httpsec_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
)

// cookieSource is the client address every cookie request comes from.
const cookieSource = "198.51.100.23"

// cookieStore forwards to the in-memory store, counts the loads it is asked
// for, honours the request's own context as a networked store would, and
// fails every load with fail when it is set.
type cookieStore struct {
	session.Store

	loads atomic.Int64
	fail  error

	// failFrom, when positive, is the load number from which loads fail with
	// failFromErr; loads before it reach the store.
	failFrom    atomic.Int64
	failFromErr error

	// hangUp, when set, ends the request's context as its session loads, as
	// a client hanging up mid-request does.
	hangUp context.CancelFunc
}

func (s *cookieStore) Load(ctx context.Context, sid string) (*session.Session, error) {
	n := s.loads.Add(1)

	if s.hangUp != nil {
		s.hangUp()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if s.fail != nil {
		return nil, s.fail
	}

	if from := s.failFrom.Load(); from > 0 && n >= from {
		return nil, s.failFromErr
	}

	return s.Store.Load(ctx, sid)
}

// failEndpointLoad makes the loads the renewal endpoint makes of a late cookie
// fail with err: the cookie session's load, which lets the cookie through, is
// the first after this call, and the endpoint's are the ones after it.
func (s *cookieStore) failEndpointLoad(err error) {
	s.failFromErr = err
	s.failFrom.Store(s.loads.Load() + 2)
}

// cookieFixture is a session manager over a counting in-memory store, on a fake
// clock, with one signed-in session that carries a CSRF token, and the user
// loader, limiter and log a cookie chain is built over.
type cookieFixture struct {
	clk      *clockwork.FakeClock
	store    *cookieStore
	sessions *session.Sessions
	signIn   *session.Session
	limiter  *chargeRecorder
	logs     *capturingHandler

	// user is what the user loader answers; it defaults to the stored user.
	user    func() (*identity.Details, error)
	reloads atomic.Int64
	users   *MockUserLoader

	// hangUpOnLoad ends the request's context as its session loads.
	hangUpOnLoad bool

	// successor is signIn's successor, when a case rotated it.
	successor *session.Session
}

func newCookieFixture(t *testing.T) *cookieFixture {
	t.Helper()

	clk := clockwork.NewFakeClockAt(time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC))
	store := &cookieStore{Store: must.Must(session.NewMemoryStore(session.WithMemoryStoreClock(clk)))}

	sessions, err := session.New(session.WithClock(clk), session.WithStore(store),
		session.WithIdleTimeout(30*time.Minute), session.WithAbsoluteTimeout(12*time.Hour))
	require.NoError(t, err)

	f := &cookieFixture{
		clk:      clk,
		store:    store,
		sessions: sessions,
		limiter:  newChargeRecorder(t),
		logs:     &capturingHandler{},
		user:     func() (*identity.Details, error) { return storedUser(), nil },
	}

	f.users = NewMockUserLoader(gomock.NewController(t))
	f.users.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(context.Context, identity.UserID) (*identity.Details, error) {
			f.reloads.Add(1)

			return f.user()
		})

	f.signIn = f.create(t)

	return f
}

// create makes a sign-in for u-1 holding a CSRF token, with opts.
func (f *cookieFixture) create(t *testing.T, opts ...session.CreateOption) *session.Session {
	t.Helper()

	s, err := f.sessions.Create(t.Context(), "u-1",
		append([]session.CreateOption{session.WithFirstFactor(factor.Password), session.WithCSRFToken()}, opts...)...)
	require.NoError(t, err)

	return s
}

func (f *cookieFixture) deps() httpsec.SessionBearerDeps {
	return httpsec.SessionBearerDeps{Sessions: f.sessions, Users: f.users}
}

// chainOptions is a cookie chain at its defaults, over the fixture's limiter.
func (f *cookieFixture) chainOptions(extra ...httpsec.Option) []httpsec.Option {
	return append([]httpsec.Option{
		httpsec.WithLogger(slog.New(f.logs)),
		httpsec.WithClock(f.clk),
		httpsec.EnableCSRFProtection(),
		httpsec.EnableSessionCookie(f.deps(), httpsec.WithSessionCookieLimiter(f.limiter)),
		httpsec.EnableSecurityHeaders(),
	}, extra...)
}

// cookieRequest is a same-origin request from cookieSource carrying cookie as
// its Cookie header (none when ""), and headers.
func sessionCookieRequest(ctx context.Context, method, cookie string, headers map[string]string) *http.Request {
	req := httptest.NewRequestWithContext(ctx, method, "https://app.example.com/orders", nil)
	req.RemoteAddr = cookieSource + ":51000"
	req.Header.Set("Sec-Fetch-Site", "same-origin")

	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	return req
}

// named is the Cookie header pair presenting value under the default name.
func named(value string) string { return httpsec.DefaultSessionCookieName + "=" + value }

// TestSessionCookie_Authenticates pins that the cookie session is off until
// enabled, that a session cookie is judged by the same rules as a session
// reference in the Authorization header (shape before lookup, load, reuse,
// user reload, policy, per-source throttling, refusal versus dependency
// failure), that more than one cookie of the name is refused before any
// lookup, that an unsafe request needs the sign-in's CSRF token, judged before
// the user is reloaded and never charged to the source, and that the cookie
// is never recorded as a presented access token.
func TestSessionCookie_Authenticates(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// options builds the chain; nil is the fixture's cookie chain.
		options func(t *testing.T, f *cookieFixture) []httpsec.Option

		// request builds the request; it runs after wire.
		request func(t *testing.T, f *cookieFixture) *http.Request

		wire func(t *testing.T, f *cookieFixture)
		ctx  func(ctx context.Context) context.Context

		assert func(t *testing.T, f *cookieFixture, s served)
	}

	errStoreDown := errors.New("sessions: connection refused")

	get := func(cookie func(f *cookieFixture) string) func(t *testing.T, f *cookieFixture) *http.Request {
		return func(t *testing.T, f *cookieFixture) *http.Request {
			return sessionCookieRequest(t.Context(), http.MethodGet, cookie(f), nil)
		}
	}

	signedIn := func(f *cookieFixture) string { return named(f.signIn.ID) }

	authenticated := func(t *testing.T, f *cookieFixture, s served) {
		t.Helper()
		require.NoError(t, s.err)
		require.True(t, s.handlerRan)

		auth, ok := authenticate.AuthenticationFromContext(s.handled.Context())
		require.True(t, ok)
		assert.Equal(t, identity.UserID("u-1"), auth.Principal.ID)

		published, ok := httpsec.SessionFromContext(s.handled.Context())
		require.True(t, ok)
		assert.Equal(t, f.signIn.ID, published.ID)

		assert.Empty(t, httpsec.PresentedToken(s.handled),
			"a cookie is not an access token: nothing is recorded for a DPoP proof's ath")
		assert.True(t, httpsec.StreamByCookie(s.handled), "the signal stream reads it as a cookie")
		assert.Empty(t, f.limiter.recorded(), "a live session spends nothing")
	}

	passedThroughUnread := func(t *testing.T, f *cookieFixture, s served) {
		t.Helper()
		require.NoError(t, s.err)
		require.True(t, s.handlerRan)

		_, ok := authenticate.AuthenticationFromContext(s.handled.Context())
		assert.False(t, ok, "nothing was authenticated")
		assert.Zero(t, f.store.loads.Load(), "the cookie was not looked up")
	}

	// refusedCharged is a 401 that never ran the handler and was charged once
	// to the source; looked says whether the store was asked.
	refusedCharged := func(looked bool) func(t *testing.T, f *cookieFixture, s served) {
		return func(t *testing.T, f *cookieFixture, s served) {
			t.Helper()
			require.ErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
			assert.Equal(t, http.StatusUnauthorized, httpsec.StatusForError(s.err))
			assert.False(t, s.handlerRan)

			charged := f.limiter.recorded()
			require.Len(t, charged, 1, "a refused reference is a failed guess")
			assert.Contains(t, charged[0], cookieSource)

			if !looked {
				assert.Zero(t, f.store.loads.Load(), "refused before any lookup")
			}
		}
	}

	uncharged := func(t *testing.T, f *cookieFixture) {
		t.Helper()
		assert.Empty(t, f.limiter.recorded(), "nothing is charged to the source")
	}

	// refusedDuplicate is the duplicated-cookie refusal: a 401 that never ran
	// the handler, was refused before any lookup, charged nothing and
	// expired no cookie.
	refusedDuplicate := func(t *testing.T, f *cookieFixture, s served) {
		t.Helper()
		require.ErrorIs(t, s.err, httpsec.ErrDuplicateSessionCookie)
		require.ErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
		assert.Equal(t, http.StatusUnauthorized, httpsec.StatusForError(s.err))
		assert.False(t, s.handlerRan)
		assert.Zero(t, f.store.loads.Load(), "refused before any lookup")
		assert.Empty(t, s.rec.Header().Values("Set-Cookie"), "the cookie is left in place")
		uncharged(t, f)
	}

	// shapedCSRFRefusal is a row whose token source refuses with err, an
	// error matching the authentication-required error whose tree holds
	// nothing else but nil or typed-nil entries: whatever its shape, it is a
	// cross-site refusal, not charged, the cookie kept, and nothing panics.
	shapedCSRFRefusal := func(name string, err error) testCase {
		return testCase{
			name: name,
			options: func(t *testing.T, f *cookieFixture) []httpsec.Option {
				return []httpsec.Option{
					httpsec.WithLogger(slog.New(f.logs)),
					httpsec.WithClock(f.clk),
					httpsec.EnableCSRFProtection(httpsec.WithCSRFTokens(refusingTokens(t, err))),
					httpsec.EnableSessionCookie(f.deps(), httpsec.WithSessionCookieLimiter(f.limiter)),
					httpsec.EnableSecurityHeaders(),
				}
			},
			request: func(t *testing.T, f *cookieFixture) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodPost, named(f.signIn.ID),
					map[string]string{"X-CSRF-Token": "anything"})
			},
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				refusedCrossSite(t, s)
				assert.Equal(t, http.StatusForbidden, httpsec.StatusForError(s.err))
				assert.NotErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.Empty(t, s.rec.Header().Values("Set-Cookie"), "a CSRF refusal keeps the cookie")
				uncharged(t, f)
			},
		}
	}

	// abortedCSRFRefusal is shapedCSRFRefusal for a tree a method of which
	// panics or loops while it is read: still a cross-site refusal, not
	// charged, the cookie kept, nothing panics, and the aborted reading is
	// reported once, on the chain's logger, with reason.
	abortedCSRFRefusal := func(name string, err error, reason string) testCase {
		tc := shapedCSRFRefusal(name, err)
		shaped := tc.assert
		tc.assert = func(t *testing.T, f *cookieFixture, s served) {
			t.Helper()
			shaped(t, f, s)

			aborts := abortRecords(f.logs.records())
			require.Len(t, aborts, 1, "the aborted reading is reported once")
			assertAbortRecord(t, aborts[0], reason)
		}

		return tc
	}

	cases := []testCase{
		{
			name: "not enabled: the cookie is ignored and never looked up",
			options: func(_ *testing.T, f *cookieFixture) []httpsec.Option {
				return []httpsec.Option{httpsec.WithLogger(slog.New(f.logs)), httpsec.EnableCSRFProtection()}
			},
			request: get(signedIn),
			assert:  passedThroughUnread,
		},
		{
			name:    "enabled: a valid cookie authenticates its session's user",
			request: get(signedIn),
			assert:  authenticated,
		},
		{
			name:    "the cookie among others is found",
			request: get(func(f *cookieFixture) string { return "theme=dark; " + named(f.signIn.ID) + "; lang=en" }),
			assert:  authenticated,
		},
		{
			name:    "no cookie passes through",
			request: get(func(*cookieFixture) string { return "" }),
			assert:  passedThroughUnread,
		},
		{
			name:    "only other cookies pass through",
			request: get(func(*cookieFixture) string { return "theme=dark; __Host-scrty-sessionx=abc" }),
			assert:  passedThroughUnread,
		},
		{
			name:    "an unknown, well-formed value is refused and charged",
			request: get(func(*cookieFixture) string { return named(unknownReference(1)) }),
			assert:  refusedCharged(true),
		},
		{
			name:    "a malformed value is refused before any lookup",
			request: get(func(*cookieFixture) string { return named("not-a-reference") }),
			assert:  refusedCharged(false),
		},
		{
			name:    "an empty value is refused before any lookup",
			request: get(func(*cookieFixture) string { return named("") }),
			assert:  refusedCharged(false),
		},
		{
			name:    "an oversized value is refused before any lookup",
			request: get(func(*cookieFixture) string { return named(strings.Repeat("a", 4000)) }),
			assert:  refusedCharged(false),
		},
		{
			name: "a value with characters no identifier has is refused before any lookup",
			request: get(func(f *cookieFixture) string {
				return named(`"` + f.signIn.ID + `"`)
			}),
			assert: refusedCharged(false),
		},
		{
			name: "two cookies of the name, the same value, are refused before any lookup, uncharged",
			request: get(func(f *cookieFixture) string {
				return named(f.signIn.ID) + "; " + named(f.signIn.ID)
			}),
			assert: refusedDuplicate,
		},
		{
			name: "two cookies of the name on two header lines are refused before any lookup, uncharged",
			request: func(t *testing.T, f *cookieFixture) *http.Request {
				req := sessionCookieRequest(t.Context(), http.MethodGet, named(f.signIn.ID), nil)
				req.Header.Add("Cookie", named(unknownReference(2)))

				return req
			},
			assert: refusedDuplicate,
		},
		{
			name: "an expired session is refused and charged",
			wire: func(_ *testing.T, f *cookieFixture) {
				f.clk.Advance(31 * time.Minute)
			},
			request: get(signedIn),
			assert:  refusedCharged(true),
		},
		{
			name: "a superseded identifier after its window is reuse, and the family is revoked",
			wire: func(t *testing.T, f *cookieFixture) {
				successor, _, err := f.sessions.RotateWithGrace(t.Context(), f.signIn, 30*time.Second)
				require.NoError(t, err)

				f.clk.Advance(31 * time.Second)

				t.Cleanup(func() {
					_, err := f.sessions.Load(context.WithoutCancel(t.Context()), successor.ID)
					assert.ErrorIs(t, err, session.ErrNotFound, "the family is revoked, its successor with it")
				})
			},
			request: get(signedIn),
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				refusedCharged(true)(t, f, s)
				assert.ErrorIs(t, s.err, session.ErrReused)
			},
		},
		{
			name: "a disabled user is refused and charged",
			wire: func(_ *testing.T, f *cookieFixture) {
				f.user = func() (*identity.Details, error) {
					u := storedUser()
					u.Active = false

					return u, nil
				}
			},
			request: get(signedIn),
			assert:  refusedCharged(true),
		},
		{
			name: "a session bound to a sender key is refused: a cookie carries no proof",
			wire: func(t *testing.T, f *cookieFixture) {
				f.signIn = f.create(t, session.WithKeyBinding(session.KeyBinding{JKT: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}))
			},
			request: get(signedIn),
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				refusedCharged(true)(t, f, s)
				assert.Zero(t, f.reloads.Load(), "refused before the user is reloaded")
			},
		},
		{
			name:    "a session store outage is a dependency failure, not a refusal",
			wire:    func(_ *testing.T, f *cookieFixture) { f.store.fail = errStoreDown },
			request: get(signedIn),
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, errStoreDown)
				assert.NotErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.Equal(t, http.StatusInternalServerError, httpsec.StatusForError(s.err))
				assert.False(t, s.handlerRan)
				uncharged(t, f)
			},
		},
		{
			name: "a user store outage is a dependency failure, not a refusal",
			wire: func(_ *testing.T, f *cookieFixture) {
				f.user = func() (*identity.Details, error) { return nil, errStoreDown }
			},
			request: get(signedIn),
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, errStoreDown)
				assert.NotErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.False(t, s.handlerRan)
				uncharged(t, f)
			},
		},
		{
			// The limiter is asked on a context that has already ended, which
			// the pipeline answers as a source it could not judge.
			name:    "a request whose context ended before it arrived is not looked up or charged",
			request: get(signedIn),
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				require.Error(t, s.err)
				assert.False(t, s.handlerRan)
				assert.Zero(t, f.store.loads.Load())
				uncharged(t, f)
			},
		},
		{
			name:    "a request whose context ends while its session loads is neither refused nor charged",
			wire:    func(_ *testing.T, f *cookieFixture) { f.hangUpOnLoad = true },
			request: get(signedIn),
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, context.Canceled)
				assert.NotErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.False(t, s.handlerRan)
				uncharged(t, f)
			},
		},
		{
			name: "a policy refusal of a valid session is not charged",
			options: func(t *testing.T, f *cookieFixture) []httpsec.Option {
				return f.chainOptions(httpsec.WithPolicyEngine(
					denyingIn(t, policy.PerRequest, httpsec.ErrAuthenticationRequired)))
			},
			request: get(signedIn),
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.False(t, s.handlerRan)
				uncharged(t, f)
			},
		},
		{
			name: "a limiter that cannot answer is logged under the cookie's own flow",
			options: func(t *testing.T, f *cookieFixture) []httpsec.Option {
				limiter := newMockLimiter(gomock.NewController(t))
				limiter.EXPECT().Exceeded(gomock.Any(), gomock.Any()).AnyTimes().Return(false, errLimiterDown)

				return []httpsec.Option{
					httpsec.WithLogger(slog.New(f.logs)),
					httpsec.WithClock(f.clk),
					httpsec.EnableCSRFProtection(),
					httpsec.EnableSessionCookie(f.deps(), httpsec.WithSessionCookieLimiter(limiter)),
					httpsec.EnableSecurityHeaders(),
				}
			},
			request: get(signedIn),
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.Zero(t, f.store.loads.Load())

				rec, ok := recordAt(f.logs.records(), slog.LevelError, "httpsec: the rate limiter could not answer")
				require.True(t, ok)

				flow, ok := attrValue(rec, "flow")
				require.True(t, ok)
				assert.Equal(t, "session-cookie", flow.String(), "apart from the header's session-reference")
			},
		},
		{
			name: "an unsafe request with the sign-in's CSRF token is authenticated",
			request: func(t *testing.T, f *cookieFixture) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodPost, named(f.signIn.ID),
					map[string]string{"X-CSRF-Token": f.signIn.CSRFToken})
			},
			assert: authenticated,
		},
		{
			name: "an unsafe request without a CSRF token is refused as cross-site and not charged",
			request: func(t *testing.T, f *cookieFixture) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodPost, named(f.signIn.ID), nil)
			},
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				refusedCrossSite(t, s)
				assert.Equal(t, http.StatusForbidden, httpsec.StatusForError(s.err))
				uncharged(t, f)
			},
		},
		{
			name: "an unsafe request with another sign-in's token is refused as cross-site",
			request: func(t *testing.T, f *cookieFixture) *http.Request {
				other := f.create(t)

				return sessionCookieRequest(t.Context(), http.MethodPost, named(f.signIn.ID),
					map[string]string{"X-CSRF-Token": other.CSRFToken})
			},
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				refusedCrossSite(t, s)
				uncharged(t, f)
			},
		},
		{
			name: "CSRF is judged before the user reload: a disabled user without a token is refused as cross-site",
			wire: func(_ *testing.T, f *cookieFixture) {
				f.user = func() (*identity.Details, error) {
					u := storedUser()
					u.Active = false

					return u, nil
				}
			},
			request: func(t *testing.T, f *cookieFixture) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodPost, named(f.signIn.ID), nil)
			},
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				refusedCrossSite(t, s)
				assert.Zero(t, f.reloads.Load(), "the user was not reloaded")
				uncharged(t, f)
			},
		},
		{
			name: "a token source answering with the authentication-required error is a cross-site refusal, not charged",
			options: func(_ *testing.T, f *cookieFixture) []httpsec.Option {
				return []httpsec.Option{
					httpsec.WithLogger(slog.New(f.logs)),
					httpsec.WithClock(f.clk),
					httpsec.EnableCSRFProtection(httpsec.WithCSRFTokens(authRequiredTokens(t))),
					httpsec.EnableSessionCookie(f.deps(), httpsec.WithSessionCookieLimiter(f.limiter)),
					httpsec.EnableSecurityHeaders(),
				}
			},
			request: func(t *testing.T, f *cookieFixture) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodPost, named(f.signIn.ID),
					map[string]string{"X-CSRF-Token": "anything"})
			},
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				refusedCrossSite(t, s)
				assert.NotErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				uncharged(t, f)
			},
		},
		{
			name: "a token source whose outage is joined to the authentication-required error is an outage, not charged, cookie kept",
			options: func(_ *testing.T, f *cookieFixture) []httpsec.Option {
				return []httpsec.Option{
					httpsec.WithLogger(slog.New(f.logs)),
					httpsec.WithClock(f.clk),
					httpsec.EnableCSRFProtection(httpsec.WithCSRFTokens(outageTokens(t, errStoreDown))),
					httpsec.EnableSessionCookie(f.deps(), httpsec.WithSessionCookieLimiter(f.limiter)),
					httpsec.EnableSecurityHeaders(),
				}
			},
			request: func(t *testing.T, f *cookieFixture) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodPost, named(f.signIn.ID),
					map[string]string{"X-CSRF-Token": "anything"})
			},
			assert: func(t *testing.T, f *cookieFixture, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, errStoreDown)
				assert.NotErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.NotErrorIs(t, s.err, httpsec.ErrCrossSiteRequest)
				assert.Equal(t, http.StatusInternalServerError, httpsec.StatusForError(s.err))
				assert.False(t, s.handlerRan)
				assert.Empty(t, s.rec.Header().Values("Set-Cookie"), "an outage does not expire the cookie")
				uncharged(t, f)
			},
		},
		shapedCSRFRefusal("a CSRF refusal holding a nil entry is still a refusal",
			joinedWith{errs: []error{httpsec.ErrAuthenticationRequired, nil}}),
		shapedCSRFRefusal("a CSRF refusal holding a typed nil is still a refusal",
			joinedWith{errs: []error{httpsec.ErrAuthenticationRequired, (*typedNilErr)(nil)}}),
		shapedCSRFRefusal("a CSRF refusal wrapping a typed nil is still a refusal",
			joinedWith{errs: []error{httpsec.ErrAuthenticationRequired, wrapping{cause: (*typedNilErr)(nil)}}}),
		shapedCSRFRefusal("a CSRF refusal behind a typed nil is still a refusal",
			joinedWith{errs: []error{(*typedNilErr)(nil), httpsec.ErrAuthenticationRequired}}),
		abortedCSRFRefusal("a CSRF refusal beside a panicking Is method is still a refusal",
			errors.Join(httpsec.ErrAuthenticationRequired, panickyIsError{}), "panic"),
		abortedCSRFRefusal("a CSRF refusal behind a panicking Is method is still a refusal",
			errors.Join(panickyIsError{}, httpsec.ErrAuthenticationRequired), "panic"),
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newCookieFixture(t)
			if tc.wire != nil {
				tc.wire(t, f)
			}

			opts := f.chainOptions()
			if tc.options != nil {
				opts = tc.options(t, f)
			}

			chain, err := httpsec.New(opts...)
			require.NoError(t, err)

			req := tc.request(t, f)

			tc.assert(t, f, f.serve(t, chain, req, tc.ctx))
		})
	}
}

// TestSessionCookie_PaddedNameIgnored pins that the Cookie header's pairs,
// names and values are trimmed of space and tab alone: a name padded with any
// other Unicode space is another cookie, which the chain ignores (never
// refuses, since refusing would let anyone lock a browser out by planting
// it), whether it arrives alone or beside the real cookie; and that a name or
// pair padded with space or tab is the cookie.
func TestSessionCookie_PaddedNameIgnored(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		cookie func(f *cookieFixture) string
		assert func(t *testing.T, f *cookieFixture, s served)
	}

	ignored := func(t *testing.T, f *cookieFixture, s served) {
		t.Helper()
		require.NoError(t, s.err)
		require.True(t, s.handlerRan)

		_, ok := authenticate.AuthenticationFromContext(s.handled.Context())
		assert.False(t, ok, "no caller is published")
		assert.Zero(t, f.store.loads.Load(), "no session is loaded")
		assert.Empty(t, f.limiter.recorded(), "nothing is charged to the source")
		assert.Empty(t, s.rec.Header().Values("Set-Cookie"))
	}

	authenticated := func(t *testing.T, f *cookieFixture, s served) {
		t.Helper()
		require.NoError(t, s.err)
		require.True(t, s.handlerRan)

		published, ok := httpsec.SessionFromContext(s.handled.Context())
		require.True(t, ok)
		assert.Equal(t, f.signIn.ID, published.ID)
		assert.Empty(t, s.rec.Header().Values("Set-Cookie"), "no refusal, no expiring cookie")
	}

	var cases []testCase

	for _, pad := range []struct{ name, space string }{
		{"U+00A0 no-break space", "\u00a0"},
		{"U+0085 next line", "\u0085"},
		{"U+2000 en quad", "\u2000"},
		{"U+205F medium mathematical space", "\u205f"},
		{"U+3000 ideographic space", "\u3000"},
	} {
		cases = append(cases,
			testCase{
				name: pad.name + " after the name, alone, is another cookie",
				cookie: func(f *cookieFixture) string {
					return httpsec.DefaultSessionCookieName + pad.space + "=" + f.signIn.ID
				},
				assert: ignored,
			},
			testCase{
				name: pad.name + " before the name, alone, is another cookie",
				cookie: func(f *cookieFixture) string {
					return pad.space + httpsec.DefaultSessionCookieName + "=" + f.signIn.ID
				},
				assert: ignored,
			},
			testCase{
				name: pad.name + " twin beside the real cookie leaves the real one authenticating",
				cookie: func(f *cookieFixture) string {
					return httpsec.DefaultSessionCookieName + pad.space + "=" + unknownReference(2) + "; " + named(f.signIn.ID)
				},
				assert: authenticated,
			},
		)
	}

	cases = append(cases,
		testCase{
			name: "space and tab padding of the pair and the name is the cookie",
			cookie: func(f *cookieFixture) string {
				return "\t" + httpsec.DefaultSessionCookieName + " =" + f.signIn.ID + " "
			},
			assert: authenticated,
		},
		testCase{
			name: "a tab-padded twin and the real cookie are two cookies of the name, refused",
			cookie: func(f *cookieFixture) string {
				return named(f.signIn.ID) + "; \t" + httpsec.DefaultSessionCookieName + "\t=" + f.signIn.ID
			},
			assert: func(t *testing.T, _ *cookieFixture, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.False(t, s.handlerRan)
			},
		},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newCookieFixture(t)

			chain, err := httpsec.New(f.chainOptions()...)
			require.NoError(t, err)

			req := sessionCookieRequest(t.Context(), http.MethodGet, tc.cookie(f), nil)

			tc.assert(t, f, f.serve(t, chain, req, nil))
		})
	}
}

// serve runs req through chain on t's context, changed by modify when it is
// not nil, and ended as the session loads when hangUpOnLoad is set.
func (f *cookieFixture) serve(
	t *testing.T, chain *httpsec.Chain, req *http.Request, modify func(context.Context) context.Context,
) served {
	t.Helper()

	ctx := t.Context()
	if modify != nil {
		ctx = modify(ctx)
	}

	if f.hangUpOnLoad {
		var cancel context.CancelFunc

		ctx, cancel = context.WithCancel(ctx)
		defer cancel()

		f.store.hangUp = cancel
	}

	return serveContext(ctx, t, chain, req.WithContext(ctx))
}

// authRequiredTokens is a consumer's CSRF token source that breaks its contract:
// it refuses with the authentication-required error rather than
// ErrCrossSiteRequest.
func authRequiredTokens(t *testing.T) *MockCSRFTokens {
	t.Helper()

	tokens := NewMockCSRFTokens(gomock.NewController(t))
	tokens.EXPECT().Token(gomock.Any(), gomock.Any()).AnyTimes().Return("t", nil)
	tokens.EXPECT().Verify(gomock.Any(), gomock.Any(), gomock.Any()).Times(1).
		Return(httpsec.ErrAuthenticationRequired)

	return tokens
}

// outageTokens is a consumer's CSRF token source that fails with err, joined to
// the authentication-required error.
func outageTokens(t *testing.T, err error) *MockCSRFTokens {
	t.Helper()

	tokens := NewMockCSRFTokens(gomock.NewController(t))
	tokens.EXPECT().Token(gomock.Any(), gomock.Any()).AnyTimes().Return("t", nil)
	tokens.EXPECT().Verify(gomock.Any(), gomock.Any(), gomock.Any()).Times(1).
		Return(errors.Join(httpsec.ErrAuthenticationRequired, err))

	return tokens
}

// refusingTokens is a consumer's CSRF token source whose Verify refuses with
// err.
func refusingTokens(t *testing.T, err error) *MockCSRFTokens {
	t.Helper()

	tokens := NewMockCSRFTokens(gomock.NewController(t))
	tokens.EXPECT().Token(gomock.Any(), gomock.Any()).AnyTimes().Return("t", nil)
	tokens.EXPECT().Verify(gomock.Any(), gomock.Any(), gomock.Any()).Times(1).Return(err)

	return tokens
}

// joinedWith is an error joining errs as they are, nil entries included,
// which errors.Join would drop.
type joinedWith struct{ errs []error }

func (e joinedWith) Error() string   { return "joined" }
func (e joinedWith) Unwrap() []error { return e.errs }

// wrapping is an error wrapping one cause, which may be a typed nil.
type wrapping struct{ cause error }

func (e wrapping) Error() string { return "wrapping" }
func (e wrapping) Unwrap() error { return e.cause }

// typedNilErr is an error whose methods dereference their receiver, so a
// typed nil of it panics when any of them is called.
type typedNilErr struct{ cause error }

func (e *typedNilErr) Error() string { return "typed: " + e.cause.Error() }
func (e *typedNilErr) Unwrap() error { return e.cause }

// expiredDefaultCookie is the default session cookie expired with the
// attributes it is set with.
const expiredDefaultCookie = "__Host-scrty-session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"

// TestSessionCookie_RefusalExpires pins that a cookie the pipeline judged bad
// (malformed, unknown, expired, unreadable, reused, its user refused, bound to
// a sender) is expired by the refusal with the attributes it is set with, and
// that every answer reached without judging it (a store, user-store or cipher
// outage, a request whose context ended, a source over its allowance or a
// limiter that cannot answer, a CSRF failure, the cookie presented more than
// once, a policy decision about a valid session) leaves it in place. The server's deadlines
// stay authoritative over a persistent cookie. Under unused-successor
// recovery, a superseded cookie refused only because it must be renewed is
// kept for the renewal, is not charged to its source, and one the renewal
// endpoint refuses is expired, while one the endpoint reaches no verdict on (a
// throttled renewal, a renewal conflict, a CSRF or dependency failure) is
// kept. A cookie chain composed inside another's late renewal judges only its
// own cookie.
func TestSessionCookie_RefusalExpires(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// options builds the chain; nil is the fixture's cookie chain.
		options func(t *testing.T, f *cookieFixture) []httpsec.Option

		wire    func(t *testing.T, f *cookieFixture)
		request func(t *testing.T, f *cookieFixture) *http.Request
		ctx     func(ctx context.Context) context.Context

		assert func(t *testing.T, s served)

		// then, when set, runs after assert on the same fixture and chain.
		then func(t *testing.T, f *cookieFixture, chain *httpsec.Chain)
	}

	errStoreDown := errors.New("sessions: connection refused")

	// innerCookieName is the cookie a chain composed inside another reads.
	const innerCookieName = "__Host-inner-sid"

	// smallAllowance is the refused references a source may make per minute
	// on a chain whose case counts them.
	const smallAllowance = 3

	get := func(cookie func(f *cookieFixture) string) func(t *testing.T, f *cookieFixture) *http.Request {
		return func(t *testing.T, f *cookieFixture) *http.Request {
			return sessionCookieRequest(t.Context(), http.MethodGet, cookie(f), nil)
		}
	}

	signedIn := func(f *cookieFixture) string { return named(f.signIn.ID) }

	// expires is a refusal whose response expires the cookie, as want.
	expires := func(want string) func(t *testing.T, s served) {
		return func(t *testing.T, s served) {
			t.Helper()
			require.ErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
			assert.False(t, s.handlerRan)
			assert.Equal(t, []string{want}, s.rec.Header().Values("Set-Cookie"))
		}
	}

	expired := expires(expiredDefaultCookie)

	// untouched is an answer whose response sets no cookie; cause, when not
	// nil, is what it fails with.
	untouched := func(cause error) func(t *testing.T, s served) {
		return func(t *testing.T, s served) {
			t.Helper()
			require.Error(t, s.err)

			if cause != nil {
				require.ErrorIs(t, s.err, cause)
			}

			assert.False(t, s.handlerRan)
			assert.Empty(t, s.rec.Header().Values("Set-Cookie"), "the cookie is left in place")
		}
	}

	// limitedBy is the fixture's cookie chain over a limiter answering
	// exceeded for every source, and recording nothing.
	limitedBy := func(exceeded bool, err error) func(t *testing.T, f *cookieFixture) []httpsec.Option {
		return func(t *testing.T, f *cookieFixture) []httpsec.Option {
			limiter := newMockLimiter(gomock.NewController(t))
			limiter.EXPECT().Exceeded(gomock.Any(), gomock.Any()).AnyTimes().Return(exceeded, err)
			limiter.EXPECT().RecordFailure(gomock.Any(), gomock.Any()).Times(0)

			return []httpsec.Option{
				httpsec.WithLogger(slog.New(f.logs)),
				httpsec.WithClock(f.clk),
				httpsec.EnableCSRFProtection(),
				httpsec.EnableSessionCookie(f.deps(), httpsec.WithSessionCookieLimiter(limiter)),
				httpsec.EnableSecurityHeaders(),
			}
		}
	}

	disabled := func(_ *testing.T, f *cookieFixture) {
		f.user = func() (*identity.Details, error) {
			u := storedUser()
			u.Active = false

			return u, nil
		}
	}

	// withRenewal is the fixture's cookie chain with the renewal endpoint on.
	withRenewal := func(_ *testing.T, f *cookieFixture) []httpsec.Option {
		return f.chainOptions(httpsec.EnableSessionRenewal(httpsec.SessionRenewalDeps{Users: f.users}))
	}

	// lateUnderRecovery puts the fixture on a manager with unused-successor
	// recovery and a fresh sign-in, rotates it with a grace window, presents
	// the successor when used is set, and lets the window pass, so the
	// sign-in's identifier is superseded and late.
	lateUnderRecovery := func(used bool) func(t *testing.T, f *cookieFixture) {
		return func(t *testing.T, f *cookieFixture) {
			t.Helper()

			const grace = 30 * time.Second

			sessions, err := session.New(session.WithClock(f.clk), session.WithStore(f.store),
				session.WithIdleTimeout(30*time.Minute), session.WithAbsoluteTimeout(12*time.Hour),
				session.WithUnusedSuccessorRecovery())
			require.NoError(t, err)

			f.sessions = sessions
			f.signIn = f.create(t)

			f.successor, _, err = f.sessions.RotateWithGrace(t.Context(), f.signIn, grace)
			require.NoError(t, err)

			if used {
				_, err = f.sessions.Load(t.Context(), f.successor.ID)
				require.NoError(t, err, "the successor is presented, so it is no longer unused")
			}

			f.clk.Advance(grace + time.Second)
		}
	}

	// lateRenewal posts the sign-in's cookie and CSRF token to the renewal
	// endpoint.
	lateRenewal := func(t *testing.T, f *cookieFixture) *http.Request {
		req := sessionCookieRequest(t.Context(), http.MethodPost, named(f.signIn.ID),
			map[string]string{"X-CSRF-Token": f.signIn.CSRFToken})
		req.URL.Path = httpsec.DefaultSessionRenewalPath

		return req
	}

	cases := []testCase{
		{
			name:    "a malformed value is expired",
			request: get(func(*cookieFixture) string { return named("not-a-reference") }),
			assert:  expired,
		},
		{
			name:    "an empty value is expired",
			request: get(func(*cookieFixture) string { return named("") }),
			assert:  expired,
		},
		{
			name:    "an unknown value is expired",
			request: get(func(*cookieFixture) string { return named(unknownReference(1)) }),
			assert:  expired,
		},
		{
			name:    "an expired session's cookie is expired",
			wire:    func(_ *testing.T, f *cookieFixture) { f.clk.Advance(31 * time.Minute) },
			request: get(signedIn),
			assert:  expired,
		},
		{
			name: "a persistent cookie presented after its session's idle deadline is refused and expired",
			wire: func(t *testing.T, f *cookieFixture) {
				f.signIn = f.create(t, session.WithPersistentCookie())
				require.True(t, f.signIn.PersistentCookie)
				f.clk.Advance(31 * time.Minute)
			},
			request: get(signedIn),
			assert:  expired,
		},
		{
			name:    "an unreadable session's cookie is expired",
			wire:    func(_ *testing.T, f *cookieFixture) { f.store.fail = session.ErrUnreadable },
			request: get(signedIn),
			assert:  expired,
		},
		{
			name: "a reused identifier's cookie is expired",
			wire: func(t *testing.T, f *cookieFixture) {
				_, _, err := f.sessions.RotateWithGrace(t.Context(), f.signIn, 30*time.Second)
				require.NoError(t, err)
				f.clk.Advance(31 * time.Second)
			},
			request: get(signedIn),
			assert: func(t *testing.T, s served) {
				t.Helper()
				expired(t, s)
				assert.ErrorIs(t, s.err, session.ErrReused)
			},
		},
		{
			name:    "a disabled user's cookie is expired",
			wire:    disabled,
			request: get(signedIn),
			assert:  expired,
		},
		{
			name: "a cookie whose user is gone is expired",
			wire: func(_ *testing.T, f *cookieFixture) {
				f.user = func() (*identity.Details, error) { return nil, identity.ErrUserNotFound }
			},
			request: get(signedIn),
			assert:  expired,
		},
		{
			name: "a sender-bound session's cookie is expired",
			wire: func(t *testing.T, f *cookieFixture) {
				f.signIn = f.create(t, session.WithKeyBinding(session.KeyBinding{X5TS256: "thumb"}))
			},
			request: get(signedIn),
			assert:  expired,
		},
		{
			name: "a consumer's name, domain and same-site are expired as set",
			options: func(_ *testing.T, f *cookieFixture) []httpsec.Option {
				return []httpsec.Option{
					httpsec.WithLogger(slog.New(f.logs)),
					httpsec.WithClock(f.clk),
					httpsec.EnableCSRFProtection(),
					httpsec.EnableSecurityHeaders(),
					httpsec.EnableSessionCookie(f.deps(),
						httpsec.WithSessionCookieLimiter(f.limiter),
						httpsec.WithSessionCookieName("__Secure-app"),
						httpsec.WithSessionCookieDomain("example.com"),
						httpsec.WithSessionCookieSameSite(http.SameSiteStrictMode)),
				}
			},
			request: get(func(*cookieFixture) string { return "__Secure-app=" + unknownReference(4) }),
			assert:  expires("__Secure-app=; Path=/; Domain=example.com; Max-Age=0; HttpOnly; Secure; SameSite=Strict"),
		},
		{
			name:    "a live session's cookie is not set again",
			request: get(signedIn),
			assert: func(t *testing.T, s served) {
				t.Helper()
				require.NoError(t, s.err)
				assert.True(t, s.handlerRan)
				assert.Empty(t, s.rec.Header().Values("Set-Cookie"))
			},
		},
		{
			name:    "a session store outage leaves the cookie",
			wire:    func(_ *testing.T, f *cookieFixture) { f.store.fail = errStoreDown },
			request: get(signedIn),
			assert:  untouched(errStoreDown),
		},
		{
			name:    "a cipher outage leaves the cookie",
			wire:    func(_ *testing.T, f *cookieFixture) { f.store.fail = session.ErrCipherUnavailable },
			request: get(signedIn),
			assert:  untouched(session.ErrCipherUnavailable),
		},
		{
			name: "a user store outage leaves the cookie",
			wire: func(_ *testing.T, f *cookieFixture) {
				f.user = func() (*identity.Details, error) { return nil, errStoreDown }
			},
			request: get(signedIn),
			assert:  untouched(errStoreDown),
		},
		{
			name:    "a request whose context ends while its session loads leaves the cookie",
			wire:    func(_ *testing.T, f *cookieFixture) { f.hangUpOnLoad = true },
			request: get(signedIn),
			assert:  untouched(context.Canceled),
		},
		{
			name:    "a request whose context ended before it arrived leaves the cookie",
			request: get(signedIn),
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: untouched(nil),
		},
		{
			name:    "a source over its allowance leaves a valid cookie",
			options: limitedBy(true, nil),
			request: get(signedIn),
			assert:  untouched(httpsec.ErrAuthenticationRequired),
		},
		{
			name:    "a source over its allowance leaves even a malformed cookie",
			options: limitedBy(true, nil),
			request: get(func(*cookieFixture) string { return named("not-a-reference") }),
			assert:  untouched(httpsec.ErrAuthenticationRequired),
		},
		{
			name:    "two cookies of the name from a source over its allowance are refused as duplicates before the throttle",
			options: limitedBy(true, nil),
			request: get(func(f *cookieFixture) string { return named(f.signIn.ID) + "; " + named(f.signIn.ID) }),
			assert:  untouched(httpsec.ErrDuplicateSessionCookie),
		},
		{
			name:    "a limiter that cannot answer leaves the cookie",
			options: limitedBy(false, errLimiterDown),
			request: get(signedIn),
			assert:  untouched(httpsec.ErrAuthenticationRequired),
		},
		{
			name: "a CSRF failure leaves the cookie",
			request: func(t *testing.T, f *cookieFixture) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodPost, named(f.signIn.ID), nil)
			},
			assert: func(t *testing.T, s served) {
				t.Helper()
				untouched(httpsec.ErrCrossSiteRequest)(t, s)
				assert.Equal(t, http.StatusForbidden, httpsec.StatusForError(s.err))
			},
			then: func(t *testing.T, f *cookieFixture, _ *httpsec.Chain) {
				t.Helper()
				assert.Empty(t, f.limiter.recorded(), "a CSRF refusal is not charged to the source")
			},
		},
		{
			name: "a CSRF failure of a disabled user's cookie leaves it",
			wire: disabled,
			request: func(t *testing.T, f *cookieFixture) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodPost, named(f.signIn.ID), nil)
			},
			assert: untouched(httpsec.ErrCrossSiteRequest),
		},
		{
			name: "a policy refusal of a valid session leaves the cookie",
			options: func(t *testing.T, f *cookieFixture) []httpsec.Option {
				return f.chainOptions(httpsec.WithPolicyEngine(
					denyingIn(t, policy.PerRequest, httpsec.ErrAuthenticationRequired)))
			},
			request: get(signedIn),
			assert:  untouched(httpsec.ErrAuthenticationRequired),
		},
		{
			name:    "a renewal-required cookie on a chain without the renewal endpoint is expired",
			wire:    lateUnderRecovery(false),
			request: get(signedIn),
			assert: func(t *testing.T, s served) {
				t.Helper()
				expired(t, s)
				assert.ErrorIs(t, s.err, session.ErrRenewalRequired, "refused as needing renewal")
			},
		},
		{
			name:    "a superseded cookie under recovery is kept for the renewal",
			options: withRenewal,
			wire:    lateUnderRecovery(false),
			request: get(signedIn),
			assert: func(t *testing.T, s served) {
				t.Helper()
				untouched(httpsec.ErrAuthenticationRequired)(t, s)
				assert.ErrorIs(t, s.err, session.ErrRenewalRequired, "refused as needing renewal")
			},
			then: func(t *testing.T, f *cookieFixture, chain *httpsec.Chain) {
				t.Helper()

				renewed := f.serve(t, chain, lateRenewal(t, f), nil)
				require.NoError(t, renewed.err, "a renewal posted with the kept cookie succeeds")

				c := cookieNamed(renewed.rec, httpsec.DefaultSessionCookieName)
				require.NotNil(t, c, "the renewal sets the successor's cookie")
				assert.NotEqual(t, f.signIn.ID, c.Value)

				_, err := f.sessions.Load(t.Context(), c.Value)
				require.NoError(t, err, "the cookie names the stored successor")
			},
		},
		{
			name:    "a superseded cookie refused at the renewal endpoint is expired",
			options: withRenewal,
			wire:    lateUnderRecovery(true),
			request: lateRenewal,
			assert: func(t *testing.T, s served) {
				t.Helper()
				expired(t, s)
				assert.ErrorIs(t, s.err, session.ErrReused, "the successor was used, so this is reuse")
			},
			then: func(t *testing.T, f *cookieFixture, _ *httpsec.Chain) {
				t.Helper()

				_, err := f.sessions.Load(t.Context(), f.successor.ID)
				require.ErrorIs(t, err, session.ErrNotFound, "the sign-in's family, the successor included, is revoked")
			},
		},
		{
			name:    "a CSRF failure of a superseded cookie at the renewal endpoint leaves it",
			options: withRenewal,
			wire:    lateUnderRecovery(false),
			request: func(t *testing.T, f *cookieFixture) *http.Request {
				req := lateRenewal(t, f)
				req.Header.Del("X-CSRF-Token")

				return req
			},
			assert: untouched(httpsec.ErrCrossSiteRequest),
		},
		{
			name: "a throttled renewal of a superseded cookie leaves it",
			options: func(t *testing.T, f *cookieFixture) []httpsec.Option {
				return f.chainOptions(httpsec.EnableSessionRenewal(httpsec.SessionRenewalDeps{Users: f.users},
					httpsec.WithRenewalLimiter(exceededLimiter(t))))
			},
			wire:    lateUnderRecovery(false),
			request: lateRenewal,
			assert:  untouched(httpsec.ErrRenewalThrottled),
		},
		{
			name:    "a renewal conflict at the renewal endpoint leaves the late cookie",
			options: withRenewal,
			wire: func(t *testing.T, f *cookieFixture) {
				lateUnderRecovery(false)(t, f)
				f.store.failEndpointLoad(session.ErrRenewalConflict)
			},
			request: lateRenewal,
			assert: func(t *testing.T, s served) {
				t.Helper()
				untouched(httpsec.ErrSessionRenewalConflict)(t, s)
				assert.NotErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.Equal(t, http.StatusConflict, httpsec.StatusForError(s.err))
			},
		},
		{
			name:    "a dependency failure at the renewal endpoint leaves the late cookie",
			options: withRenewal,
			wire: func(t *testing.T, f *cookieFixture) {
				lateUnderRecovery(false)(t, f)
				f.user = func() (*identity.Details, error) { return nil, errStoreDown }
			},
			request: lateRenewal,
			assert: func(t *testing.T, s served) {
				t.Helper()
				untouched(nil)(t, s)
				assert.NotErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.Equal(t, http.StatusInternalServerError, httpsec.StatusForError(s.err))
			},
		},
		{
			// The outer chain lets its late cookie through to its renewal
			// endpoint; a cookie chain composed after it publishes a sign-in
			// of its own cookie, which the endpoint then refuses to renew (its
			// user loader finds the user inactive). That refusal is a decision
			// about a published session, which never expires the inner cookie;
			// only the chain that let a late cookie through judges it by the
			// endpoint's answer.
			name: "a cookie chain composed inside a late renewal keeps its own cookie",
			options: func(t *testing.T, f *cookieFixture) []httpsec.Option {
				inner, err := httpsec.New(
					httpsec.WithLogger(slog.New(f.logs)),
					httpsec.WithClock(f.clk),
					httpsec.WithoutCSRFProtection(),
					httpsec.EnableSecurityHeaders(),
					httpsec.EnableSessionCookie(f.deps(), httpsec.WithSessionCookieName(innerCookieName),
						httpsec.WithSessionCookieLimiter(f.limiter)),
				)
				require.NoError(t, err)

				inactive := NewMockUserLoader(gomock.NewController(t))
				inactive.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).AnyTimes().
					DoAndReturn(func(context.Context, identity.UserID) (*identity.Details, error) {
						u := storedUser()
						u.Active = false

						return u, nil
					})

				return f.chainOptions(
					httpsec.EnableSessionRenewal(httpsec.SessionRenewalDeps{Users: inactive}),
					composeAround(inner, httpsec.OrderBearerToken+50),
				)
			},
			wire: lateUnderRecovery(false),
			request: func(t *testing.T, f *cookieFixture) *http.Request {
				// The endpoint renews the session published, the inner one, so
				// the request carries that sign-in's CSRF token.
				other := f.create(t)

				req := lateRenewal(t, f)
				req.Header.Set("Cookie", named(f.signIn.ID)+"; "+innerCookieName+"="+other.ID)
				req.Header.Set("X-CSRF-Token", other.CSRFToken)

				return req
			},
			assert: func(t *testing.T, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, httpsec.ErrAuthenticationRequired, "the endpoint refuses the renewal")
				assert.False(t, s.handlerRan)
				for _, c := range s.rec.Result().Cookies() {
					assert.NotEqual(t, innerCookieName, c.Name, "the inner chain's cookie is kept")
				}
			},
		},
		{
			name: "a renewal-required cookie re-sent from one source does not throttle it",
			options: func(t *testing.T, f *cookieFixture) []httpsec.Option {
				inner, err := ratelimit.NewMemoryLimiter(smallAllowance, time.Minute,
					ratelimit.WithMemoryLimiterClock(f.clk),
					ratelimit.WithMemoryLimiterLogger(slog.New(slog.DiscardHandler)))
				require.NoError(t, err)

				f.limiter = &chargeRecorder{Limiter: inner}

				return withRenewal(t, f)
			},
			wire:    lateUnderRecovery(false),
			request: get(signedIn),
			assert:  untouched(session.ErrRenewalRequired),
			then: func(t *testing.T, f *cookieFixture, chain *httpsec.Chain) {
				t.Helper()

				// The first presentation is the case's own request; these
				// bring it to one past the allowance.
				for i := range smallAllowance {
					again := f.serve(t, chain, get(signedIn)(t, f), nil)
					require.ErrorIs(t, again.err, session.ErrRenewalRequired, "presentation %d", i+2)
					assert.Empty(t, again.rec.Header().Values("Set-Cookie"), "the cookie is kept")
				}

				assert.Empty(t, f.limiter.recorded(), "a cookie that needs renewal is no failed guess")

				other := f.create(t)
				valid := f.serve(t, chain, sessionCookieRequest(t.Context(), http.MethodGet, named(other.ID), nil), nil)
				require.NoError(t, valid.err, "another sign-in from the same source is not throttled")
				assert.True(t, valid.handlerRan)

				renewed := f.serve(t, chain, lateRenewal(t, f), nil)
				require.NoError(t, renewed.err, "the late cookie's renewal from that source succeeds")
				require.NotNil(t, cookieNamed(renewed.rec, httpsec.DefaultSessionCookieName),
					"the renewal sets the successor's cookie")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newCookieFixture(t)
			if tc.wire != nil {
				tc.wire(t, f)
			}

			opts := f.chainOptions()
			if tc.options != nil {
				opts = tc.options(t, f)
			}

			chain, err := httpsec.New(opts...)
			require.NoError(t, err)

			tc.assert(t, f.serve(t, chain, tc.request(t, f), tc.ctx))

			if tc.then != nil {
				tc.then(t, f, chain)
			}
		})
	}
}
