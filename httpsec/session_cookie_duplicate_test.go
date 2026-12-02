package httpsec_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/session"
)

// duplicateWorld is a cookie chain whose session store and user loader are
// mocks expecting no call, so any lookup a duplicate reaches fails the test,
// and whose limiter counts the failures charged to it. Its live sessions, the
// victim's and the attacker's, are made by a fixture over an in-memory store
// the chain does not see until allowLookups.
type duplicateWorld struct {
	f       *cookieFixture
	store   *MockStore
	users   *MockUserLoader
	limiter *MockLimiter
	events  *eventRecorder
	chain   *httpsec.Chain

	// charges counts the limiter's RecordFailure calls.
	charges atomic.Int64

	// name is the session cookie's name.
	name string

	// victim and attacker are two live sessions' identifiers.
	victim, attacker string
}

// newDuplicateWorld builds a duplicateWorld with the session cookie named name
// (DefaultSessionCookieName when ""), opts, and sink as the chain's event sink
// (the world's recorder when nil).
func newDuplicateWorld(t *testing.T, name string, sink event.Sink, opts ...httpsec.SessionCookieOption) *duplicateWorld {
	t.Helper()

	return newDuplicateWorldWith(t, name, sink, nil, opts...)
}

// newDuplicateWorldWith is newDuplicateWorld with chain further chain options,
// applied after the cookie session's.
func newDuplicateWorldWith(t *testing.T, name string, sink event.Sink, chainOpts []httpsec.Option, opts ...httpsec.SessionCookieOption) *duplicateWorld {
	t.Helper()

	if name == "" {
		name = httpsec.DefaultSessionCookieName
	}

	ctrl := gomock.NewController(t)
	w := &duplicateWorld{
		f:       newCookieFixture(t),
		store:   NewMockStore(ctrl),
		users:   NewMockUserLoader(ctrl),
		limiter: newMockLimiter(ctrl),
		events:  &eventRecorder{},
		name:    name,
	}

	w.victim = w.f.signIn.ID
	w.attacker = w.f.create(t).ID

	// A source is never over its allowance here, so a duplicate refused as
	// throttled would show up as the wrong error. A charge is counted rather
	// than refused outright, so a red run shows the response it led to.
	w.limiter.EXPECT().Exceeded(gomock.Any(), gomock.Any()).AnyTimes().Return(false, nil)
	w.limiter.EXPECT().RecordFailure(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(context.Context, string) error {
			w.charges.Add(1)

			return nil
		})

	sessions, err := session.New(session.WithClock(w.f.clk), session.WithStore(w.store),
		session.WithIdleTimeout(30*time.Minute), session.WithAbsoluteTimeout(12*time.Hour))
	require.NoError(t, err)

	if sink == nil {
		sink = w.events.sink
	}

	cookieOpts := append([]httpsec.SessionCookieOption{
		httpsec.WithSessionCookieLimiter(w.limiter),
	}, opts...)
	if name != httpsec.DefaultSessionCookieName {
		cookieOpts = append(cookieOpts, httpsec.WithSessionCookieName(name))
	}

	w.chain, err = httpsec.New(append([]httpsec.Option{
		httpsec.WithLogger(slog.New(w.f.logs)),
		httpsec.WithClock(w.f.clk),
		httpsec.EnableCSRFProtection(),
		httpsec.EnableSecurityEvents(sink),
		httpsec.EnableSessionCookie(httpsec.SessionBearerDeps{Sessions: sessions, Users: w.users}, cookieOpts...),
		httpsec.EnableSecurityHeaders(),
	}, chainOpts...)...)
	require.NoError(t, err)

	return w
}

// pair is the Cookie header pair presenting value under the world's name.
func (w *duplicateWorld) pair(value string) string { return w.name + "=" + value }

// both is the Cookie header carrying the victim's cookie and the attacker's.
func (w *duplicateWorld) both() string { return w.pair(w.victim) + "; " + w.pair(w.attacker) }

// allowLookups lets the store and the user loader answer from the fixture
// from now on, as the deployment's would.
func (w *duplicateWorld) allowLookups() {
	w.store.EXPECT().Load(gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(w.f.store.Load)
	w.store.EXPECT().MarkPresented(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(w.f.store.MarkPresented)
	w.store.EXPECT().RecordActivity(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		AnyTimes().DoAndReturn(w.f.store.RecordActivity)
	w.users.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(context.Context, identity.UserID) (*identity.Details, error) { return storedUser(), nil })
}

// refusedUnjudged asserts the duplicate refusal: 401 matching both refusals,
// the handler not run, no Set-Cookie, nothing charged, and no lookup (the
// strict mocks fail the test on one). It then shows the victim's cookie kept
// its worth: her next request, carrying only it, is authenticated as her.
func refusedUnjudged(t *testing.T, w *duplicateWorld, s served) {
	t.Helper()

	assert.Empty(t, s.rec.Header().Values("Set-Cookie"), "no cookie is expired")
	assert.Zero(t, w.charges.Load(), "nothing is charged to the source")
	assert.False(t, s.handlerRan)
	require.ErrorIs(t, s.err, httpsec.ErrDuplicateSessionCookie)
	require.ErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
	assert.Equal(t, http.StatusUnauthorized, httpsec.StatusForError(s.err))

	w.allowLookups()

	next := serve(t, w.chain, sessionCookieRequest(t.Context(), http.MethodGet, w.pair(w.victim), nil))
	require.NoError(t, next.err)
	require.True(t, next.handlerRan)

	published, ok := httpsec.SessionFromContext(next.handled.Context())
	require.True(t, ok)
	assert.Equal(t, w.victim, published.ID, "the victim's own session, not the attacker's")
}

// TestSessionCookie_DuplicateKeepsVictimCookie pins that a request carrying
// the session cookie more than once is refused unjudged: 401 identifiable as
// ErrDuplicateSessionCookie and ErrAuthenticationRequired, no Set-Cookie, no
// session-store or user-store lookup and no charge to the source, for the
// default __Host- cookie and for a __Secure- cookie on a shared domain, where
// an expiry would delete the victim's Path=/ cookie and leave a planted,
// narrower one. Earlier refusals, CSRF and the cookie-beside-Authorization
// guard, still answer first, and expire nothing either.
func TestSessionCookie_DuplicateKeepsVictimCookie(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// cookieName is the session cookie's name; "" is the default.
		cookieName string
		opts       []httpsec.SessionCookieOption

		// chainOpts are further chain options, such as a consumer's own
		// authenticator.
		chainOpts []httpsec.Option

		request func(t *testing.T, w *duplicateWorld) *http.Request
		assert  func(t *testing.T, w *duplicateWorld, s served)
	}

	get := func(cookie func(w *duplicateWorld) string) func(t *testing.T, w *duplicateWorld) *http.Request {
		return func(t *testing.T, w *duplicateWorld) *http.Request {
			return sessionCookieRequest(t.Context(), http.MethodGet, cookie(w), nil)
		}
	}

	shared := []httpsec.SessionCookieOption{httpsec.WithSessionCookieDomain("example.com")}

	cases := []testCase{
		{
			name:    "the default __Host- cookie, two live values",
			request: get((*duplicateWorld).both),
			assert:  refusedUnjudged,
		},
		{
			name:       "a __Secure- cookie on a shared domain, the victim's and a planted twin",
			cookieName: "__Secure-app",
			opts:       shared,
			request:    get((*duplicateWorld).both),
			assert:     refusedUnjudged,
		},
		{
			name:       "a __Secure- cookie on a shared domain, the planted twin first",
			cookieName: "__Secure-app",
			opts:       shared,
			request: get(func(w *duplicateWorld) string {
				return w.pair(w.attacker) + "; " + w.pair(w.victim)
			}),
			assert: refusedUnjudged,
		},
		{
			name: "three cookies of the name, as two",
			request: get(func(w *duplicateWorld) string {
				return w.both() + "; " + w.pair(unknownReference(5))
			}),
			assert: refusedUnjudged,
		},
		{
			name: "one of the two values empty is still a duplicate",
			request: get(func(w *duplicateWorld) string {
				return w.pair(w.victim) + "; " + w.pair("")
			}),
			assert: refusedUnjudged,
		},
		{
			name: "the same value twice is still a duplicate",
			request: get(func(w *duplicateWorld) string {
				return w.pair(w.victim) + "; " + w.pair(w.victim)
			}),
			assert: refusedUnjudged,
		},
		{
			name: "two cookies of the name on two header lines",
			request: func(t *testing.T, w *duplicateWorld) *http.Request {
				req := sessionCookieRequest(t.Context(), http.MethodGet, w.pair(w.victim), nil)
				req.Header.Add("Cookie", w.pair(w.attacker))

				return req
			},
			assert: refusedUnjudged,
		},
		{
			name: "a duplicate beside Authorization is refused by the cookie guard, expiring nothing",
			request: func(t *testing.T, w *duplicateWorld) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodGet, w.both(),
					map[string]string{"Authorization": "Bearer " + unknownReference(6)})
			},
			assert: func(t *testing.T, w *duplicateWorld, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.NotErrorIs(t, s.err, httpsec.ErrDuplicateSessionCookie, "the guard answers first")
				assert.False(t, s.handlerRan)
				assert.Empty(t, s.rec.Header().Values("Set-Cookie"), "no cookie is expired")
				assert.Zero(t, w.charges.Load(), "nothing is charged to the source")
			},
		},
		{
			// besideAnotherCaller runs before the duplicate check, so the
			// cookie session refuses it, as it refuses any cookie beside a
			// caller another authenticator published.
			name: "a duplicate beside a caller another authenticator published is refused by the cookie session, reporting no conflict",
			chainOpts: []httpsec.Option{httpsec.RegisterInterceptor(
				httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
					ex.Authentication = &authenticate.Authentication{
						Principal: &identity.Principal{ID: "machine-1", Kind: identity.KindUser},
						Time:      time.Now(),
					}
					ex.SetContext(httpsec.WithCaller(ex.Context(), ex.Authentication))

					return next(ex)
				}), httpsec.OrderAPIKey)},
			request: func(t *testing.T, w *duplicateWorld) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodGet, w.both(), nil)
			},
			assert: func(t *testing.T, w *duplicateWorld, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.NotErrorIs(t, s.err, httpsec.ErrDuplicateSessionCookie, "the cookie session's caller check answers first")
				assert.Equal(t, http.StatusUnauthorized, httpsec.StatusForError(s.err))
				assert.False(t, s.handlerRan)
				assert.Empty(t, s.rec.Header().Values("Set-Cookie"), "no cookie is expired")
				assert.Zero(t, w.charges.Load(), "nothing is charged to the source")
				assert.Empty(t, w.events.named(event.SessionCookieConflict), "no conflict is reported")
			},
		},
		{
			// The fetch-metadata check needs no session, so it answers first;
			// the sign-in's token cannot be checked without judging a cookie.
			name: "a same-origin unsafe duplicate without a CSRF token is refused as a duplicate",
			request: func(t *testing.T, w *duplicateWorld) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodPost, w.both(), nil)
			},
			assert: refusedUnjudged,
		},
		{
			name: "a cross-site unsafe duplicate is refused by CSRF, expiring and charging nothing",
			request: func(t *testing.T, w *duplicateWorld) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodPost, w.both(),
					map[string]string{"Sec-Fetch-Site": "cross-site"})
			},
			assert: func(t *testing.T, w *duplicateWorld, s served) {
				t.Helper()
				refusedCrossSite(t, s)
				assert.NotErrorIs(t, s.err, httpsec.ErrDuplicateSessionCookie, "CSRF answers first")
				assert.Empty(t, s.rec.Header().Values("Set-Cookie"), "no cookie is expired")
				assert.Zero(t, w.charges.Load(), "nothing is charged to the source")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newDuplicateWorldWith(t, tc.cookieName, nil, tc.chainOpts, tc.opts...)
			tc.assert(t, w, serve(t, w.chain, tc.request(t, w)))
		})
	}
}

// TestSessionCookie_DuplicateNotCharged pins that a flood of duplicates from
// one source is never throttled: 500 requests, five times the default
// allowance of refused references, are each refused as a duplicated cookie,
// none is charged, and the source's next malformed cookie is still judged and
// charged as its first failure rather than refused as throttled. The refusal
// log stays sampled: one record in the window.
func TestSessionCookie_DuplicateNotCharged(t *testing.T) {
	t.Parallel()

	const flood = 500

	f := newCookieFixture(t)
	chain, err := httpsec.New(f.chainOptions()...)
	require.NoError(t, err)

	dup := named(f.signIn.ID) + "; " + named(unknownReference(7))

	var duplicates int

	for range flood {
		out := serve(t, chain, sessionCookieRequest(t.Context(), http.MethodGet, dup, nil))
		if errors.Is(out.err, httpsec.ErrDuplicateSessionCookie) && !out.handlerRan &&
			len(out.rec.Header().Values("Set-Cookie")) == 0 {
			duplicates++
		}
	}

	assert.Equal(t, flood, duplicates, "every request is refused as a duplicate, none as throttled")
	assert.Empty(t, f.limiter.recorded(), "no duplicate is charged")
	assert.Zero(t, f.store.loads.Load(), "no duplicate is looked up")
	assert.Len(t, duplicateRecords(f.logs.records()), 1, "the refusal log is sampled")

	malformed := serve(t, chain, sessionCookieRequest(t.Context(), http.MethodGet, named("not-a-reference"), nil))
	require.ErrorIs(t, malformed.err, httpsec.ErrAuthenticationRequired)
	assert.Equal(t, []string{expiredDefaultCookie}, malformed.rec.Header().Values("Set-Cookie"),
		"a malformed value is judged and expired, as before")
	assert.Len(t, f.limiter.recorded(), 1, "and charged as the source's first failure")
}

// duplicateRecords returns the duplicate-refusal records among recs.
func duplicateRecords(recs []slog.Record) []slog.Record {
	var out []slog.Record

	for _, r := range recs {
		if v, ok := attrValue(r, "reason"); ok && v.String() == "duplicate_session_cookie" {
			out = append(out, r)
		}
	}

	return out
}

// TestSessionCookie_DuplicateReportsEvent pins that the duplicate refusal is
// reported once to the chain's sink as a session-cookie conflict, naming the
// resolved client address and carrying no cookie value, user or session, and
// is logged through the sampled refusal log without a value; that an earlier
// refusal (CSRF, the cookie-beside-Authorization guard) reports no conflict;
// and that a sink that panics leaves the refusal as it was.
func TestSessionCookie_DuplicateReportsEvent(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// sink is the chain's event sink; nil is the world's recorder.
		sink event.Sink

		request func(t *testing.T, w *duplicateWorld) *http.Request
		assert  func(t *testing.T, w *duplicateWorld, s served)
	}

	get := func(t *testing.T, w *duplicateWorld) *http.Request {
		return sessionCookieRequest(t.Context(), http.MethodGet, w.both(), nil)
	}

	// noValue asserts that nothing of the presented cookies reached text.
	noValue := func(t *testing.T, w *duplicateWorld, text string) {
		t.Helper()

		for _, v := range []string{w.victim, w.attacker} {
			assert.NotContains(t, text, v, "a cookie value was reported")
		}
	}

	noConflict := func(t *testing.T, w *duplicateWorld) {
		t.Helper()
		assert.Empty(t, w.events.named(event.SessionCookieConflict), "an earlier refusal reports no conflict")
	}

	cases := []testCase{
		{
			name:    "a duplicate is reported once, with the client address and no value",
			request: get,
			assert: func(t *testing.T, w *duplicateWorld, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, httpsec.ErrDuplicateSessionCookie)

				all := w.events.all()
				require.Len(t, all, 1, "one event per refusal: %v", w.events.names())

				e := all[0]
				assert.Equal(t, event.SessionCookieConflict, e.Name)
				assert.Equal(t, event.OutcomeFailure, e.Outcome)
				assert.Equal(t, cookieSource, e.ClientIP, "the resolved client address")
				assert.False(t, e.At.IsZero())
				assert.Empty(t, e.User, "neither cookie was judged")
				assert.Empty(t, e.Session, "neither cookie was judged")
				assert.Empty(t, e.Factor)

				for _, f := range []string{e.Name, e.Outcome, string(e.User), e.ClientIP, e.Session,
					e.Target, e.Actor, e.Cause, e.Client} {
					noValue(t, w, f)
				}

				recs := duplicateRecords(w.f.logs.records())
				require.Len(t, recs, 1, "the refusal is logged")
				recs[0].Attrs(func(a slog.Attr) bool {
					noValue(t, w, a.Value.String())

					return true
				})
				noValue(t, w, recs[0].Message)
			},
		},
		{
			name: "a cross-site unsafe duplicate reports the CSRF refusal, not a conflict",
			request: func(t *testing.T, w *duplicateWorld) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodPost, w.both(),
					map[string]string{"Sec-Fetch-Site": "cross-site"})
			},
			assert: func(t *testing.T, w *duplicateWorld, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, httpsec.ErrCrossSiteRequest)
				assert.Len(t, w.events.named(event.MaliciousCSRF), 1)
				noConflict(t, w)
			},
		},
		{
			name: "a duplicate beside Authorization reports no conflict",
			request: func(t *testing.T, w *duplicateWorld) *http.Request {
				return sessionCookieRequest(t.Context(), http.MethodGet, w.both(),
					map[string]string{"Authorization": "Bearer " + unknownReference(8)})
			},
			assert: func(t *testing.T, w *duplicateWorld, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
				assert.NotErrorIs(t, s.err, httpsec.ErrDuplicateSessionCookie)
				noConflict(t, w)
			},
		},
		{
			name:    "a sink that panics leaves the refusal unchanged",
			sink:    func(context.Context, event.Event) { panic("sink: queue closed") },
			request: get,
			assert: func(t *testing.T, w *duplicateWorld, s served) {
				t.Helper()
				require.ErrorIs(t, s.err, httpsec.ErrDuplicateSessionCookie)
				assert.Equal(t, http.StatusUnauthorized, httpsec.StatusForError(s.err))
				assert.False(t, s.handlerRan)
				assert.Empty(t, s.rec.Header().Values("Set-Cookie"), "no cookie is expired")
				assert.Zero(t, w.charges.Load(), "nothing is charged to the source")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newDuplicateWorld(t, "", tc.sink)
			tc.assert(t, w, serve(t, w.chain, tc.request(t, w)))
		})
	}
}
