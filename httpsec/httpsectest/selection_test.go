package httpsectest

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token"
	"github.com/kartaladev/scrty/token/signingkey"
)

// readerGrants is the privilege the guarded router's vesselsPath requires.
func readerGrants() GrantOption { return Grants("master", "vessels", "read") }

// TestRealm_PerRequestSelection pins specs "A test selects the user per
// request" and "A test can select an anonymous request": one router per realm,
// built once, serves every case, and each request runs as the user it selects.
func TestRealm_PerRequestSelection(t *testing.T) {
	t.Parallel()

	several := NewRealm(t, User("reader", readerGrants()), User("nobody"))
	severalRouter, _ := newGuardedRouter(t, several)

	one := NewRealm(t, User("reader", readerGrants()))
	oneRouter, _ := newGuardedRouter(t, one)

	type testCase struct {
		name   string
		router http.Handler
		path   string
		mark   func(t *testing.T, req *http.Request) *http.Request
		assert func(t *testing.T, given *http.Request, rec *httptest.ResponseRecorder)
	}

	servedAs := func(key string) func(*testing.T, *http.Request, *httptest.ResponseRecorder) {
		return func(t *testing.T, _ *http.Request, rec *httptest.ResponseRecorder) {
			require.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, key, rec.Header().Get(callerHeader))
		}
	}

	refusedWith := func(status int) func(*testing.T, *http.Request, *httptest.ResponseRecorder) {
		return func(t *testing.T, _ *http.Request, rec *httptest.ResponseRecorder) {
			assert.Equal(t, status, rec.Code)
			assert.Empty(t, rec.Header().Get(callerHeader), "the route does not run")
		}
	}

	cases := []testCase{
		{
			name:   "As selects a privileged user",
			router: severalRouter,
			path:   vesselsPath,
			mark:   func(t *testing.T, req *http.Request) *http.Request { return several.As(t, "reader", req) },
			assert: servedAs("reader"),
		},
		{
			name:   "As selects an unprivileged user on the same router",
			router: severalRouter,
			path:   vesselsPath,
			mark:   func(t *testing.T, req *http.Request) *http.Request { return several.As(t, "nobody", req) },
			assert: refusedWith(http.StatusForbidden),
		},
		{
			name:   "Anonymous overrides the default user of a one-user realm",
			router: oneRouter,
			path:   mePath,
			mark:   func(t *testing.T, req *http.Request) *http.Request { return one.Anonymous(t, req) },
			assert: refusedWith(http.StatusUnauthorized),
		},
		{
			name:   "As selects the user of a one-user realm",
			router: oneRouter,
			path:   vesselsPath,
			mark:   func(t *testing.T, req *http.Request) *http.Request { return one.As(t, "reader", req) },
			assert: servedAs("reader"),
		},
		{
			name:   "SelectionHeader selects the same user as As",
			router: severalRouter,
			path:   vesselsPath,
			mark: func(t *testing.T, req *http.Request) *http.Request {
				req.Header.Set(several.SelectionHeader(t, "reader"))

				return req
			},
			assert: servedAs("reader"),
		},
		{
			name:   "AnonymousHeader selects anonymous",
			router: oneRouter,
			path:   mePath,
			mark: func(t *testing.T, req *http.Request) *http.Request {
				req.Header.Set(one.AnonymousHeader(t))

				return req
			},
			assert: refusedWith(http.StatusUnauthorized),
		},
		{
			name:   "a later As replaces an earlier selection",
			router: severalRouter,
			path:   vesselsPath,
			mark: func(t *testing.T, req *http.Request) *http.Request {
				return several.As(t, "nobody", several.As(t, "reader", req))
			},
			assert: refusedWith(http.StatusForbidden),
		},
		{
			name:   "As leaves the request it was given unmarked",
			router: severalRouter,
			path:   vesselsPath,
			mark: func(t *testing.T, req *http.Request) *http.Request {
				marked := several.As(t, "reader", req)

				// Checked before serving: the chain removes the header from the
				// request it is served, so a check after serving could not tell
				// a clone from the request itself.
				assert.NotSame(t, req, marked, "As returns a copy")
				assert.Empty(t, req.Header.Values(DefaultHeader), "a request reused in a table keeps no earlier case's selection")

				return marked
			},
			assert: func(t *testing.T, given *http.Request, rec *httptest.ResponseRecorder) {
				assert.Equal(t, http.StatusOK, rec.Code)
				assert.Empty(t, given.Header.Values(DefaultHeader), "serving the copy leaves the given request unmarked")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			given := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, nil)
			marked := tc.mark(t, given)

			rec := httptest.NewRecorder()
			tc.router.ServeHTTP(rec, marked)

			tc.assert(t, given, rec)
		})
	}
}

// TestRealm_SelectionTokens pins that a selection is an unguessable value the
// realm issues, per user and for anonymous, never the user's key.
func TestRealm_SelectionTokens(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		entries []Entry
		assert  func(t *testing.T, realm *Realm)
	}

	cases := []testCase{
		{
			name:    "a user's value is 16 random bytes, base64url without padding, and not its key",
			entries: []Entry{User("reader")},
			assert: func(t *testing.T, realm *Realm) {
				name, value := realm.SelectionHeader(t, "reader")
				assert.Equal(t, DefaultHeader, name)
				assert.NotEqual(t, "reader", value)
				assert.NotContains(t, value, "reader")

				raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
				require.NoError(t, err)
				assert.Len(t, raw, 16)
				assert.NotEqual(t, make([]byte, 16), raw)
			},
		},
		{
			name:    "every user and anonymous get a value of their own",
			entries: []Entry{User("a"), User("b"), User("c")},
			assert: func(t *testing.T, realm *Realm) {
				seen := map[string]bool{}

				for _, key := range []string{"a", "b", "c"} {
					_, v := realm.SelectionHeader(t, key)
					require.NotEmpty(t, v)
					assert.False(t, seen[v], "the value of %q repeats another", key)
					seen[v] = true
				}

				_, anon := realm.AnonymousHeader(t)
				require.NotEmpty(t, anon)
				assert.False(t, seen[anon], "the anonymous value repeats a user's")
			},
		},
		{
			name:    "two realms give one key different values",
			entries: []Entry{User("reader")},
			assert: func(t *testing.T, realm *Realm) {
				other := NewRealm(t, User("reader"))

				_, mine := realm.SelectionHeader(t, "reader")
				_, theirs := other.SelectionHeader(t, "reader")
				assert.NotEqual(t, mine, theirs)

				_, myAnon := realm.AnonymousHeader(t)
				_, theirAnon := other.AnonymousHeader(t)
				assert.NotEqual(t, myAnon, theirAnon)
			},
		},
		{
			name:    "As carries the value SelectionHeader returns",
			entries: []Entry{User("reader")},
			assert: func(t *testing.T, realm *Realm) {
				name, value := realm.SelectionHeader(t, "reader")
				req := realm.As(t, "reader", httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
				assert.Equal(t, []string{value}, req.Header.Values(name))

				name, value = realm.AnonymousHeader(t)
				req = realm.Anonymous(t, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
				assert.Equal(t, []string{value}, req.Header.Values(name))
			},
		},
		{
			name:    "As and Anonymous mark a request built with no header map",
			entries: []Entry{User("reader")},
			assert: func(t *testing.T, realm *Realm) {
				bare := func() *http.Request {
					return (&http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/"}}).WithContext(t.Context())
				}

				_, value := realm.SelectionHeader(t, "reader")
				assert.Equal(t, []string{value}, realm.As(t, "reader", bare()).Header.Values(DefaultHeader))

				_, anon := realm.AnonymousHeader(t)
				assert.Equal(t, []string{anon}, realm.Anonymous(t, bare()).Header.Values(DefaultHeader))
			},
		},
		{
			name:    "WithHeader names the header, canonicalised",
			entries: []Entry{User("reader"), WithHeader("x-who")},
			assert: func(t *testing.T, realm *Realm) {
				name, _ := realm.SelectionHeader(t, "reader")
				assert.Equal(t, "X-Who", name)

				name, _ = realm.AnonymousHeader(t)
				assert.Equal(t, "X-Who", name)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			realm := NewRealm(t, tc.entries...)
			require.NotNil(t, realm)

			tc.assert(t, realm)
		})
	}
}

// sameBytes is a random source that returns the same bytes on every read.
type sameBytes struct{}

func (sameBytes) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0x5a
	}

	return len(p), nil
}

// TestRealm_SelectionTokenCollision pins that a drawn token equal to one
// already issued fails construction rather than letting two selections share a
// value. It swaps the package-level tokenSource, so it does not call
// t.Parallel: the parallel tests of the package wait until it has finished and
// restored the source.
func TestRealm_SelectionTokenCollision(t *testing.T) {
	saved := tokenSource
	tokenSource = sameBytes{}

	t.Cleanup(func() { tokenSource = saved })

	rec := &recordingTB{TB: t}
	realm := NewRealm(rec, User("a"), User("b"))

	assert.Nil(t, realm, "no realm is returned")
	require.Len(t, rec.failures, 1)
	assert.Contains(t, rec.failures[0], "collision")
	assert.NotContains(t, rec.failures[0], base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, selectionBytes)), "the message carries no token")
}

// TestRealm_UnknownSelection pins spec "A selection the realm did not issue is
// refused".
func TestRealm_UnknownSelection(t *testing.T) {
	t.Parallel()

	other := NewRealm(t, User("reader", readerGrants()))

	type testCase struct {
		name string
		mark func(t *testing.T, realm *Realm, req *http.Request) *http.Request
	}

	setHeader := func(values ...string) func(*testing.T, *Realm, *http.Request) *http.Request {
		return func(_ *testing.T, _ *Realm, req *http.Request) *http.Request {
			for _, v := range values {
				req.Header.Add(DefaultHeader, v)
			}

			return req
		}
	}

	cases := []testCase{
		{
			name: "another realm's selection of the same key",
			mark: func(t *testing.T, _ *Realm, req *http.Request) *http.Request { return other.As(t, "reader", req) },
		},
		{
			name: "another realm's anonymous selection",
			mark: func(t *testing.T, _ *Realm, req *http.Request) *http.Request { return other.Anonymous(t, req) },
		},
		{
			name: "the header set to a declared user's key",
			mark: setHeader("reader"),
		},
		{
			name: "an empty value",
			mark: setHeader(""),
		},
		{
			name: "a malformed value",
			mark: setHeader("%%%"),
		},
		{
			name: "two values, one of them valid",
			mark: func(t *testing.T, realm *Realm, req *http.Request) *http.Request {
				_, valid := realm.SelectionHeader(t, "reader")

				return setHeader(valid, "forged")(t, realm, req)
			},
		},
		{
			name: "one valid value sent twice",
			mark: func(t *testing.T, realm *Realm, req *http.Request) *http.Request {
				_, valid := realm.SelectionHeader(t, "reader")

				return setHeader(valid, valid)(t, realm, req)
			},
		},
		{
			name: "an unknown value on a request that also carries a caller, so unknown is judged before conflict",
			mark: func(t *testing.T, realm *Realm, req *http.Request) *http.Request {
				withCaller := req.WithContext(realm.Context(t, req.Context(), "reader"))

				return setHeader("forged")(t, realm, withCaller)
			},
		},
		{
			name: "a valid value with surrounding text",
			mark: func(t *testing.T, realm *Realm, req *http.Request) *http.Request {
				_, valid := realm.SelectionHeader(t, "reader")

				return setHeader(valid+"x")(t, realm, req)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			realm := NewRealm(t, User("reader", readerGrants()), User("nobody"), DefaultUser("reader"))
			handler, probe := newGuardedRouter(t, realm)

			req := tc.mark(t, realm, httptest.NewRequestWithContext(t.Context(), http.MethodGet, vesselsPath, nil))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			// Every unissued selection is refused alike: 500, the
			// unknown-selection sentinel, the route not run, and no user key in
			// the error.
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			require.ErrorIs(t, probe.surfaced(), ErrUnknownSelection)
			assert.ErrorIs(t, probe.surfaced(), httpsec.ErrConfig)
			assert.Zero(t, probe.ran(), "the route does not run")
			assert.NotContains(t, probe.surfaced().Error(), "reader")
		})
	}
}

// TestRealm_IdentityConflict pins spec "A selection on a request a real
// credential authenticated is refused": a caller already on the request when
// the realm runs, wherever it came from, conflicts with any selection.
func TestRealm_IdentityConflict(t *testing.T) {
	t.Parallel()

	alice := &identity.Principal{ID: "alice", Username: "alice"}

	type testCase struct {
		name  string
		build func(t *testing.T) (http.Handler, *http.Request, *routeProbe)
	}

	cases := []testCase{
		{
			name: "a valid bearer token and a user selection",
			build: func(t *testing.T) (http.Handler, *http.Request, *routeProbe) {
				bearer, tok := bearerFor(t, alice)
				realm := NewRealm(t, User("reader", readerGrants()), User("nobody"))
				handler, probe := newGuardedRouter(t, realm, bearer)

				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil)
				req.Header.Set("Authorization", "Bearer "+tok)

				return handler, realm.As(t, "reader", req), probe
			},
		},
		{
			name: "a valid bearer token and an anonymous selection",
			build: func(t *testing.T) (http.Handler, *http.Request, *routeProbe) {
				bearer, tok := bearerFor(t, alice)
				realm := NewRealm(t, User("reader", readerGrants()))
				handler, probe := newGuardedRouter(t, realm, bearer)

				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil)
				req.Header.Set("Authorization", "Bearer "+tok)

				return handler, realm.Anonymous(t, req), probe
			},
		},
		{
			name: "a request built on a realm.Context context and a user selection",
			build: func(t *testing.T) (http.Handler, *http.Request, *routeProbe) {
				realm := NewRealm(t, User("reader", readerGrants()), User("nobody"))
				handler, probe := newGuardedRouter(t, realm)

				ctx := realm.Context(t, t.Context(), "reader")
				req := httptest.NewRequestWithContext(ctx, http.MethodGet, mePath, nil)

				return handler, realm.As(t, "nobody", req), probe
			},
		},
		{
			name: "a consumer interceptor that set only the authentication result, and a user selection",
			build: func(t *testing.T) (http.Handler, *http.Request, *routeProbe) {
				setsResultOnly := interceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
					ex.Authentication = &authenticate.Authentication{Principal: alice, Time: time.Now()}

					return next(ex)
				})

				realm := NewRealm(t, User("reader", readerGrants()), User("nobody"))
				handler, probe := newGuardedRouter(t, realm,
					httpsec.RegisterInterceptor(setsResultOnly, httpsec.OrderBearerToken))

				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil)

				return handler, realm.As(t, "reader", req), probe
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			handler, req, probe := tc.build(t)

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			// Every source of a present caller is refused alike: 500, the
			// conflict sentinel, the route not run, and an error naming neither
			// a user nor a first factor.
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			require.ErrorIs(t, probe.surfaced(), ErrIdentityConflict)
			assert.ErrorIs(t, probe.surfaced(), httpsec.ErrConfig)
			assert.Zero(t, probe.ran(), "the route does not run")

			text := strings.ToLower(probe.surfaced().Error())
			for _, word := range []string{"alice", "reader", "nobody", "bearer"} {
				assert.NotContains(t, text, word)
			}
		})
	}
}

// authenticatorFunc adapts a function to authenticate.Authenticator.
type authenticatorFunc func(ctx context.Context, c identity.Credentials) (*authenticate.Authentication, error)

func (f authenticatorFunc) Authenticate(ctx context.Context, c identity.Credentials) (*authenticate.Authentication, error) {
	return f(ctx, c)
}

// TestRealm_IgnoredBeforeItsSlot pins the scope of spec "A selection the realm
// did not issue is refused": a request answered by an endpoint below the
// realm's slot never reaches the realm, so its mark is neither checked nor
// removed, and a closed realm does not refuse it. The realm is closed when the
// requests are sent, so a realm that ran would refuse every one of them.
func TestRealm_IgnoredBeforeItsSlot(t *testing.T) {
	t.Parallel()

	alice := &identity.Principal{ID: "alice", Username: "alice"}

	type testCase struct {
		name     string
		password string
		// mark marks req; issued is a valid selection the realm issued
		// while it was open.
		mark   func(issued string, req *http.Request)
		assert func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe)
	}

	notJudgedByTheRealm := func(t *testing.T, probe *routeProbe) {
		t.Helper()

		assert.NotErrorIs(t, probe.surfaced(), ErrRealmClosed)
		assert.NotErrorIs(t, probe.surfaced(), ErrUnknownSelection)
		assert.NotErrorIs(t, probe.surfaced(), ErrIdentityConflict)
		assert.Zero(t, probe.ran(), "the sign-in endpoint answers; no route runs")
	}

	signedIn := func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe) {
		assert.Equal(t, http.StatusOK, rec.Code, "surfaced: %v", probe.surfaced())
		assert.Contains(t, rec.Body.String(), "access_token")
		notJudgedByTheRealm(t, probe)
	}

	cases := []testCase{
		{
			name:     "valid credentials and a forged mark",
			password: "secret",
			mark:     func(_ string, req *http.Request) { req.Header.Set(DefaultHeader, "forged") },
			assert:   signedIn,
		},
		{
			name:     "valid credentials and the realm's own mark, issued before it closed",
			password: "secret",
			mark:     func(issued string, req *http.Request) { req.Header.Set(DefaultHeader, issued) },
			assert:   signedIn,
		},
		{
			name:     "a wrong password and a forged mark",
			password: "wrong",
			mark:     func(_ string, req *http.Request) { req.Header.Set(DefaultHeader, "forged") },
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, probe *routeProbe) {
				assert.Equal(t, http.StatusUnauthorized, rec.Code, "the endpoint refuses by its own credentials")
				assert.ErrorIs(t, probe.surfaced(), authenticate.ErrAuthenticationFailed)
				notJudgedByTheRealm(t, probe)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				handler http.Handler
				probe   *routeProbe
				issued  string
			)

			t.Run("build", func(t *testing.T) {
				realm := NewRealm(t, User("reader", readerGrants()), User("nobody"))
				_, issued = realm.SelectionHeader(t, "reader")
				handler, probe = newGuardedRouter(t, realm, formLogin(t, alice))
			})
			require.NotNil(t, handler)

			form := url.Values{
				httpsec.DefaultLoginUsernameParam: {"alice"},
				httpsec.DefaultLoginPasswordParam: {tc.password},
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, httpsec.DefaultLoginPath,
				strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			tc.mark(issued, req)

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			tc.assert(t, rec, probe)
		})
	}
}

// formLogin enables form login, signing caller in for the password "secret"
// and refusing every other.
func formLogin(t *testing.T, caller *identity.Principal) httpsec.Option {
	t.Helper()

	sessions, err := session.New()
	require.NoError(t, err)

	keys, err := signingkey.New(t.Context(), signingkey.WithKeyStore(signingkey.NewMemoryKeyStore()))
	require.NoError(t, err)

	gen, err := token.NewGenerator(keys, token.WithoutIssuer(), token.WithoutAudience())
	require.NoError(t, err)

	attempts, err := lockout.NewMemoryAttemptStore()
	require.NoError(t, err)

	authn := authenticatorFunc(func(_ context.Context, c identity.Credentials) (*authenticate.Authentication, error) {
		up, ok := c.(*identity.UsernamePassword)
		if !ok {
			return nil, authenticate.ErrUnsupportedCredentials
		}

		if up.Username != caller.Username || !bytes.Equal(up.Password, []byte("secret")) {
			return nil, authenticate.ErrAuthenticationFailed
		}

		return &authenticate.Authentication{Principal: caller, Time: time.Now()}, nil
	})

	return httpsec.EnableFormLogin(httpsec.FormLoginDeps{
		Authenticator: authn,
		Sessions:      sessions,
		Tokens:        gen,
		Attempts:      attempts,
	})
}

// TestRealm_RemovesSelectionHeader pins specs "The selection is removed before
// the route" and "The selection header name is replaceable".
func TestRealm_RemovesSelectionHeader(t *testing.T) {
	t.Parallel()

	type seen struct {
		status  int
		err     error
		ran     int
		caller  string
		headers http.Header // the headers the route read
	}

	type testCase struct {
		name   string
		serve  func(t *testing.T) seen
		assert func(t *testing.T, s seen)
	}

	// overRouter serves req, marked by mark, through the guarded net/http
	// router of realm.
	overRouter := func(t *testing.T, realm *Realm, mark func(*http.Request) *http.Request, opts ...httpsec.Option) seen {
		t.Helper()

		handler, probe := newGuardedRouter(t, realm, opts...)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil)
		req.RemoteAddr = "127.0.0.1:4321"
		req.Header.Set("X-Forwarded-For", "203.0.113.9")

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, mark(req))

		return seen{
			status:  rec.Code,
			err:     probe.surfaced(),
			ran:     probe.ran(),
			caller:  rec.Header().Get(callerHeader),
			headers: probe.seenHeaders(),
		}
	}

	// overAdapter runs a chain carrying only the realm's option over a
	// consumer's own request adapter, built by adapt over a net/http request
	// marked by mark, as an integration other than the library's runs it.
	overAdapter := func(t *testing.T, realm *Realm, mark func(*http.Request) *http.Request,
		adapt func(*http.Request) httpsec.Request,
	) seen {
		t.Helper()

		chain, err := httpsec.New(realm.Option())
		require.NoError(t, err)

		var s seen

		step := chain.Assemble(func(ex *httpsec.Exchange) error {
			s.ran++
			s.headers = http.Header{}

			for _, name := range []string{DefaultHeader, "X-Who"} {
				if v := ex.Request.HeaderValues(name); len(v) > 0 {
					s.headers[name] = v
				}
			}

			if p, ok := identity.PrincipalFromContext(ex.Context()); ok {
				s.caller = string(p.ID)
			}

			return nil
		})

		req := mark(httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil))
		rec := httptest.NewRecorder()

		s.err = step(httpsec.NewExchange(t.Context(), adapt(req), httpsec.NewHTTPResponseWriter(rec)))
		s.status = http.StatusOK
		if s.err != nil {
			s.status = httpsec.StatusForError(s.err)
		}

		return s
	}

	noRemoval := func(req *http.Request) httpsec.Request { return withoutDelHeaders{httpsec.NewHTTPRequest(req)} }
	lowerCase := func(req *http.Request) httpsec.Request { return newLowerCaseRequest(req) }

	servedWithoutSelection := func(key string) func(*testing.T, seen) {
		return func(t *testing.T, s seen) {
			require.Equal(t, http.StatusOK, s.status, "surfaced: %v", s.err)
			require.Equal(t, 1, s.ran)
			assert.Equal(t, key, s.caller)
			assert.Empty(t, s.headers.Values(DefaultHeader), "the route reads no selection")
			assert.Empty(t, s.headers.Values("X-Who"))
		}
	}

	tp := httpsec.TrustedProxies{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Headers:  httpsec.XForwarded(httpsec.ForwardedFor),
	}

	cases := []testCase{
		{
			name: "plain chain",
			serve: func(t *testing.T) seen {
				realm := NewRealm(t, User("reader"), User("nobody"))

				return overRouter(t, realm, func(r *http.Request) *http.Request { return realm.As(t, "reader", r) })
			},
			assert: servedWithoutSelection("reader"),
		},
		{
			name: "plain chain, anonymous selection on a one-user realm",
			serve: func(t *testing.T) seen {
				realm := NewRealm(t, User("reader"))

				// An unguarded route, so the anonymous request reaches it and
				// records what it read.
				chain, err := httpsec.New(realm.Option())
				require.NoError(t, err)

				probe := &routeProbe{}
				req := realm.Anonymous(t, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/open", nil))
				rec := httptest.NewRecorder()
				chain.Middleware()(http.HandlerFunc(probe.route)).ServeHTTP(rec, req)

				return seen{status: rec.Code, ran: probe.ran(), caller: rec.Header().Get(callerHeader), headers: probe.seenHeaders()}
			},
			assert: servedWithoutSelection(""),
		},
		{
			name: "trusted-proxies chain",
			serve: func(t *testing.T) seen {
				realm := NewRealm(t, User("reader"), User("nobody"))

				return overRouter(t, realm, func(r *http.Request) *http.Request { return realm.As(t, "reader", r) },
					httpsec.EnableTrustedProxies(tp))
			},
			assert: servedWithoutSelection("reader"),
		},
		{
			name: "trusted-proxies chain with a custom, non-reserved WithHeader still selects",
			serve: func(t *testing.T) seen {
				realm := NewRealm(t, User("reader"), User("nobody"), WithHeader("X-Who"))

				return overRouter(t, realm, func(r *http.Request) *http.Request { return realm.As(t, "reader", r) },
					httpsec.EnableTrustedProxies(tp))
			},
			assert: servedWithoutSelection("reader"),
		},
		{
			name: "WithHeader: the selection travels in the named header and is removed",
			serve: func(t *testing.T) seen {
				realm := NewRealm(t, User("reader"), User("nobody"), WithHeader("x-who"))

				return overRouter(t, realm, func(r *http.Request) *http.Request {
					name, _ := realm.SelectionHeader(t, "reader")
					require.Equal(t, "X-Who", name)

					return realm.As(t, "reader", r)
				})
			},
			assert: servedWithoutSelection("reader"),
		},
		{
			name: "WithHeader: the default header is neither read nor removed",
			serve: func(t *testing.T) seen {
				realm := NewRealm(t, User("reader"), User("nobody"), DefaultUser("reader"), WithHeader("X-Who"))

				return overRouter(t, realm, func(r *http.Request) *http.Request {
					r.Header.Set(DefaultHeader, "under-the-default-name")

					return r
				})
			},
			assert: func(t *testing.T, s seen) {
				require.Equal(t, http.StatusOK, s.status, "surfaced: %v", s.err)
				assert.Equal(t, "reader", s.caller, "an unmarked request runs as the default user")
				assert.Equal(t, []string{"under-the-default-name"}, s.headers.Values(DefaultHeader))
			},
		},
		{
			name: "an unmarked request with a non-canonical selection header key never shows it to the route",
			serve: func(t *testing.T) seen {
				realm := NewRealm(t, User("reader"))

				return overRouter(t, realm, func(r *http.Request) *http.Request {
					// A hand-built map key the canonical lookup does not find,
					// so the realm sees the request as unmarked.
					r.Header["scrty-test-identity"] = []string{"x"}

					return r
				})
			},
			assert: func(t *testing.T, s seen) {
				require.Equal(t, http.StatusOK, s.status, "surfaced: %v", s.err)
				assert.Equal(t, "reader", s.caller, "an unmarked request runs as the default user")

				for name := range s.headers {
					assert.False(t, strings.EqualFold(name, DefaultHeader), "the route read %q", name)
				}
			},
		},
		{
			name: "a consumer adapter without DelHeaders refuses a marked request",
			serve: func(t *testing.T) seen {
				realm := NewRealm(t, User("reader"), User("nobody"))

				return overAdapter(t, realm, func(r *http.Request) *http.Request { return realm.As(t, "reader", r) }, noRemoval)
			},
			assert: func(t *testing.T, s seen) {
				assert.Equal(t, http.StatusInternalServerError, s.status)
				require.ErrorIs(t, s.err, ErrSelectionNotRemovable)
				assert.ErrorIs(t, s.err, httpsec.ErrConfig)
				assert.Zero(t, s.ran, "the route does not run")
			},
		},
		{
			name: "a consumer adapter without DelHeaders serves an unmarked request",
			serve: func(t *testing.T) seen {
				realm := NewRealm(t, User("reader"))

				return overAdapter(t, realm, func(r *http.Request) *http.Request { return r }, noRemoval)
			},
			assert: servedWithoutSelection("reader"),
		},
		{
			name: "a consumer adapter storing lower-case names has the selection removed",
			serve: func(t *testing.T) seen {
				realm := NewRealm(t, User("reader"), User("nobody"))

				return overAdapter(t, realm, func(r *http.Request) *http.Request { return realm.As(t, "reader", r) }, lowerCase)
			},
			assert: servedWithoutSelection("reader"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.serve(t))
		})
	}
}

// withoutDelHeaders is a consumer's request adapter that cannot remove
// headers: embedding the interface hides the library adapter's DelHeaders.
type withoutDelHeaders struct{ httpsec.Request }

// lowerCaseRequest is a consumer's request adapter that stores header names
// in lower case, as some frameworks do, and can remove them. It shows the
// realm's removal does not depend on how the adapter spells a name.
type lowerCaseRequest struct {
	httpsec.Request
	headers map[string][]string
}

func newLowerCaseRequest(req *http.Request) *lowerCaseRequest {
	headers := make(map[string][]string, len(req.Header))
	for name, values := range req.Header {
		headers[strings.ToLower(name)] = slices.Clone(values)
	}

	return &lowerCaseRequest{Request: httpsec.NewHTTPRequest(req), headers: headers}
}

func (r *lowerCaseRequest) Header(name string) string {
	if v := r.headers[strings.ToLower(name)]; len(v) > 0 {
		return v[0]
	}

	return ""
}

func (r *lowerCaseRequest) HeaderValues(name string) []string {
	return slices.Clone(r.headers[strings.ToLower(name)])
}

func (r *lowerCaseRequest) DelHeaders(match func(name string) bool) {
	for name := range r.headers {
		if match(name) {
			delete(r.headers, name)
		}
	}
}

// TestRealm_SelectionFailsClosed pins D9 for the selection methods: a mistake
// fails the calling test, and the method then returns the request unchanged,
// or an empty header pair, even when the failure report does not stop the
// goroutine.
func TestRealm_SelectionFailsClosed(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		realm  func(t *testing.T) *Realm
		act    func(tb testing.TB, realm *Realm, req *http.Request) any
		assert func(t *testing.T, rec *recordingTB, given *http.Request, got any)
	}

	declared := func(t *testing.T) *Realm { return NewRealm(t, User("u")) }
	nilRealm := func(*testing.T) *Realm { return nil }
	closedRealm := func(t *testing.T) *Realm {
		var r *Realm

		t.Run("owner", func(t *testing.T) { r = NewRealm(t, User("u")) })
		require.NotNil(t, r)

		return r
	}

	as := func(key string) func(testing.TB, *Realm, *http.Request) any {
		return func(tb testing.TB, realm *Realm, req *http.Request) any { return realm.As(tb, key, req) }
	}
	anonymous := func(tb testing.TB, realm *Realm, req *http.Request) any { return realm.Anonymous(tb, req) }
	selectionHeader := func(key string) func(testing.TB, *Realm, *http.Request) any {
		return func(tb testing.TB, realm *Realm, _ *http.Request) any {
			name, value := realm.SelectionHeader(tb, key)

			return [2]string{name, value}
		}
	}
	anonymousHeader := func(tb testing.TB, realm *Realm, _ *http.Request) any {
		name, value := realm.AnonymousHeader(tb)

		return [2]string{name, value}
	}

	requestUnchanged := func(wants ...string) func(*testing.T, *recordingTB, *http.Request, any) {
		return func(t *testing.T, rec *recordingTB, given *http.Request, got any) {
			require.Len(t, rec.failures, 1)

			for _, want := range wants {
				assert.Contains(t, rec.failures[0], want)
			}

			gotReq, ok := got.(*http.Request)
			require.True(t, ok)
			assert.Same(t, given, gotReq, "the request is returned unchanged")
			assert.Empty(t, given.Header.Values(DefaultHeader))
		}
	}

	emptyPair := func(wants ...string) func(*testing.T, *recordingTB, *http.Request, any) {
		return func(t *testing.T, rec *recordingTB, _ *http.Request, got any) {
			require.Len(t, rec.failures, 1)

			for _, want := range wants {
				assert.Contains(t, rec.failures[0], want)
			}

			assert.Equal(t, [2]string{}, got)
		}
	}

	cases := []testCase{
		{name: "As of an undeclared key", realm: declared, act: as("ghost"), assert: requestUnchanged(`"ghost"`)},
		{name: "As on a nil realm", realm: nilRealm, act: as("u"), assert: requestUnchanged(`"u"`, "realm is nil")},
		{name: "As on a closed realm", realm: closedRealm, act: as("u"), assert: requestUnchanged(`"u"`, "after its test ended")},
		{
			name:  "As of a nil request",
			realm: declared,
			act:   func(tb testing.TB, realm *Realm, _ *http.Request) any { return realm.As(tb, "u", nil) },
			assert: func(t *testing.T, rec *recordingTB, _ *http.Request, got any) {
				require.Len(t, rec.failures, 1)
				assert.Contains(t, rec.failures[0], "nil request")
				assert.Nil(t, got)
			},
		},
		{name: "Anonymous on a nil realm", realm: nilRealm, act: anonymous, assert: requestUnchanged("realm is nil")},
		{name: "Anonymous on a closed realm", realm: closedRealm, act: anonymous, assert: requestUnchanged("after its test ended")},
		{
			name:  "Anonymous of a nil request",
			realm: declared,
			act:   func(tb testing.TB, realm *Realm, _ *http.Request) any { return realm.Anonymous(tb, nil) },
			assert: func(t *testing.T, rec *recordingTB, _ *http.Request, got any) {
				require.Len(t, rec.failures, 1)
				assert.Contains(t, rec.failures[0], "nil request")
				assert.Nil(t, got)
			},
		},
		{name: "SelectionHeader of an undeclared key", realm: declared, act: selectionHeader("ghost"), assert: emptyPair(`"ghost"`)},
		{name: "SelectionHeader on a nil realm", realm: nilRealm, act: selectionHeader("u"), assert: emptyPair(`"u"`, "realm is nil")},
		{name: "SelectionHeader on a closed realm", realm: closedRealm, act: selectionHeader("u"), assert: emptyPair(`"u"`, "after its test ended")},
		{name: "AnonymousHeader on a nil realm", realm: nilRealm, act: anonymousHeader, assert: emptyPair("realm is nil")},
		{name: "AnonymousHeader on a closed realm", realm: closedRealm, act: anonymousHeader, assert: emptyPair("after its test ended")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			realm := tc.realm(t)
			rec := &recordingTB{TB: t}
			given := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)

			got := tc.act(rec, realm, given)
			tc.assert(t, rec, given, got)
		})
	}
}

// TestRealm_As_ReplacesNonCanonicalSelection pins that As replaces a selection
// already on the request even when a hand-built header map holds it under a
// non-canonical key: the request that goes on the wire carries one selection,
// and runs as the user As names.
func TestRealm_As_ReplacesNonCanonicalSelection(t *testing.T) {
	t.Parallel()

	realm := NewRealm(t, User("reader", readerGrants()))
	router, _ := newGuardedRouter(t, realm)

	server := httptest.NewServer(router)
	t.Cleanup(server.Close)

	_, anonymous := realm.AnonymousHeader(t)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+vesselsPath, nil)
	require.NoError(t, err)

	req.Header["scrty-test-identity"] = []string{anonymous}

	marked := realm.As(t, "reader", req)

	assert.Len(t, marked.Header, 1, "the selection is held under one key")

	resp, err := server.Client().Do(marked)
	require.NoError(t, err)

	defer func() { require.NoError(t, resp.Body.Close()) }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
}
