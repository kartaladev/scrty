package httpsec_test

import (
	"context"
	"crypto/elliptic"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/ratelimit"
)

// confineEndpoints builds a chain with session-reference authentication and
// opts, and returns the endpoints it lists.
func confineEndpoints(t *testing.T, opts ...httpsec.Option) []httpsec.Endpoint {
	t.Helper()

	h := newAuthHarness(t)

	chain, err := httpsec.New(append([]httpsec.Option{
		httpsec.EnableSessionBearer(h.sessionBearerDeps()),
	}, opts...)...)
	require.NoError(t, err)

	return chain.Endpoints()
}

// everySessionEndpoint lists a chain that enables the built-ins a session
// reference is presented to (the provider's resume and consents, renewal, the
// signal stream, session management) beside form login, whose path a
// consumer's sign-in page also answers in other methods.
func everySessionEndpoint(t *testing.T) []httpsec.Endpoint {
	t.Helper()

	w := newOPFlow(t, flowSetup{chain: func(t *testing.T, w *opFlow) []httpsec.Option {
		t.Helper()

		return []httpsec.Option{
			httpsec.WithLogger(slog.New(slog.DiscardHandler)),
			httpsec.EnableSessionManagement(),
			httpsec.EnableSessionRenewal(httpsec.SessionRenewalDeps{Users: w.users}),
			httpsec.EnableSessionSignals(httpsec.SessionSignals{}),
			httpsec.EnableFormLogin(httpsec.FormLoginDeps{
				Authenticator: NewMockAuthenticator(gomock.NewController(t)),
				Sessions:      w.sessions,
				Attempts:      NewMockAttemptStore(gomock.NewController(t)),
			}),
		}
	}})

	return w.chain.Endpoints()
}

// TestSessionBearerAcceptedRequests pins which requests count as ones the
// chain answers, read from its endpoint inventory: the listed path, compared
// decoded and exact, with a path parameter matching one non-empty segment and
// a subtree matching beneath its path, and a listed method, HEAD only where
// listed, or any method on an endpoint that answers 405 itself.
func TestSessionBearerAcceptedRequests(t *testing.T) {
	t.Parallel()

	every := everySessionEndpoint(t)
	underBase := confineEndpoints(t, httpsec.WithBasePath("/api/v1/auth"), httpsec.EnableSessionManagement())
	noManagement := confineEndpoints(t, httpsec.EnableSessionRenewal(httpsec.SessionRenewalDeps{
		Users: NewMockUserLoader(gomock.NewController(t)),
	}))
	bare := confineEndpoints(t)

	// subtree is a built-in answering POST beneath /mfa/verify, declared as the
	// second-factor endpoints declare theirs.
	subtree := []httpsec.Endpoint{{
		Methods:      []string{http.MethodPost},
		Path:         "/mfa/verify/{method}",
		Match:        httpsec.MatchSubtree,
		OtherMethods: httpsec.OtherMethodsPassThrough,
		OperationID:  httpsec.OperationMFAVerify,
		PlacedBy:     "WithMFAVerifyPrefix",
		Requires:     httpsec.RequiresPendingSecondFactor,
	}}

	// template is a template built-in at /things/{id}/archive, answering methods
	// and handling every other method as other says. archive answers POST and
	// passes other methods through; archiveGet answers GET likewise;
	// archiveRefusing answers POST and 405s every other method itself.
	template := func(other httpsec.MethodPolicy, methods ...string) []httpsec.Endpoint {
		return []httpsec.Endpoint{{
			Methods:      methods,
			Path:         "/things/{id}/archive",
			Match:        httpsec.MatchTemplate,
			OtherMethods: other,
			OperationID:  "scrty.test.archive",
			PlacedBy:     "WithTemplateTestPath",
			Requires:     httpsec.RequiresNothing,
		}}
	}
	archive := template(httpsec.OtherMethodsPassThrough, http.MethodPost)
	archiveGet := template(httpsec.OtherMethodsPassThrough, http.MethodGet)
	archiveRefusing := template(httpsec.OtherMethodsRefused, http.MethodPost)

	type testCase struct {
		name    string
		eps     []httpsec.Endpoint
		method  string
		path    string
		escaped *string // the path as sent; nil means AcceptedBuiltIn derives it
		assert  func(t *testing.T, accepted bool)
	}

	// sent gives a case's path as the client sent it, which may be empty.
	sent := func(escaped string) *string { return &escaped }

	accepted := func(t *testing.T, ok bool) {
		t.Helper()
		assert.True(t, ok, "the chain answers this request")
	}

	refused := func(t *testing.T, ok bool) {
		t.Helper()
		assert.False(t, ok, "the chain does not answer this request")
	}

	const (
		get  = http.MethodGet
		head = http.MethodHead
		post = http.MethodPost
		put  = http.MethodPut
		del  = http.MethodDelete
	)

	// refusingSubtree is a subtree built-in that answers other methods 405
	// itself, as the provider's endpoints do on their exact paths.
	refusingSubtree := []httpsec.Endpoint{{
		Methods:      []string{http.MethodPost},
		Path:         "/mfa/verify/{method}",
		Match:        httpsec.MatchSubtree,
		OtherMethods: httpsec.OtherMethodsRefused,
		OperationID:  httpsec.OperationMFAVerify,
		PlacedBy:     "WithMFAVerifyPrefix",
		Requires:     httpsec.RequiresPendingSecondFactor,
	}}

	cases := []testCase{
		{name: "the provider's resume", eps: every, method: post, path: "/oauth2/authorize/resume", assert: accepted},
		{name: "the provider's consent listing", eps: every, method: get, path: "/oauth2/consents", assert: accepted},
		{name: "a consent revocation names its client in a segment", eps: every, method: del, path: "/oauth2/consents/web-app", assert: accepted},
		{name: "an empty client segment", eps: every, method: del, path: "/oauth2/consents/", assert: refused},
		{name: "a client segment and more", eps: every, method: del, path: "/oauth2/consents/a/b", assert: refused},
		{name: "session renewal", eps: every, method: post, path: "/session/renewal", assert: accepted},
		{name: "the signal stream", eps: every, method: get, path: "/session/signals", assert: accepted},
		{name: "HEAD on the signal stream, which answers 405 itself", eps: every, method: head, path: "/session/signals", assert: accepted},
		{name: "PUT on the signal stream, which answers 405 itself", eps: every, method: put, path: "/session/signals", assert: accepted},
		{name: "another method on the provider's resume, which answers 405 itself", eps: every, method: put, path: "/oauth2/authorize/resume", assert: accepted},
		{name: "HEAD on the session listing, which passes it through", eps: every, method: head, path: "/sessions", assert: refused},
		{name: "HEAD on form login, which passes it through", eps: every, method: head, path: "/sign-in/password", assert: refused},
		{name: "the session listing", eps: every, method: get, path: "/sessions", assert: accepted},
		{name: "ending one sign-in", eps: every, method: del, path: "/sessions/abc", assert: accepted},
		{name: "a method session management does not list", eps: every, method: put, path: "/sessions", assert: refused},
		{name: "form login itself", eps: every, method: post, path: "/sign-in/password", assert: accepted},
		{name: "the consumer's sign-in page, reached by a passed-through method", eps: every, method: get, path: "/sign-in/password", assert: refused},
		{name: "a doubled slash no built-in answers", eps: every, method: get, path: "//sessions", assert: refused},
		{name: "a trailing slash no built-in answers", eps: every, method: get, path: "/sessions/", assert: refused},
		{name: "a lower-case method no built-in answers", eps: every, method: "get", path: "/sessions", assert: refused},
		{name: "a consumer route", eps: every, method: get, path: "/api/v1/vessels", assert: refused},
		{name: "session management disabled", eps: noManagement, method: get, path: "/sessions", assert: refused},
		{name: "under a base path, the resolved path", eps: underBase, method: get, path: "/api/v1/auth/sessions", assert: accepted},
		{name: "under a base path, the default path", eps: underBase, method: get, path: "/sessions", assert: refused},
		{name: "no session endpoints, the renewal path", eps: bare, method: post, path: "/session/renewal", assert: refused},
		{name: "no session endpoints, the root", eps: bare, method: get, path: "/", assert: refused},
		{name: "no endpoints at all", eps: nil, method: get, path: "/sessions", assert: refused},
		{name: "a subtree, a step beneath it", eps: subtree, method: post, path: "/mfa/verify/totp", assert: accepted},
		{name: "a subtree, deeper beneath it", eps: subtree, method: post, path: "/mfa/verify/totp/again", assert: accepted},
		{name: "a subtree, its own path", eps: subtree, method: post, path: "/mfa/verify", assert: accepted},
		{name: "a subtree, a sibling sharing its prefix", eps: subtree, method: post, path: "/mfa/verifyx", assert: refused},
		{name: "a subtree, a method it does not list", eps: subtree, method: get, path: "/mfa/verify/totp", assert: refused},
		{name: "a subtree answering 405 itself, another method beneath it", eps: refusingSubtree, method: get, path: "/mfa/verify/totp", assert: accepted},
		{name: "a subtree answering 405 itself, a sibling sharing its prefix", eps: refusingSubtree, method: get, path: "/mfa/verifyx", assert: refused},
		{name: "a template, a value in its parameter", eps: archive, method: post, path: "/things/42/archive", assert: accepted},
		{name: "a template, an escaped space in its value", eps: archive, method: post, path: "/things/a b/archive", escaped: sent("/things/a%20b/archive"), assert: accepted},
		{name: "a template, one segment deeper", eps: archive, method: post, path: "/things/42/archive/now", assert: refused},
		{name: "a template, one segment shallower", eps: archive, method: post, path: "/things/42", assert: refused},
		{name: "a template, an empty value", eps: archive, method: post, path: "/things//archive", assert: refused},
		{name: "a template, a literal that differs", eps: archive, method: post, path: "/things/42/restore", assert: refused},
		{name: "a template, an encoded letter in its literal", eps: archive, method: post, path: "/things/42/archive", escaped: sent("/things/42/%61rchive"), assert: refused},
		{name: "a template, an empty path as sent, which a request does not carry", eps: archive, method: post, path: "/things/42/archive", escaped: sent(""), assert: refused},
		{name: "a template, a trailing slash", eps: archive, method: post, path: "/things/42/archive/", assert: refused},
		{name: "a template, an encoded slash in its value", eps: archive, method: post, path: "/things/a/b/archive", escaped: sent("/things/a%2Fb/archive"), assert: refused},
		{name: "a template, a lower-case encoded slash in its value", eps: archive, method: post, path: "/things/a/b/archive", escaped: sent("/things/a%2fb/archive"), assert: refused},
		{name: "a template, an encoded slash that moves the parameter into the literal", eps: archive, method: post, path: "/things/x/archive", escaped: sent("/things/x%2Farchive"), assert: refused},
		{name: "a template, a method it does not list", eps: archive, method: get, path: "/things/42/archive", assert: refused},
		{name: "a template, HEAD on a POST one", eps: archive, method: head, path: "/things/42/archive", assert: refused},
		{name: "a template passing others through, HEAD on a GET one", eps: archiveGet, method: head, path: "/things/42/archive", assert: refused},
		{name: "a template listing HEAD, HEAD on it", eps: template(httpsec.OtherMethodsPassThrough, get, head), method: head, path: "/things/42/archive", assert: accepted},
		{name: "a template answering 405 itself, HEAD on a GET one", eps: template(httpsec.OtherMethodsRefused, get), method: head, path: "/things/42/archive", assert: accepted},
		{name: "a template answering 405 itself, another method", eps: archiveRefusing, method: put, path: "/things/42/archive", assert: accepted},
		{name: "a template answering 405 itself, a path of another shape", eps: archiveRefusing, method: put, path: "/things/42", assert: refused},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if tc.escaped == nil {
				tc.assert(t, httpsec.AcceptedBuiltIn(tc.eps, tc.method, tc.path))

				return
			}

			tc.assert(t, httpsec.AcceptedBuiltInEscaped(tc.eps, tc.method, tc.path, *tc.escaped))
		})
	}
}

// TestSessionBearerAcceptedRequests_MatchAllocatesNothing pins that judging a
// request against the chain's endpoints allocates nothing, on a hit, a miss,
// a segment endpoint, a subtree endpoint and a template endpoint alike.
//
// It does not run in parallel: testing.AllocsPerRun refuses to.
func TestSessionBearerAcceptedRequests_MatchAllocatesNothing(t *testing.T) { //nolint:paralleltest // AllocsPerRun panics in a parallel test
	match := httpsec.AcceptedBuiltInMatcher(append(everySessionEndpoint(t), httpsec.Endpoint{
		Methods: []string{http.MethodPost}, Path: "/mfa/verify/{method}", Match: httpsec.MatchSubtree,
		OtherMethods: httpsec.OtherMethodsPassThrough, OperationID: httpsec.OperationMFAVerify,
		PlacedBy: "WithMFAVerifyPrefix", Requires: httpsec.RequiresPendingSecondFactor,
	}, httpsec.Endpoint{
		Methods: []string{http.MethodPost}, Path: "/things/{id}/archive", Match: httpsec.MatchTemplate,
		OtherMethods: httpsec.OtherMethodsPassThrough, OperationID: "scrty.test.archive",
		PlacedBy: "WithTemplateTestPath", Requires: httpsec.RequiresNothing,
	}))

	require.True(t, match(http.MethodPost, "/things/42/archive", "/things/42/archive"),
		"the template hit is measured")
	require.False(t, match(http.MethodPost, "/things/a/b/archive", "/things/a%2Fb/archive"),
		"the encoded slash is refused")

	allocs := testing.AllocsPerRun(100, func() {
		_ = match(http.MethodPost, "/oauth2/authorize/resume", "/oauth2/authorize/resume")
		_ = match(http.MethodDelete, "/oauth2/consents/web-app", "/oauth2/consents/web-app")
		_ = match(http.MethodPost, "/mfa/verify/totp", "/mfa/verify/totp")
		_ = match(http.MethodPost, "/things/42/archive", "/things/42/archive")
		_ = match(http.MethodPost, "/things/a/b/archive", "/things/a%2Fb/archive")
		_ = match(http.MethodGet, "/api/v1/vessels", "/api/v1/vessels")
	})

	assert.Zero(t, allocs)
}

// confinedRequest is a request in method to path, carrying header as its
// Authorization header unless it is empty.
func confinedRequest(ctx context.Context, method, path, header string) *http.Request {
	req := httptest.NewRequestWithContext(ctx, method, path, nil)
	if header != "" {
		req.Header.Set("Authorization", header)
	}

	return req
}

// confinedToBuiltIns confines session references to the chain's own
// endpoints: the consumer admits nothing further.
func confinedToBuiltIns() httpsec.SessionBearerOption {
	return httpsec.WithSessionBearerRequests(httpsec.AnyRequest().Not())
}

// expectNoLookup fails the test if the session store or the user store is
// asked anything.
func (h *authHarness) expectNoLookup() {
	h.store.EXPECT().Load(gomock.Any(), gomock.Any()).Times(0)
	h.store.EXPECT().MarkPresented(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)
	h.users.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).Times(0)
	h.users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).Times(0)
}

// expectLiveReference wires the store and the user loader to resolve
// testReference to its live session and user.
func (h *authHarness) expectLiveReference() {
	h.store.EXPECT().Load(gomock.Any(), testReference).Return(referencedSession(), nil)
	h.users.EXPECT().LoadByUserID(gomock.Any(), identity.UserID("u-1")).Return(storedUser(), nil)
	h.acceptsActivityWriteBack()
}

// refusedNotAccepted is the confinement refusal: a 401 that never ran the
// handler, identifiable both as the general refusal and as its own.
func refusedNotAccepted(t *testing.T, s served) {
	t.Helper()

	require.ErrorIs(t, s.err, httpsec.ErrSessionReferenceNotAccepted)
	require.ErrorIs(t, s.err, httpsec.ErrAuthenticationRequired)
	assert.Equal(t, http.StatusUnauthorized, httpsec.StatusForError(s.err))
	assert.False(t, s.handlerRan)
}

// answeredNoContent is the endpoint's own answer, 204, with no error.
func answeredNoContent(t *testing.T, s served) {
	t.Helper()

	require.NoError(t, s.err)
	assert.Equal(t, http.StatusNoContent, s.rec.Code, "the template endpoint answered")
}

// authenticatedByReference reached the handler as the session's user.
func authenticatedByReference(t *testing.T, s served) {
	t.Helper()

	require.NoError(t, s.err)
	require.True(t, s.handlerRan)

	auth, ok := authenticate.AuthenticationFromContext(s.handled.Context())
	require.True(t, ok, "the request is authenticated")
	assert.Equal(t, identity.UserID("u-1"), auth.Principal.ID)
}

// passedOnUnauthenticated reached the handler with nothing authenticated.
func passedOnUnauthenticated(t *testing.T, s served) {
	t.Helper()

	require.NoError(t, s.err)
	require.True(t, s.handlerRan)

	_, ok := authenticate.AuthenticationFromContext(s.handled.Context())
	assert.False(t, ok, "nothing was authenticated")
}

// TestSessionBearerConfinement pins that without WithSessionBearerRequests a
// session reference authenticates on every request, and that with it a
// reference authenticates only on the chain's own endpoints and the requests
// the consumer's matcher admits, every other one refused alike before any
// lookup, whether live, unknown or malformed.
func TestSessionBearerConfinement(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []httpsec.SessionBearerOption
		chain  []httpsec.Option // further options of the chain
		method string
		path   string
		header string
		wire   func(h *authHarness)
		assert func(t *testing.T, s served)
	}

	live := "Bearer " + testReference
	admitAPI := httpsec.WithSessionBearerRequests(httpsec.RequestWithPathPrefix("/api/v1"))
	// archiveEndpoint is built per case: the option holds the feature instance a
	// chain wires, which two chains must not share.
	archiveEndpoint := func() []httpsec.Option {
		return []httpsec.Option{
			httpsec.WithTemplateTestEndpoint("scrty.test.archive", "/things/{id}/archive", http.MethodPost),
		}
	}

	cases := []testCase{
		{
			name:   "no option: a live reference authenticates on a consumer route",
			method: http.MethodGet, path: "/api/v1/vessels", header: live,
			wire:   (*authHarness).expectLiveReference,
			assert: authenticatedByReference,
		},
		{
			name:   "confined to built-ins: a live reference on a consumer route",
			opts:   []httpsec.SessionBearerOption{confinedToBuiltIns()},
			method: http.MethodGet, path: "/api/v1/vessels", header: live,
			wire:   (*authHarness).expectNoLookup,
			assert: refusedNotAccepted,
		},
		{
			name:   "confined to built-ins: an unknown reference on a consumer route",
			opts:   []httpsec.SessionBearerOption{confinedToBuiltIns()},
			method: http.MethodGet, path: "/api/v1/vessels", header: "Bearer " + unknownReference(1),
			wire:   (*authHarness).expectNoLookup,
			assert: refusedNotAccepted,
		},
		{
			name:   "confined to built-ins: a malformed reference on a consumer route",
			opts:   []httpsec.SessionBearerOption{confinedToBuiltIns()},
			method: http.MethodGet, path: "/api/v1/vessels", header: "Bearer junk",
			wire:   (*authHarness).expectNoLookup,
			assert: refusedNotAccepted,
		},
		{
			name:   "confined to built-ins: a lower-case scheme is still a reference",
			opts:   []httpsec.SessionBearerOption{confinedToBuiltIns()},
			method: http.MethodGet, path: "/api/v1/vessels", header: "bearer " + testReference,
			wire:   (*authHarness).expectNoLookup,
			assert: refusedNotAccepted,
		},
		{
			name:   "confined to built-ins: no Authorization header passes on",
			opts:   []httpsec.SessionBearerOption{confinedToBuiltIns()},
			method: http.MethodGet, path: "/api/v1/vessels",
			wire:   (*authHarness).expectNoLookup,
			assert: passedOnUnauthenticated,
		},
		{
			name:   "confined to built-ins: another scheme passes on",
			opts:   []httpsec.SessionBearerOption{confinedToBuiltIns()},
			method: http.MethodGet, path: "/api/v1/vessels", header: "Basic " + testReference,
			wire:   (*authHarness).expectNoLookup,
			assert: passedOnUnauthenticated,
		},
		{
			name:   "an admitted API: a live reference authenticates there",
			opts:   []httpsec.SessionBearerOption{admitAPI},
			method: http.MethodGet, path: "/api/v1/vessels", header: live,
			wire:   (*authHarness).expectLiveReference,
			assert: authenticatedByReference,
		},
		{
			name:   "an admitted API: a live reference is refused elsewhere",
			opts:   []httpsec.SessionBearerOption{admitAPI},
			method: http.MethodPost, path: "/internal/jobs", header: live,
			wire:   (*authHarness).expectNoLookup,
			assert: refusedNotAccepted,
		},
		{
			name:   "the last option wins: the admitted API given last",
			opts:   []httpsec.SessionBearerOption{confinedToBuiltIns(), admitAPI},
			method: http.MethodGet, path: "/api/v1/vessels", header: live,
			wire:   (*authHarness).expectLiveReference,
			assert: authenticatedByReference,
		},
		{
			name:   "the last option wins: built-ins only given last",
			opts:   []httpsec.SessionBearerOption{admitAPI, confinedToBuiltIns()},
			method: http.MethodGet, path: "/api/v1/vessels", header: live,
			wire:   (*authHarness).expectNoLookup,
			assert: refusedNotAccepted,
		},
		{
			name:   "confined to built-ins: a live reference on a template endpoint of the chain",
			opts:   []httpsec.SessionBearerOption{confinedToBuiltIns()},
			chain:  archiveEndpoint(),
			method: http.MethodPost, path: "/things/42/archive", header: live,
			wire:   (*authHarness).expectLiveReference,
			assert: answeredNoContent,
		},
		{
			name:   "confined to built-ins: a live reference on a template endpoint, a percent sign escaped in its value",
			opts:   []httpsec.SessionBearerOption{confinedToBuiltIns()},
			chain:  archiveEndpoint(),
			method: http.MethodPost, path: "/things/100%25/archive", header: live,
			wire:   (*authHarness).expectLiveReference,
			assert: answeredNoContent,
		},
		{
			name:   "confined to built-ins: a live reference one segment below a template endpoint",
			opts:   []httpsec.SessionBearerOption{confinedToBuiltIns()},
			chain:  archiveEndpoint(),
			method: http.MethodPost, path: "/things/42/archive/now", header: live,
			wire:   (*authHarness).expectNoLookup,
			assert: refusedNotAccepted,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newAuthHarness(t)
			tc.wire(h)

			chain, err := httpsec.New(append([]httpsec.Option{
				httpsec.WithLogger(h.logger()),
				httpsec.EnableSessionBearer(h.sessionBearerDeps(), tc.opts...),
			}, tc.chain...)...)
			require.NoError(t, err)

			tc.assert(t, serve(t, chain, confinedRequest(t.Context(), tc.method, tc.path, tc.header)))
		})
	}
}

// TestSessionBearerConfinement_RefusalsLookAlike pins that a live, an unknown
// and a malformed reference outside the accepted requests get the same
// status, headers and body, so the answer says nothing about the reference.
func TestSessionBearerConfinement_RefusalsLookAlike(t *testing.T) {
	t.Parallel()

	h := newAuthHarness(t)
	h.expectNoLookup()

	chain, err := httpsec.New(
		httpsec.WithLogger(h.logger()),
		httpsec.EnableSessionBearer(h.sessionBearerDeps(), confinedToBuiltIns()),
	)
	require.NoError(t, err)

	handler := chain.Middleware()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the consumer's handler is never reached")
	}))

	answer := func(header string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, confinedRequest(t.Context(), http.MethodGet, "/api/v1/vessels", header))

		return rec
	}

	live := answer("Bearer " + testReference)
	require.Equal(t, http.StatusUnauthorized, live.Code)

	for name, header := range map[string]string{
		"unknown":   "Bearer " + unknownReference(1),
		"malformed": "Bearer junk",
	} {
		got := answer(header)
		assert.Equal(t, live.Code, got.Code, "%s: status", name)
		assert.Equal(t, live.Header(), got.Header(), "%s: headers", name)
		assert.Equal(t, live.Body.String(), got.Body.String(), "%s: body", name)
	}
}

// TestSessionBearerConfinement_Construction pins the option's wiring: a nil
// matcher is a configuration error, the matcher is never called while the
// chain is built, and a chain with no session endpoints still builds.
func TestSessionBearerConfinement_Construction(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	counting := httpsec.RequestMatcher(func(httpsec.Request) bool {
		calls.Add(1)

		return false
	})

	type testCase struct {
		name   string
		opts   func(h *authHarness) []httpsec.Option
		assert func(t *testing.T, chain *httpsec.Chain, err error)
	}

	cases := []testCase{
		{
			name: "a nil matcher",
			opts: func(h *authHarness) []httpsec.Option {
				return []httpsec.Option{httpsec.EnableSessionBearer(h.sessionBearerDeps(),
					httpsec.WithSessionBearerRequests(nil))}
			},
			assert: func(t *testing.T, chain *httpsec.Chain, err error) {
				require.ErrorIs(t, err, httpsec.ErrConfig)
				assert.ErrorContains(t, err, "WithSessionBearerRequests")
				assert.Nil(t, chain)
			},
		},
		{
			name: "the matcher is not called while the chain is built",
			opts: func(h *authHarness) []httpsec.Option {
				return []httpsec.Option{
					httpsec.EnableSessionBearer(h.sessionBearerDeps(), httpsec.WithSessionBearerRequests(counting)),
					httpsec.EnableSessionManagement(),
					httpsec.EnableSessionRenewal(httpsec.SessionRenewalDeps{Users: h.users}),
				}
			},
			assert: func(t *testing.T, chain *httpsec.Chain, err error) {
				require.NoError(t, err)
				assert.NotNil(t, chain)
				assert.Zero(t, calls.Load(), "the matcher was called during construction")
			},
		},
		{
			name: "confinement on a chain with no session endpoints",
			opts: func(h *authHarness) []httpsec.Option {
				return []httpsec.Option{httpsec.EnableSessionBearer(h.sessionBearerDeps(), confinedToBuiltIns())}
			},
			assert: func(t *testing.T, chain *httpsec.Chain, err error) {
				require.NoError(t, err)
				refusedNotAccepted(t, serve(t, chain,
					confinedRequest(t.Context(), http.MethodPost, "/session/renewal", "Bearer "+testReference)))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newAuthHarness(t)
			h.expectNoLookup()

			chain, err := httpsec.New(tc.opts(h)...)
			tc.assert(t, chain, err)
		})
	}
}

// TestSessionBearerConfinement_BuiltInEndpoint pins that a reference confined
// to the chain's own endpoints still resumes a parked authorization request at
// the provider's resume endpoint, and is refused on a consumer route of the
// same chain.
func TestSessionBearerConfinement_BuiltInEndpoint(t *testing.T) {
	t.Parallel()

	w := newOPFlow(t, flowSetup{bearer: func(_ *testing.T, w *opFlow) httpsec.Option {
		return httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: w.sessions, Users: w.users},
			confinedToBuiltIns())
	}})

	s := w.session(t)

	handle, flow := w.park(t, flowWeb)
	resumed := w.resume(t, flowLoginBody(handle), flowBearer(s.ID), flowCookieOf(flowCookie, flow))
	assert.Equal(t, http.StatusOK, resumed.status, resumed.body)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, w.issuer+"/api/v1/vessels", nil)
	consumer := w.serve(t, r, []flowChange{flowBearer(s.ID)})
	assert.Equal(t, http.StatusUnauthorized, consumer.status)
	assert.False(t, consumer.passedOn, "the consumer's handler is never reached")
	require.ErrorIs(t, consumer.err, httpsec.ErrSessionReferenceNotAccepted)
}

// TestSessionBearerConfinement_MethodsThroughMiddleware pins, through the
// chain's middleware in front of a consumer handler, that a confined reference
// sent in HEAD to a GET-only built-in that passes other methods through is
// refused before the consumer's handler runs, and that another method on a
// built-in that answers 405 itself gets that 405, not a 401.
func TestSessionBearerConfinement_MethodsThroughMiddleware(t *testing.T) {
	t.Parallel()

	type outcome struct {
		rec        *httptest.ResponseRecorder
		handlerRan bool
		hadSession bool

		// notAccepted reports whether the confinement refusal was logged, which
		// is how the 401 is told apart from any other through the middleware.
		notAccepted bool
	}

	type testCase struct {
		name   string
		method string
		path   string
		assert func(t *testing.T, o outcome)
	}

	cases := []testCase{
		{
			name:   "HEAD on the session listing, which passes HEAD through",
			method: http.MethodHead, path: "/sessions",
			assert: func(t *testing.T, o outcome) {
				t.Helper()
				assert.Equal(t, http.StatusUnauthorized, o.rec.Code)
				assert.False(t, o.handlerRan, "the consumer's handler never runs")
				assert.False(t, o.hadSession, "no session reaches the consumer")
				assert.True(t, o.notAccepted, "refused as ErrSessionReferenceNotAccepted")
			},
		},
		{
			name:   "PUT on the signal stream, which answers 405 itself",
			method: http.MethodPut, path: "/session/signals",
			assert: func(t *testing.T, o outcome) {
				t.Helper()
				assert.Equal(t, http.StatusMethodNotAllowed, o.rec.Code)
				assert.False(t, o.handlerRan, "the consumer's handler never runs")
				assert.False(t, o.notAccepted, "confinement accepts the stream's path in every method")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newAuthHarness(t)
			// A live reference resolves if it is ever judged, so a request the
			// confinement wrongly accepts reaches the handler authenticated.
			h.store.EXPECT().Load(gomock.Any(), testReference).Return(referencedSession(), nil).AnyTimes()
			h.users.EXPECT().LoadByUserID(gomock.Any(), identity.UserID("u-1")).Return(storedUser(), nil).AnyTimes()
			h.acceptsActivityWriteBack()

			chain, err := httpsec.New(
				httpsec.WithLogger(h.logger()),
				httpsec.EnableSessionBearer(h.sessionBearerDeps(), confinedToBuiltIns()),
				httpsec.EnableSessionManagement(),
				httpsec.EnableSessionSignals(httpsec.SessionSignals{}),
			)
			require.NoError(t, err)

			var o outcome

			handler := chain.Middleware()(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				o.handlerRan = true
				_, o.hadSession = httpsec.SessionFromContext(r.Context())
			}))

			o.rec = httptest.NewRecorder()
			handler.ServeHTTP(o.rec, confinedRequest(t.Context(), tc.method, tc.path, "Bearer "+testReference))

			for _, r := range h.logs.records() {
				if v, ok := attrValue(r, "reason"); ok && v.String() == notAcceptedReason {
					o.notAccepted = true
				}
			}

			tc.assert(t, o)
		})
	}
}

// TestSessionBearerConfinement_RefusalSegment pins what a confinement refusal
// logs of the path: its first segment only, and only when it has the shape of
// a route name. Anything that could be an identifier or a token, or that is
// oversized, empty or not plain ASCII, is logged as "?".
func TestSessionBearerConfinement_RefusalSegment(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		path   string
		assert func(t *testing.T, segment string)
	}

	is := func(want string) func(t *testing.T, segment string) {
		return func(t *testing.T, segment string) {
			t.Helper()
			assert.Equal(t, want, segment)
		}
	}

	const hidden = "?"

	cases := []testCase{
		{name: "a nested path", path: "/api/v2/profile", assert: is("api")},
		{name: "a version", path: "/v1/orders", assert: is("v1")},
		{name: "one segment", path: "/billing", assert: is("billing")},
		{name: "a hyphenated name", path: "/user-profile/x", assert: is("user-profile")},
		{name: "a dotted and underscored name", path: "/well_known.v2", assert: is("well_known.v2")},
		{name: "a 32-byte name", path: "/" + strings.Repeat("a", 16) + "-" + strings.Repeat("b", 15), assert: is(strings.Repeat("a", 16) + "-" + strings.Repeat("b", 15))},
		{name: "digits only", path: "/12345/orders", assert: is(hidden)},
		{name: "a 40-char hex string", path: "/" + strings.Repeat("a1b2c3d4e5", 4), assert: is(hidden)},
		{name: "a 64-char random token", path: "/" + strings.Repeat("Zx9Qp3Lm", 8), assert: is(hidden)},
		{name: "a 17-char run without a separator", path: "/" + strings.Repeat("a", 17), assert: is(hidden)},
		{name: "a multi-byte segment", path: "/" + strings.Repeat("é", 10), assert: is(hidden)},
		{name: "an oversized segment", path: "/" + strings.Repeat("a", 1000) + "/rest", assert: is(hidden)},
		{name: "a 33-byte word", path: "/" + strings.Repeat("ab-", 11), assert: is(hidden)},
		{name: "the root", path: "/", assert: is(hidden)},
		{name: "an empty path", path: "", assert: is(hidden)},
		{name: "a doubled leading slash", path: "//api/v2", assert: is(hidden)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, httpsec.FirstSegment(tc.path))
		})
	}
}

// notAcceptedReason is the reason a confinement refusal is logged under.
const notAcceptedReason = "session-reference-not-accepted"

// TestSessionBearerConfinement_NotChargedAndLogged pins that a flood of
// references outside the accepted requests is refused without touching the
// source's limiter, so none is ever throttled, and that the refusal is logged
// through the chain's sampled refusal log without the reference.
func TestSessionBearerConfinement_NotChargedAndLogged(t *testing.T) {
	t.Parallel()

	limiter := newMockLimiter(gomock.NewController(t))
	limiter.EXPECT().Exceeded(gomock.Any(), gomock.Any()).Times(0)
	limiter.EXPECT().RecordFailure(gomock.Any(), gomock.Any()).Times(0)
	limiter.EXPECT().Charge(gomock.Any(), gomock.Any()).Times(0)

	h := newAuthHarness(t)
	h.expectNoLookup()

	chain, err := httpsec.New(
		httpsec.WithLogger(h.logger()),
		httpsec.EnableSessionBearer(h.sessionBearerDeps(),
			httpsec.WithSessionBearerLimiter(limiter), confinedToBuiltIns()),
	)
	require.NoError(t, err)

	const flood = 500

	for i := range flood {
		header := "Bearer " + unknownReference(i)
		if i%2 == 0 {
			header = "Bearer " + testReference
		}

		req := confinedRequest(t.Context(), http.MethodGet, "/api/v2/profile", header)
		req.RemoteAddr = sessionReferenceSource + ":51000"

		out := serve(t, chain, req)
		require.ErrorIs(t, out.err, httpsec.ErrSessionReferenceNotAccepted, "request %d", i)
		require.NotErrorIs(t, out.err, ratelimit.ErrThrottled, "request %d is never throttled", i)
	}

	var logged []slog.Record

	for _, r := range h.logs.records() {
		if v, ok := attrValue(r, "reason"); ok && v.String() == notAcceptedReason {
			logged = append(logged, r)
		}

		text := r.Message
		r.Attrs(func(a slog.Attr) bool {
			text += " " + a.Key + "=" + a.Value.String()

			return true
		})
		assert.NotContains(t, text, testReference, "no record carries the reference")
		assert.NotContains(t, text, unknownReference(1), "no record carries the reference")
	}

	require.Len(t, logged, 1, "one record per window, standing for the whole flood")

	flow, ok := attrValue(logged[0], "flow")
	require.True(t, ok)
	assert.Equal(t, "session-reference", flow.String())
	assert.True(t, strings.HasPrefix(logged[0].Message, "httpsec: "), logged[0].Message)

	// The record names the route's first segment, so an operator can tell
	// which route to admit, and never the full path.
	segment, ok := attrValue(logged[0], "segment")
	require.True(t, ok, "the record names the route's first path segment")
	assert.Equal(t, "api", segment.String())

	text := logged[0].Message
	logged[0].Attrs(func(a slog.Attr) bool {
		text += " " + a.Key + "=" + a.Value.String()

		return true
	})
	assert.NotContains(t, text, "/api/v2/profile", "the record never carries the full path")
	assert.NotContains(t, text, "v2/profile", "the record never carries the path beyond its first segment")
}

// TestSessionBearerConfinement_DPoPAndResourceServer pins that a DPoP-bound
// reference outside the accepted requests is refused before its proof is
// verified, and that confinement leaves alone an access token the chain's
// resource server accepts, while refusing a reference on the same path.
func TestSessionBearerConfinement_DPoPAndResourceServer(t *testing.T) {
	t.Parallel()

	key := newDPoPKey(t, elliptic.P256())

	// dpopChain is a confined reference chain with DPoP on, over a replay
	// store that fails the test if a proof ever reaches it.
	dpopChain := func(t *testing.T, w *dpopBearerWorld) *httpsec.Chain {
		t.Helper()

		replay := NewMockReplayStore(gomock.NewController(t))
		replay.EXPECT().Record(gomock.Any(), gomock.Any(), gomock.Any()).Times(0)

		chain, err := httpsec.New(
			httpsec.WithClock(w.clk),
			httpsec.WithLogger(slog.New(slog.DiscardHandler)),
			httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: w.sessions, Users: w.users},
				confinedToBuiltIns()),
			httpsec.EnableDPoP(httpsec.DPoP{PublicURL: dpopPublicURL, Replay: replay}),
		)
		require.NoError(t, err)

		return chain
	}

	// resourceChain is a confined reference chain beside a resource server
	// whose source accepts every token in the provider's own format under /api/.
	resourceChain := func(t *testing.T, h *authHarness) *httpsec.Chain {
		t.Helper()

		chain, err := httpsec.New(
			httpsec.WithLogger(h.logger()),
			httpsec.EnableSessionBearer(h.sessionBearerDeps(), confinedToBuiltIns()),
			httpsec.EnableResourceServer("urn:orders", httpsec.WithPathPrefix("/api/"),
				httpsec.WithStubSource(&httpsec.StubSource{Name: "provider", Provider: true, Unbound: true})),
		)
		require.NoError(t, err)

		return chain
	}

	type testCase struct {
		name   string
		run    func(t *testing.T) served
		assert func(t *testing.T, s served)
	}

	cases := []testCase{
		{
			name: "a bound reference with a valid proof",
			run: func(t *testing.T) served {
				w := newDPoPBearerWorld(t)
				sid := w.session(key.jkt)
				proof := key.validProof("j-1").with(map[string]any{"ath": tokenHash(sid)}).sign(t)

				return w.present(dpopChain(t, w), "DPoP", sid, proof)
			},
			assert: refusedNotAccepted,
		},
		{
			name: "a bound reference with a proof that would not verify",
			run: func(t *testing.T) served {
				w := newDPoPBearerWorld(t)

				return w.present(dpopChain(t, w), "DPoP", w.session(key.jkt), "not-a-proof")
			},
			assert: func(t *testing.T, s served) {
				t.Helper()
				refusedNotAccepted(t, s)
				assert.NotErrorIs(t, s.err, httpsec.ErrInvalidDPoPProof, "the proof was never judged")
			},
		},
		{
			name: "an access token the resource server accepts",
			run: func(t *testing.T) served {
				h := newAuthHarness(t)
				h.expectNoLookup()

				return serve(t, resourceChain(t, h), confinedRequest(t.Context(), http.MethodGet,
					"http://example.com/api/orders", "Bearer at.0123456789"))
			},
			assert: func(t *testing.T, s served) {
				t.Helper()
				require.NoError(t, s.err)
				require.True(t, s.handlerRan)
				require.NotNil(t, s.handled.Authentication, "the token's caller is authenticated")
			},
		},
		{
			name: "a reference on the resource server's path",
			run: func(t *testing.T) served {
				h := newAuthHarness(t)
				h.expectNoLookup()

				return serve(t, resourceChain(t, h), confinedRequest(t.Context(), http.MethodGet,
					"http://example.com/api/orders", "Bearer "+testReference))
			},
			assert: refusedNotAccepted,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.run(t))
		})
	}
}
