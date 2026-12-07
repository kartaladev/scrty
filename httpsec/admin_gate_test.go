//go:generate mockgen -destination=roleloader_mock_test.go -package=httpsec_test -typed github.com/kartaladev/scrty/identity RoleLoader

package httpsec_test

import (
	"context"
	"crypto/elliptic"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jonboulle/clockwork"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/oidcprovider"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token"
)

// The scopes the administration token world's client may ask for.
const (
	adminTokenClient = "admin-console"
	adminOpsScope    = "ops:admin"
)

// adminSignedIn is when the sessions the test authenticators publish were
// signed in: the cookie world's own now.
var adminSignedIn = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)

// adminSuperRoles is the grant list of a user whose primary role is a super
// role.
func adminSuperRoles() []*identity.AssignedRole {
	return []*identity.AssignedRole{{ID: "g-root", Name: "root", Primary: true, SuperRole: true}}
}

// adminUsers is a user store answering every user as active, holding roles.
func adminUsers(t *testing.T, roles func() []*identity.AssignedRole) *MockUserLoader {
	t.Helper()

	users := NewMockUserLoader(gomock.NewController(t))
	users.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, id identity.UserID) (*identity.Details, error) {
			return &identity.Details{ID: id, Active: true, Username: "root@example.com", Roles: roles()}, nil
		})

	return users
}

// adminTokenWorld is a chain running the provider, whose resource server
// covers the administration prefix with a FromProvider source, and whose user
// holds a super role. Its tokens are DPoP-bound.
type adminTokenWorld struct {
	ps     *psWorld
	served *adminServed
	key    dpopKey
	proofs atomic.Int64
}

func newAdminTokenWorld(t *testing.T, opts ...httpsec.AdminOption) *adminTokenWorld {
	t.Helper()

	return newAdminTokenWorldWith(t, nil, opts...)
}

// newAdminTokenWorldWith is newAdminTokenWorld with further chain options,
// added after the resource server.
func newAdminTokenWorldWith(t *testing.T, extra []httpsec.Option, opts ...httpsec.AdminOption) *adminTokenWorld {
	t.Helper()

	clk := clockwork.NewFakeClockAt(time.Now())
	consents := must.Must(oidcprovider.NewMemoryConsentStore())

	p, err := oidcprovider.New(oidcprovider.Deps{
		Issuer: opIssuer,
		Clients: []oidcprovider.Client{{
			ID: adminTokenClient, Type: oidcprovider.Confidential, Secret: []byte(tokenSecret),
			RedirectURIs: []string{rpCallback}, Resources: []string{psAPI},
			Scopes: []string{"openid", "profile", httpsec.DefaultAdminTokenScope, adminOpsScope},
		}},
		Keys:         tokenKeys(),
		Users:        adminUsers(t, adminSuperRoles),
		LoginURL:     opIssuer + "/login",
		ConsentURL:   opIssuer + "/consent",
		LogoutURL:    opIssuer + "/logout-page",
		LoggedOutURL: opIssuer + "/bye",
	}, oidcprovider.WithClock(clk), oidcprovider.WithConsentStore(consents),
		oidcprovider.WithoutBrowserSessions(), oidcprovider.WithDPoP())
	require.NoError(t, err)

	w := &adminTokenWorld{served: &adminServed{}, key: newDPoPKey(t, elliptic.P256())}

	f := &opFixture{keys: tokenKeys()}
	chainOpts := append([]httpsec.Option{httpsec.WithClock(clk), httpsec.EnableDPoP(httpsec.DPoP{PublicURL: opIssuer})},
		f.wired(t, p)...)
	chainOpts = append(chainOpts,
		httpsec.EnableOIDCProvider(p),
		httpsec.EnableResourceServer(psAPI, httpsec.WithPathPrefix("/admin/"), httpsec.FromProvider(p)),
		httpsec.EnableAdminEndpoints(adminDepsFor(t, adminSetup{grantRevocation: true}), opts...),
		w.served.option(),
	)
	chainOpts = append(chainOpts, extra...)

	chain, err := httpsec.New(chainOpts...)
	require.NoError(t, err)

	w.ps = &psWorld{tokenEndpoint: &tokenEndpoint{p: p, chain: chain, clk: clk, consents: consents, outage: &atomic.Bool{}}}

	return w
}

// token is an access token bound to the world's key, carrying scope (beside
// openid), from a sign-in signedIn before now. The provider refuses a sign-in
// that records no time, so a token without auth_time is pinned in package
// (TestAdminJudgeAccessTokenCaller).
func (w *adminTokenWorld) token(t *testing.T, scope string, signedIn time.Duration) string {
	t.Helper()

	w.ps.signIn = func(s *oidcprovider.SignIn) { s.AuthenticatedAt = w.ps.clk.Now().Add(-signedIn) }

	return w.ps.token(t, adminTokenClient, &w.key, func(v url.Values) {
		v.Set("scope", strings.TrimSpace("openid "+scope))
		forAPI(v)
	})
}

// send runs method path with tok and a fresh proof of the world's key.
func (w *adminTokenWorld) send(t *testing.T, method, path, tok string) adminOutcome {
	t.Helper()

	target := opIssuer + path
	req := httptest.NewRequestWithContext(t.Context(), method, target, nil)
	req.RemoteAddr = tokenAddr
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", w.key.validProof(fmt.Sprintf("admin-%d", w.proofs.Add(1))).with(map[string]any{
		"htm": method, "htu": target, "iat": w.ps.clk.Now().Unix(), "ath": tokenHash(tok),
	}).sign(t))

	return adminSend(t, w.ps.chain, w.served, req)
}

// adminBearerWorld is a chain authenticating u-admin's live session by a
// session bearer, in mode, its user holding roles.
type adminBearerWorld struct {
	chain  *httpsec.Chain
	served *adminServed
	sid    string
}

// adminBearerSetup is what a bearer world is built with.
type adminBearerSetup struct {
	mode  bearerMode
	roles func() []*identity.AssignedRole

	// signedIn is how long before now the session's user signed in.
	signedIn time.Duration

	// admin are the endpoints' options; cookie adds a cookie chain so the
	// endpoints have a credential without the bearer opt-in; confine confines
	// session references to one path of the application.
	admin   []httpsec.AdminOption
	cookie  bool
	confine bool

	// chain are further chain options.
	chain []httpsec.Option
}

func newAdminBearerWorld(t *testing.T, setup adminBearerSetup) *adminBearerWorld {
	t.Helper()

	clk := clockwork.NewFakeClockAt(adminSignedIn)
	sessions, err := session.New(session.WithClock(clk),
		session.WithStore(must.Must(session.NewMemoryStore(session.WithMemoryStoreClock(clk)))))
	require.NoError(t, err)

	s, err := sessions.Create(t.Context(), "u-admin", session.WithFirstFactor(factor.Password))
	require.NoError(t, err)

	clk.Advance(setup.signedIn)

	roles := setup.roles
	if roles == nil {
		roles = adminSuperRoles
	}

	users := adminUsers(t, roles)

	var auth httpsec.Option

	switch setup.mode {
	case signedBearer:
		verifier := NewMockVerifier(gomock.NewController(t))
		verifier.EXPECT().Verify(gomock.Any(), gomock.Any()).AnyTimes().Return(token.NewClaims("u-admin", s.ID), nil)

		auth = httpsec.EnableBearerToken(httpsec.BearerTokenDeps{Verifier: verifier, Sessions: sessions, Users: users})
	case referenceBearer:
		var opts []httpsec.SessionBearerOption
		if setup.confine {
			opts = append(opts, httpsec.WithSessionBearerRequests(httpsec.RequestWithPath("/orders")))
		}

		auth = httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: sessions, Users: users}, opts...)
	}

	w := &adminBearerWorld{served: &adminServed{}, sid: s.ID}

	opts := []httpsec.Option{httpsec.WithClock(clk), auth}
	if setup.cookie {
		opts = append(opts, adminCookieChain()...)
	}

	opts = append(opts, setup.chain...)
	opts = append(opts, httpsec.EnableAdminEndpoints(adminDeps(t), setup.admin...), w.served.option())

	w.chain, err = httpsec.New(opts...)
	require.NoError(t, err)

	return w
}

// send runs method path bearing the session's credential.
func (w *adminBearerWorld) send(t *testing.T, method, path string) adminOutcome {
	t.Helper()

	return w.sendAs(t, method, path, "Bearer "+w.sid)
}

// sendAs runs method path with authorization as its Authorization header.
func (w *adminBearerWorld) sendAs(t *testing.T, method, path, authorization string) adminOutcome {
	t.Helper()

	req := adminRequest(t.Context(), method, path)
	req.Header.Set("Authorization", authorization)

	return adminSend(t, w.chain, w.served, req)
}

// adminExternalChain is what an external-token world adds to its chain: a
// cookie chain, so the endpoints have a credential, and the endpoints under
// the resource server's "/api/" prefix.
func adminExternalChain(t *testing.T, served *adminServed) []httpsec.Option {
	t.Helper()

	return append(adminCookieChain(),
		httpsec.EnableAdminEndpoints(adminDeps(t), httpsec.WithAdminPrefix("/api/admin")),
		served.option())
}

// adminPublish hands s on as the request's session, with principal as its
// caller, the way the test authenticators below publish theirs.
func adminPublish(ex *httpsec.Exchange, s *session.Session, principal *identity.Principal) {
	ex.Authentication = &authenticate.Authentication{Principal: principal, Time: time.Now()}
	ex.Session = s
	ex.SetContext(httpsec.WithSession(httpsec.WithCaller(ex.Context(), ex.Authentication), s))
}

// adminCustomScheme is the credential adminHeaderAuthenticator accepts.
const adminCustomScheme = "Custom abc"

// adminHeaderAuthenticator stands in for a consumer's header authenticator:
// on a request carrying adminCustomScheme it publishes a copy of s for
// principal, recording no bearer credential and checking no CSRF token. It
// does not authenticate by a cookie.
type adminHeaderAuthenticator struct {
	s         *session.Session
	principal *identity.Principal
}

func (a adminHeaderAuthenticator) Intercept(ex *httpsec.Exchange, next httpsec.Next) error {
	if ex.Request.Header("Authorization") != adminCustomScheme {
		return next(ex)
	}

	adminPublish(ex, adminCopySession(a.s), a.principal)

	return next(ex)
}

// adminRecordingBearer stands in for a consumer's own bearer: on a request
// carrying adminCustomScheme it publishes a copy of s for principal, when s is
// set, and records the credential it read (httpsec.RecordPresentedToken), as
// the godoc of RecordPresentedToken asks a consumer bearer to.
type adminRecordingBearer struct {
	s         *session.Session
	principal *identity.Principal
}

func (b adminRecordingBearer) Intercept(ex *httpsec.Exchange, next httpsec.Next) error {
	if ex.Request.Header("Authorization") != adminCustomScheme {
		return next(ex)
	}

	if b.s != nil {
		adminPublish(ex, adminCopySession(b.s), b.principal)
	}

	ex.RecordPresentedToken("abc")

	return next(ex)
}

// adminUncheckedCookie stands in for a consumer's cookie authenticator that
// breaks its contract: it hands a copy of s on for principal without asking
// httpsec.CheckCSRFToken.
type adminUncheckedCookie struct {
	adminCookieMarker

	s         *session.Session
	principal *identity.Principal
}

func (c adminUncheckedCookie) Intercept(ex *httpsec.Exchange, next httpsec.Next) error {
	adminPublish(ex, adminCopySession(c.s), c.principal)

	return next(ex)
}

// adminSessionSwap replaces the request's session with a copy of it, after the
// cookie authenticator checked it, as code that rebuilds the session would.
type adminSessionSwap struct{}

func (adminSessionSwap) Intercept(ex *httpsec.Exchange, next httpsec.Next) error {
	if ex.Session != nil {
		s := adminCopySession(ex.Session)
		ex.Session = s
		ex.SetContext(httpsec.WithSession(ex.Context(), s))
	}

	return next(ex)
}

// adminCallerSwap stands in for a consumer interceptor running after the
// chain's authentication (registered at OrderBearerToken+1): it publishes
// principal as the request's caller, when set, and the session that session
// builds from the request's, when set, on the context only, leaving
// ex.Session and ex.Authentication as the authentication left them.
type adminCallerSwap struct {
	principal *identity.Principal
	session   func(*session.Session) *session.Session
}

func (c adminCallerSwap) Intercept(ex *httpsec.Exchange, next httpsec.Next) error {
	ctx := ex.Context()

	if c.principal != nil {
		ctx = httpsec.WithCaller(ctx, &authenticate.Authentication{Principal: c.principal, Time: time.Now()})
	}

	if c.session != nil && ex.Session != nil {
		ctx = httpsec.WithSession(ctx, c.session(ex.Session))
	}

	ex.SetContext(ctx)

	return next(ex)
}

// adminCopySession is a copy of s, as code that rebuilds the session would
// hand on.
func adminCopySession(s *session.Session) *session.Session {
	c := *s

	return &c
}

// adminServicePrincipal is a machine caller whose active role is a super
// role: what a consumer's service authenticator publishes.
func adminServicePrincipal() *identity.Principal {
	root := &identity.AssignedRole{ID: "g-root", Name: "root", Primary: true, SuperRole: true}

	return &identity.Principal{ID: "u-service", Username: "service", Roles: []*identity.AssignedRole{root}, ActiveRole: root}
}

// adminOpsRoles is the grant list of a user whose only role is not a super
// role.
func adminOpsRoles() []*identity.AssignedRole {
	return []*identity.AssignedRole{{ID: "g-ops", Name: "ops", Primary: true}}
}

// adminBuiltInCookie sends method path as the built-in cookie session
// (EnableSessionCookie) of a user holding a super role, with the sign-in's
// CSRF token, on a chain carrying the administration endpoints.
func adminBuiltInCookie(t *testing.T, method, path string) adminOutcome {
	t.Helper()

	f := newCookieFixture(t)
	f.user = func() (*identity.Details, error) {
		return &identity.Details{ID: "u-1", Active: true, Username: "root@example.com", Roles: adminSuperRoles()}, nil
	}

	served := &adminServed{}

	c, err := httpsec.New(f.chainOptions(httpsec.EnableAdminEndpoints(adminDeps(t)), served.option())...)
	require.NoError(t, err)

	req := adminRequest(t.Context(), method, "https://app.example.com"+path)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Cookie", named(f.signIn.ID))
	req.Header.Set(httpsec.DefaultCSRFTokenHeader, f.signIn.CSRFToken)

	return adminSend(t, c, served, req)
}

// TestAdminCallerGate pins who may reach an administration endpoint (D3): a
// cookie session, a provider access token, and a session bearer only with the
// consumer's opt-in and never on a chain that confines session references.
// Every other caller is refused with 401 before any operation runs, whatever
// principal it carries: each refused caller here is a super administrator.
func TestAdminCallerGate(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		run    func(t *testing.T) adminOutcome
		assert func(t *testing.T, out adminOutcome)
	}

	listed := adminServedOp(httpsec.OperationAdminUsersList)

	bearer := func(setup adminBearerSetup) func(t *testing.T) adminOutcome {
		return func(t *testing.T) adminOutcome {
			t.Helper()

			return newAdminBearerWorld(t, setup).send(t, http.MethodGet, "/admin/users")
		}
	}

	const deactivate = "/admin/users/42/deactivate"

	builtInCookie := func(method, path string) func(t *testing.T) adminOutcome {
		return func(t *testing.T) adminOutcome {
			t.Helper()

			return adminBuiltInCookie(t, method, path)
		}
	}

	customHeader := func(method, path string) func(t *testing.T) adminOutcome {
		return func(t *testing.T) adminOutcome {
			t.Helper()

			p := adminSuperPrincipal()
			w := newAdminCookieWorld(t, adminCookieSetup{chain: []httpsec.Option{httpsec.RegisterInterceptor(
				adminHeaderAuthenticator{s: adminSessionOf(p, adminSignedIn), principal: p}, httpsec.OrderBearerToken)}})

			req := adminRequest(t.Context(), method, path)
			req.Header.Set("Authorization", adminCustomScheme)

			return adminSend(t, w.chain, w.served, req)
		}
	}

	// consumerBearer runs a request bearing adminCustomScheme through a
	// chain with the built-in bearer in mode, and a consumer's own bearer
	// after it (adminRecordingBearer) that records the credential and, when
	// publish is set, publishes a super administrator's session for it. With
	// cookie set the chain is a cookie chain whose consumer cookie
	// authenticator hands on a checked session of the same super
	// administrator first.
	consumerBearer := func(mode bearerMode, optIn, cookie, publish bool) func(t *testing.T) adminOutcome {
		return func(t *testing.T) adminOutcome {
			t.Helper()

			p := adminSuperPrincipal()
			signedIn := adminSignedIn

			recorder := adminRecordingBearer{principal: p}
			if publish {
				recorder.s = adminSessionOf(p, signedIn)
			}

			setup := adminBearerSetup{mode: mode, cookie: cookie, chain: []httpsec.Option{
				httpsec.RegisterInterceptor(recorder, httpsec.OrderBearerToken+1),
			}}

			if cookie {
				setup.chain = append(setup.chain, httpsec.RegisterInterceptor(
					adminSessionCarrier{s: adminSessionOf(p, signedIn), principal: p}, httpsec.OrderBearerToken))
			}

			if optIn {
				setup.admin = []httpsec.AdminOption{httpsec.WithAdminSessionBearer()}
			}

			return newAdminBearerWorld(t, setup).sendAs(t, http.MethodGet, "/admin/users", adminCustomScheme)
		}
	}

	// mapped counts the calls of the claims mapper, so a refusal is shown to
	// come after the issuer's token was accepted and mapped.
	var mapped atomic.Int64

	// linked counts the user loads of the linked-users strategy, likewise.
	var linked atomic.Int64

	cases := []testCase{
		{
			name: "cookie session",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				return newAdminCookieWorld(t, adminCookieSetup{principal: adminSuperPrincipal()}).
					send(t, http.MethodGet, "/admin/users")
			},
			assert: listed,
		},
		{
			name: "provider access token",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				w := newAdminTokenWorld(t)

				return w.send(t, http.MethodGet, "/admin/users", w.token(t, httpsec.DefaultAdminTokenScope, 0))
			},
			assert: listed,
		},
		{
			name: "remote issuer's token mapped to a super role",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				key := newRIKey(t, "k1", jwa.ES256())
				served := &adminServed{}
				w := newRIWorld(t, riSetup{
					keys: []riKey{key},
					opts: func(*riWorld) []httpsec.SourceOption {
						return []httpsec.SourceOption{httpsec.WithClaimsMapper("corp",
							func(context.Context, map[string]any) (httpsec.MappedCaller, error) {
								mapped.Add(1)

								return httpsec.MappedCaller{Principal: adminSuperPrincipal()}, nil
							})}
					},
					chain: adminExternalChain(t, served),
				})

				req := adminRequest(t.Context(), http.MethodGet, "https://api.example.com/api/admin/users")
				req.Header.Set("Authorization", "Bearer "+w.token(t, w.issuers[0], key, nil))

				return adminSend(t, w.chain, served, req)
			},
			assert: func(t *testing.T, out adminOutcome) {
				t.Helper()

				adminUnauthenticated(t, out)
				assert.Positive(t, mapped.Load(), "the token was accepted and mapped before the refusal")
			},
		},
		{
			name: "introspected token with linked users",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				served := &adminServed{}
				users := adminUsers(t, func() []*identity.AssignedRole {
					linked.Add(1)

					return adminSuperRoles()
				})

				w := newISWorld(t, isSetup{
					opts: func(w *isWorld) []httpsec.SourceOption {
						return []httpsec.SourceOption{httpsec.WithLinkedUsers(isLinks(t, w.ep.srv.URL, true), "corp", users)}
					},
					chain: adminExternalChain(t, served),
				})

				req := adminRequest(t.Context(), http.MethodGet, "https://api.example.com/api/admin/users")
				req.Header.Set("Authorization", "Bearer opaque-admin-token")

				return adminSend(t, w.chain, served, req)
			},
			assert: func(t *testing.T, out adminOutcome) {
				t.Helper()

				adminUnauthenticated(t, out)
				assert.Positive(t, linked.Load(), "the token was accepted and its linked user loaded before the refusal")
			},
		},
		{
			name:   "session reference without the opt-in",
			run:    bearer(adminBearerSetup{mode: referenceBearer, cookie: true}),
			assert: adminUnauthenticated,
		},
		{
			name:   "session reference with the opt-in",
			run:    bearer(adminBearerSetup{mode: referenceBearer, admin: []httpsec.AdminOption{httpsec.WithAdminSessionBearer()}}),
			assert: listed,
		},
		{
			name:   "signed session bearer without the opt-in",
			run:    bearer(adminBearerSetup{mode: signedBearer, cookie: true}),
			assert: adminUnauthenticated,
		},
		{
			name:   "signed session bearer with the opt-in",
			run:    bearer(adminBearerSetup{mode: signedBearer, admin: []httpsec.AdminOption{httpsec.WithAdminSessionBearer()}}),
			assert: listed,
		},
		{
			// Confinement admits every built-in endpoint, the administration
			// routes included, so the reference authenticates there; the
			// endpoints themselves refuse it (decision C).
			name: "session reference on a chain that confines references",
			run:  bearer(adminBearerSetup{mode: referenceBearer, cookie: true, confine: true}),
			assert: func(t *testing.T, out adminOutcome) {
				t.Helper()

				adminUnauthenticated(t, out)
				assert.NotErrorIs(t, out.err, httpsec.ErrSessionReferenceNotAccepted,
					"the reference was admitted by the confinement and refused by the endpoints")
			},
		},
		{
			name: "API key",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				h := newAPIKeyHarness(t)
				served := &adminServed{}

				c, err := httpsec.New(append(adminCookieChain(), httpsec.EnableAPIKey(h.keys),
					httpsec.EnableAdminEndpoints(adminDeps(t)), served.option())...)
				require.NoError(t, err)

				req := adminRequest(t.Context(), http.MethodGet, "/admin/users")
				req.Header.Set("Authorization", httpsec.DefaultAPIKeyScheme+h.valid)

				return adminSend(t, c, served, req)
			},
			assert: adminUnauthenticated,
		},
		{
			name: "HTTP Basic",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				h := newAuthHarness(t)
				h.expectAuthenticated(adminSuperPrincipal())
				h.attempts.EXPECT().Reset(gomock.Any(), identKey("ada")).Return(nil).AnyTimes()

				served := &adminServed{}

				c, err := httpsec.New(append(adminCookieChain(), httpsec.EnableBasicAuth(h.basicAuthDeps()),
					httpsec.EnableAdminEndpoints(adminDeps(t)), served.option())...)
				require.NoError(t, err)

				req := adminRequest(t.Context(), http.MethodGet, "/admin/users")
				req.SetBasicAuth("ada", "s3cret")

				return adminSend(t, c, served, req)
			},
			assert: adminUnauthenticated,
		},
		{
			name: "no credential",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				return newAdminCookieWorld(t, adminCookieSetup{}).send(t, http.MethodGet, "/admin/users")
			},
			assert: adminUnauthenticated,
		},
		{
			// The consumer's cookie authenticator keeps its contract: it asks
			// CheckCSRFToken, which passes the page's token, before handing
			// the session on, so a write is served too.
			name: "cookie session, a write with the CSRF token",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				return newAdminCookieWorld(t, adminCookieSetup{principal: adminSuperPrincipal()}).
					send(t, http.MethodPost, deactivate)
			},
			assert: adminServedOp(httpsec.OperationAdminUsersDeactivate),
		},
		{
			name:   "built-in cookie session",
			run:    builtInCookie(http.MethodGet, "/admin/users"),
			assert: listed,
		},
		{
			name:   "built-in cookie session, a write",
			run:    builtInCookie(http.MethodPost, deactivate),
			assert: adminServedOp(httpsec.OperationAdminUsersDeactivate),
		},
		{
			// A consumer's header authenticator, on a chain that also
			// authenticates by a cookie, publishes a session without
			// recording a bearer credential: it is no cookie session, and no
			// CSRF check judged it.
			name:   "consumer header authenticator on a cookie chain",
			run:    customHeader(http.MethodGet, "/admin/users"),
			assert: adminUnauthenticated,
		},
		{
			name:   "consumer header authenticator on a cookie chain, a write",
			run:    customHeader(http.MethodPost, deactivate),
			assert: adminUnauthenticated,
		},
		{
			name: "consumer cookie authenticator that skips the CSRF check",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				p := adminSuperPrincipal()
				w := newAdminCookieWorld(t, adminCookieSetup{chain: []httpsec.Option{httpsec.RegisterInterceptor(
					adminUncheckedCookie{s: adminSessionOf(p, adminSignedIn), principal: p}, httpsec.OrderBearerToken)}})

				return w.send(t, http.MethodGet, "/admin/users")
			},
			assert: adminUnauthenticated,
		},
		{
			name: "session replaced after the CSRF check",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				w := newAdminCookieWorld(t, adminCookieSetup{
					principal: adminSuperPrincipal(),
					chain:     []httpsec.Option{httpsec.RegisterInterceptor(adminSessionSwap{}, httpsec.OrderBearerToken+1)},
				})

				return w.send(t, http.MethodGet, "/admin/users")
			},
			assert: adminUnauthenticated,
		},
		{
			// A consumer's service authenticator after the cookie step puts a
			// super machine principal behind a low-privilege cookie session:
			// the caller served must be the session's user.
			name: "caller replaced after the CSRF check",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				w := newAdminCookieWorld(t, adminCookieSetup{
					principal: adminNonSuperPrincipal(),
					chain: []httpsec.Option{httpsec.RegisterInterceptor(
						adminCallerSwap{principal: adminServicePrincipal()}, httpsec.OrderBearerToken+1)},
				})

				return w.send(t, http.MethodPost, deactivate)
			},
			assert: adminUnauthenticated,
		},
		{
			name: "session in context replaced",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				w := newAdminCookieWorld(t, adminCookieSetup{
					principal: adminSuperPrincipal(),
					chain: []httpsec.Option{httpsec.RegisterInterceptor(
						adminCallerSwap{session: adminCopySession}, httpsec.OrderBearerToken+1)},
				})

				return w.send(t, http.MethodGet, "/admin/users")
			},
			assert: adminUnauthenticated,
		},
		{
			// The session's user switches to a super role it holds: the same
			// user, so it is still the identified caller.
			name: "role switched after the CSRF check",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				ops := &identity.AssignedRole{ID: "g-ops", Name: "ops", Primary: true}
				root := &identity.AssignedRole{ID: "g-root", Name: "root", SuperRole: true}
				signedIn := &identity.Principal{ID: "u-dual", Username: "dual@example.com", Roles: []*identity.AssignedRole{ops, root}, ActiveRole: ops}
				switched := *signedIn
				switched.ActiveRole = root

				w := newAdminCookieWorld(t, adminCookieSetup{
					principal: signedIn,
					chain: []httpsec.Option{httpsec.RegisterInterceptor(
						adminCallerSwap{principal: &switched}, httpsec.OrderBearerToken+1)},
				})

				return w.send(t, http.MethodPost, deactivate)
			},
			assert: adminServedOp(httpsec.OperationAdminUsersDeactivate),
		},
		{
			name: "caller replaced behind an admitted session bearer",
			run: bearer(adminBearerSetup{
				mode: referenceBearer, roles: adminOpsRoles,
				admin: []httpsec.AdminOption{httpsec.WithAdminSessionBearer()},
				chain: []httpsec.Option{httpsec.RegisterInterceptor(
					adminCallerSwap{principal: adminServicePrincipal()}, httpsec.OrderBearerToken+1)},
			}),
			assert: adminUnauthenticated,
		},
		{
			name: "session in context replaced behind an admitted session bearer",
			run: bearer(adminBearerSetup{
				mode:  referenceBearer,
				admin: []httpsec.AdminOption{httpsec.WithAdminSessionBearer()},
				chain: []httpsec.Option{httpsec.RegisterInterceptor(
					adminCallerSwap{session: adminCopySession}, httpsec.OrderBearerToken+1)},
			}),
			assert: adminUnauthenticated,
		},
		{
			// Only the session a built-in bearer authenticated is a session
			// bearer caller: a consumer's bearer that records its credential
			// is outside the opt-in.
			name:   "consumer bearer recording its credential, with the opt-in, beside a session reference",
			run:    consumerBearer(referenceBearer, true, false, true),
			assert: adminUnauthenticated,
		},
		{
			name:   "consumer bearer recording its credential, with the opt-in, beside a signed session bearer",
			run:    consumerBearer(signedBearer, true, false, true),
			assert: adminUnauthenticated,
		},
		{
			name:   "consumer bearer recording its credential, without the opt-in",
			run:    consumerBearer(referenceBearer, false, true, true),
			assert: adminUnauthenticated,
		},
		{
			// A request that presented a bearer credential no built-in bearer
			// identified is not judged as a cookie caller, though a checked
			// cookie session stands.
			name:   "consumer bearer recording a credential beside a checked cookie session, with the opt-in",
			run:    consumerBearer(referenceBearer, true, true, false),
			assert: adminUnauthenticated,
		},
		{
			name:   "consumer bearer recording a credential beside a checked cookie session, without the opt-in",
			run:    consumerBearer(referenceBearer, false, true, false),
			assert: adminUnauthenticated,
		},
		{
			// The control of the two rows above: the same cookie chain and
			// cookie authenticator, no bearer credential, served.
			name: "checked cookie session beside a session bearer, with the opt-in",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				p := adminSuperPrincipal()
				w := newAdminBearerWorld(t, adminBearerSetup{
					mode: referenceBearer, cookie: true, admin: []httpsec.AdminOption{httpsec.WithAdminSessionBearer()},
					chain: []httpsec.Option{httpsec.RegisterInterceptor(
						adminSessionCarrier{s: adminSessionOf(p, adminSignedIn), principal: p},
						httpsec.OrderBearerToken)},
				})

				return adminSend(t, w.chain, w.served, adminRequest(t.Context(), http.MethodGet, "/admin/users"))
			},
			assert: listed,
		},
		{
			name: "caller replaced behind a provider access token",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				w := newAdminTokenWorldWith(t, []httpsec.Option{httpsec.RegisterInterceptor(
					adminCallerSwap{principal: adminServicePrincipal()}, httpsec.OrderBearerToken+1)})

				return w.send(t, http.MethodGet, "/admin/users", w.token(t, httpsec.DefaultAdminTokenScope, 0))
			},
			assert: adminUnauthenticated,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.run(t))
		})
	}
}

// adminNonSuperPrincipal is a caller whose only role is not a super role.
func adminNonSuperPrincipal() *identity.Principal {
	roles := adminOpsRoles()

	return &identity.Principal{ID: "u-bob", Username: "bob@example.com", Roles: roles, ActiveRole: roles[0]}
}

// TestAdminTokenScope pins the administration scope on the token path: a
// token without it is refused with 403 and an insufficient_scope challenge
// naming it, whatever its user may administer, and a consumer's scope replaces
// the default.
func TestAdminTokenScope(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		admin  []httpsec.AdminOption
		scope  string
		assert func(t *testing.T, out adminOutcome)
	}

	insufficient := func(scope string) func(t *testing.T, out adminOutcome) {
		return func(t *testing.T, out adminOutcome) {
			t.Helper()

			require.ErrorIs(t, out.err, httpsec.ErrInsufficientScope)
			assert.Equal(t, http.StatusForbidden, out.status)
			assert.Empty(t, out.served)

			challenge := out.header.Get("WWW-Authenticate")
			assert.Contains(t, challenge, `error="insufficient_scope"`)
			assert.Contains(t, challenge, `scope="`+scope+`"`)
		}
	}

	listed := adminServedOp(httpsec.OperationAdminUsersList)

	cases := []testCase{
		{name: "the default scope", scope: httpsec.DefaultAdminTokenScope, assert: listed},
		{name: "a token for another use", scope: "profile", assert: insufficient(httpsec.DefaultAdminTokenScope)},
		{name: "no scope beside openid", scope: "", assert: insufficient(httpsec.DefaultAdminTokenScope)},
		{
			name:   "the consumer's scope",
			admin:  []httpsec.AdminOption{httpsec.WithAdminTokenScope(adminOpsScope)},
			scope:  adminOpsScope,
			assert: listed,
		},
		{
			name:   "the default scope where the consumer named another",
			admin:  []httpsec.AdminOption{httpsec.WithAdminTokenScope(adminOpsScope)},
			scope:  httpsec.DefaultAdminTokenScope,
			assert: insufficient(adminOpsScope),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newAdminTokenWorld(t, tc.admin...)

			tc.assert(t, w.send(t, http.MethodGet, "/admin/users", w.token(t, tc.scope, 0)))
		})
	}
}

// TestAdminRecency pins recency on administration writes: a stale cookie
// session gets the chain's reauthentication refusal, a stale token, or one
// with no authentication time, 401 with max_age; reads are never judged, and
// the consumer's window replaces the default.
func TestAdminRecency(t *testing.T) {
	t.Parallel()

	const deactivate = "/admin/users/42/deactivate"

	type testCase struct {
		name   string
		run    func(t *testing.T) adminOutcome
		assert func(t *testing.T, out adminOutcome)
	}

	cookie := func(signedIn time.Duration, method, path string, opts ...httpsec.AdminOption) func(t *testing.T) adminOutcome {
		return func(t *testing.T) adminOutcome {
			t.Helper()

			return newAdminCookieWorld(t, adminCookieSetup{principal: adminSuperPrincipal(), signedIn: signedIn, admin: opts}).
				send(t, method, path)
		}
	}

	tokenCall := func(signedIn time.Duration, method, path string, opts ...httpsec.AdminOption) func(t *testing.T) adminOutcome {
		return func(t *testing.T) adminOutcome {
			t.Helper()

			w := newAdminTokenWorld(t, opts...)

			return w.send(t, method, path, w.token(t, httpsec.DefaultAdminTokenScope, signedIn))
		}
	}

	reauthenticate := func(window time.Duration) func(t *testing.T, out adminOutcome) {
		return func(t *testing.T, out adminOutcome) {
			t.Helper()

			var stale *httpsec.ReauthenticationRequiredError
			require.ErrorAs(t, out.err, &stale)
			assert.Equal(t, window, stale.Window)
			assert.Equal(t, http.StatusForbidden, out.status)
			assert.Empty(t, out.served)
		}
	}

	insufficientAuthentication := func(maxAge string) func(t *testing.T, out adminOutcome) {
		return func(t *testing.T, out adminOutcome) {
			t.Helper()

			var stale *httpsec.InsufficientUserAuthenticationError
			require.ErrorAs(t, out.err, &stale)
			assert.Equal(t, http.StatusUnauthorized, out.status)
			assert.Empty(t, out.served)

			challenge := out.header.Get("WWW-Authenticate")
			assert.Contains(t, challenge, `error="insufficient_user_authentication"`)
			assert.Contains(t, challenge, "max_age="+maxAge)
		}
	}

	deactivated := adminServedOp(httpsec.OperationAdminUsersDeactivate)
	listed := adminServedOp(httpsec.OperationAdminUsersList)
	window := httpsec.DefaultAdminRecency
	five := []httpsec.AdminOption{httpsec.WithAdminRecency(5 * time.Minute)}

	cases := []testCase{
		{name: "fresh cookie session, write", run: cookie(time.Minute, http.MethodPost, deactivate), assert: deactivated},
		{name: "stale cookie session, write", run: cookie(20*time.Minute, http.MethodPost, deactivate), assert: reauthenticate(window)},
		{name: "stale cookie session, read", run: cookie(20*time.Minute, http.MethodGet, "/admin/users"), assert: listed},
		{name: "stale cookie session, delete", run: cookie(20*time.Minute, http.MethodDelete, "/admin/users/42"), assert: reauthenticate(window)},
		{name: "stale cookie session, update", run: cookie(20*time.Minute, http.MethodPatch, "/admin/roles/ops"), assert: reauthenticate(window)},
		{name: "consumer window, cookie session past it", run: cookie(6*time.Minute, http.MethodPost, deactivate, five...), assert: reauthenticate(5 * time.Minute)},
		{name: "consumer window, cookie session within it", run: cookie(4*time.Minute, http.MethodPost, deactivate, five...), assert: deactivated},
		{name: "fresh token, write", run: tokenCall(time.Minute, http.MethodPost, deactivate), assert: deactivated},
		{name: "stale token, write", run: tokenCall(20*time.Minute, http.MethodPost, deactivate), assert: insufficientAuthentication("900")},
		{name: "stale token, read", run: tokenCall(20*time.Minute, http.MethodGet, "/admin/users"), assert: listed},
		{name: "consumer window, token past it", run: tokenCall(6*time.Minute, http.MethodPost, deactivate, five...), assert: insufficientAuthentication("300")},
		{
			name: "admitted session bearer, stale, write",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				return newAdminBearerWorld(t, adminBearerSetup{
					mode: referenceBearer, signedIn: 20 * time.Minute,
					admin: []httpsec.AdminOption{httpsec.WithAdminSessionBearer()},
				}).send(t, http.MethodPost, deactivate)
			},
			assert: reauthenticate(window),
		},
		{
			// Recency reads the identified session: a fresh session published
			// to the context beside a stale one is not the caller.
			name: "stale cookie session, a fresh session in the context, write",
			run: func(t *testing.T) adminOutcome {
				t.Helper()

				fresh := func(s *session.Session) *session.Session {
					c := *s
					c.AuthenticatedAt = s.AuthenticatedAt.Add(20 * time.Minute)

					return &c
				}

				return newAdminCookieWorld(t, adminCookieSetup{
					principal: adminSuperPrincipal(), signedIn: 20 * time.Minute,
					chain: []httpsec.Option{httpsec.RegisterInterceptor(
						adminCallerSwap{session: fresh}, httpsec.OrderBearerToken+1)},
				}).send(t, http.MethodPost, deactivate)
			},
			assert: adminUnauthenticated,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.run(t))
		})
	}
}

// adminDeniedEvent asserts events hold exactly one AdminAccessDenied naming
// actor, the route's target, op and cause, and carrying no username.
func adminDeniedEvent(t *testing.T, events []event.Event, actor identity.UserID, route adminRoute, cause, username string) {
	t.Helper()

	var denied []event.Event

	for _, e := range events {
		if e.Name == event.AdminAccessDenied {
			denied = append(denied, e)
		}
	}

	require.Len(t, denied, 1, "one administration-access-denied event")

	e := denied[0]
	assert.Equal(t, event.OutcomeFailure, e.Outcome)
	assert.Equal(t, string(actor), e.Actor)
	assert.Equal(t, route.target, e.Target)
	assert.Equal(t, cause, e.Cause)
	assert.Equal(t, route.op, e.Operation)
	assert.NotContains(t, fmt.Sprintf("%+v", e), username, "the event carries no username")
}

// TestAdminSuperOnly pins that only a super administrator is served (D5), on
// every operation, with the refusal and its event, and that a consumer's added
// requirement only narrows, judged with the chain's authorizer.
func TestAdminSuperOnly(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name      string
		principal *identity.Principal
		route     adminRoute
		admin     []httpsec.AdminOption
		chain     func(t *testing.T) []httpsec.Option
		assert    func(t *testing.T, w *adminCookieWorld, out adminOutcome)
	}

	root := &identity.AssignedRole{ID: "g-root", Name: "root", SuperRole: true}
	ops := &identity.AssignedRole{ID: "g-ops", Name: "ops", Primary: true}

	nonSuper := &identity.Principal{ID: "u-ops", Username: "ops@example.com", Roles: []*identity.AssignedRole{ops}, ActiveRole: ops}
	noRole := &identity.Principal{ID: "u-none", Username: "none@example.com"}
	blank := &identity.AssignedRole{ID: "g-blank", Name: " \t ", Primary: true, SuperRole: true}
	blankRole := &identity.Principal{ID: "u-blank", Username: "blank@example.com", Roles: []*identity.AssignedRole{blank}, ActiveRole: blank}
	dormant := &identity.Principal{ID: "u-dormant", Username: "dormant@example.com", Roles: []*identity.AssignedRole{ops, root}, ActiveRole: ops}
	switched := &identity.Principal{ID: "u-switched", Username: "switched@example.com", Roles: []*identity.AssignedRole{ops, root}, ActiveRole: root}

	refusedSuperActor := func(p *identity.Principal, route adminRoute) func(t *testing.T, w *adminCookieWorld, out adminOutcome) {
		return func(t *testing.T, w *adminCookieWorld, out adminOutcome) {
			t.Helper()

			var escalation admin.EscalationError
			require.ErrorAs(t, out.err, &escalation)
			assert.Equal(t, admin.RuleSuperActor, escalation.Rule)
			assert.Equal(t, http.StatusForbidden, out.status)
			assert.Empty(t, out.served)
			adminDeniedEvent(t, w.events.all(), p.ID, route, string(admin.RuleSuperActor), p.Username)
		}
	}

	served := func(t *testing.T, w *adminCookieWorld, out adminOutcome) {
		t.Helper()

		require.NoError(t, out.err)
		assert.Len(t, out.served, 1)
		assert.Empty(t, w.events.named(event.AdminAccessDenied))
	}

	requirementDenied := func(route adminRoute) func(t *testing.T, w *adminCookieWorld, out adminOutcome) {
		return func(t *testing.T, w *adminCookieWorld, out adminOutcome) {
			t.Helper()

			require.ErrorIs(t, out.err, authorize.ErrAccessDenied)
			assert.NotErrorAs(t, out.err, new(admin.EscalationError), "the requirement's own denial, not the super check's")
			assert.Equal(t, http.StatusForbidden, out.status)
			assert.Empty(t, out.served)
			adminDeniedEvent(t, w.events.all(), "u-admin", route, "requirement", "root@example.com")
		}
	}

	deletion := adminRouteFor(t, httpsec.OperationAdminUsersDelete)
	withAuthorization := func(t *testing.T) []httpsec.Option {
		t.Helper()

		az, err := authorize.NewPrivilegeAuthorizer(NewMockRoleLoader(gomock.NewController(t)))
		require.NoError(t, err)

		return []httpsec.Option{httpsec.EnableAuthorization(az)}
	}

	require.Len(t, adminRoutes, len(httpsec.AdminOperationsForTest()), "a route for every operation")

	var cases []testCase

	for _, route := range adminRoutes {
		for _, refused := range []struct {
			kind string
			p    *identity.Principal
		}{{"non-super caller", nonSuper}, {"caller with no active role", noRole}, {"caller with a blank role name", blankRole}} {
			cases = append(cases, testCase{
				name: route.op + "/" + refused.kind, principal: refused.p, route: route,
				assert: refusedSuperActor(refused.p, route),
			})
		}

		cases = append(cases, testCase{name: route.op + "/super administrator", principal: adminSuperPrincipal(), route: route, assert: served})
	}

	outage := errors.New("the role directory at 10.0.0.7 is unreachable")

	// secondJudged counts the judgements of the second of two requirements.
	var secondJudged atomic.Int64

	cases = append(cases,
		testCase{name: "dormant super role", principal: dormant, route: deletion, assert: refusedSuperActor(dormant, deletion)},
		testCase{name: "switched super role", principal: switched, route: deletion, assert: served},
		testCase{
			name: "an added requirement narrows", principal: adminSuperPrincipal(), route: deletion,
			admin:  []httpsec.AdminOption{httpsec.WithAdminOperation(deletion.op, authorize.HasAnyRole("owner"))},
			assert: requirementDenied(deletion),
		},
		testCase{
			name: "an added requirement the caller meets", principal: adminSuperPrincipal(), route: deletion,
			admin:  []httpsec.AdminOption{httpsec.WithAdminOperation(deletion.op, authorize.HasAnyRole("root"))},
			assert: served,
		},
		testCase{
			name: "an added requirement on another operation", principal: adminSuperPrincipal(), route: deletion,
			admin:  []httpsec.AdminOption{httpsec.WithAdminOperation(httpsec.OperationAdminUsersList, authorize.HasAnyRole("owner"))},
			assert: served,
		},
		testCase{
			name: "two added requirements, the second denying", principal: adminSuperPrincipal(), route: deletion,
			admin: []httpsec.AdminOption{
				httpsec.WithAdminOperation(deletion.op, authorize.HasAnyRole("root")),
				httpsec.WithAdminOperation(deletion.op, authorize.HasAnyRole("owner")),
			},
			assert: requirementDenied(deletion),
		},
		testCase{
			name: "two added requirements, both met", principal: adminSuperPrincipal(), route: deletion,
			admin: []httpsec.AdminOption{
				httpsec.WithAdminOperation(deletion.op, authorize.HasAnyRole("root")),
				httpsec.WithAdminOperation(deletion.op, func(context.Context) error {
					secondJudged.Add(1)

					return nil
				}),
			},
			assert: func(t *testing.T, w *adminCookieWorld, out adminOutcome) {
				t.Helper()

				served(t, w, out)
				assert.Equal(t, int64(1), secondJudged.Load(), "the second requirement was judged too")
			},
		},
		testCase{
			name: "an added privilege requirement, judged by the chain's authorizer", principal: adminSuperPrincipal(), route: deletion,
			admin:  []httpsec.AdminOption{httpsec.WithAdminOperation(deletion.op, authorize.HasPrivilege("ops", "users", "purge"))},
			chain:  withAuthorization,
			assert: served,
		},
		testCase{
			name: "an added privilege requirement, no authorizer on the chain", principal: adminSuperPrincipal(), route: deletion,
			admin:  []httpsec.AdminOption{httpsec.WithAdminOperation(deletion.op, authorize.HasPrivilege("ops", "users", "purge"))},
			assert: requirementDenied(deletion),
		},
		testCase{
			name: "an added requirement that cannot judge", principal: adminSuperPrincipal(), route: deletion,
			admin: []httpsec.AdminOption{httpsec.WithAdminOperation(deletion.op, func(context.Context) error {
				return fmt.Errorf("lookup: %w", outage)
			})},
			assert: func(t *testing.T, w *adminCookieWorld, out adminOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, outage, "the cause stays reachable")
				assert.Equal(t, http.StatusInternalServerError, out.status)
				assert.Empty(t, out.served)
				assert.Empty(t, w.events.named(event.AdminAccessDenied), "an outage is no refusal")

				var logged bool

				for _, r := range w.logs.records() {
					if r.Message == httpsec.MsgAdminRequirementOutageForTest {
						logged = true
					}

					assert.NotContains(t, r.Message, "10.0.0.7")
				}

				assert.True(t, logged, "the outage is logged")
			},
		},
		testCase{
			name: "an added requirement wrapping a refusal in an outage", principal: adminSuperPrincipal(), route: deletion,
			admin: []httpsec.AdminOption{httpsec.WithAdminOperation(deletion.op, func(context.Context) error {
				return fmt.Errorf("lookup: %w", admin.ErrNotFound)
			})},
			assert: func(t *testing.T, w *adminCookieWorld, out adminOutcome) {
				t.Helper()

				assert.Equal(t, http.StatusInternalServerError, out.status, "an outage, whatever it wraps")
				assert.Empty(t, out.served)
				assert.Empty(t, w.events.named(event.AdminAccessDenied))
			},
		},
		testCase{
			// The status table answers the earlier sentinel, as at the
			// authorization stage; the denial is still reported.
			name: "an added requirement's denial wrapping another status sentinel", principal: adminSuperPrincipal(), route: deletion,
			admin: []httpsec.AdminOption{httpsec.WithAdminOperation(deletion.op, func(context.Context) error {
				return errors.Join(authorize.ErrAccessDenied, session.ErrRenewalConflict)
			})},
			assert: func(t *testing.T, w *adminCookieWorld, out adminOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, authorize.ErrAccessDenied)
				assert.Equal(t, http.StatusConflict, out.status, "the earlier sentinel's status")
				assert.Empty(t, out.served)
				adminDeniedEvent(t, w.events.all(), "u-admin", deletion, "requirement", "root@example.com")
			},
		},
		testCase{
			name: "an added requirement asking for authentication", principal: adminSuperPrincipal(), route: deletion,
			admin: []httpsec.AdminOption{httpsec.WithAdminOperation(deletion.op, func(context.Context) error {
				return authorize.ErrAuthenticationRequired
			})},
			assert: func(t *testing.T, w *adminCookieWorld, out adminOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, httpsec.ErrAuthenticationRequired)
				assert.Equal(t, http.StatusUnauthorized, out.status)
				assert.Empty(t, out.served)
				assert.Empty(t, w.events.named(event.AdminAccessDenied))
			},
		},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			setup := adminCookieSetup{principal: tc.principal, admin: tc.admin}
			if tc.chain != nil {
				setup.chain = tc.chain(t)
			}

			w := newAdminCookieWorld(t, setup)

			tc.assert(t, w, w.send(t, tc.route.method, tc.route.path))
		})
	}
}

// TestAdminAccessDeniedTarget pins the target an AdminAccessDenied names for a
// refused caller: the path value it sent is the caller's own text, so the
// event carries it with control and format characters, line and paragraph
// separators and invalid UTF-8 removed, cut to 256 bytes on a character
// boundary, never raw.
func TestAdminAccessDeniedTarget(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		value  string // the escaped path value naming the user
		assert func(t *testing.T, target string)
	}

	isTarget42 := func(t *testing.T, target string) {
		t.Helper()

		assert.Equal(t, "42", target)
	}

	cases := []testCase{
		{
			name:   "a plain identifier (control)",
			value:  "42",
			assert: isTarget42,
		},
		{
			name:   "control characters",
			value:  "4%0A2%0D%1B%7F%C2%85",
			assert: isTarget42,
		},
		{
			// U+202E (right-to-left override), U+200B (zero width space) and
			// U+FEFF (byte order mark) are format characters (Cf).
			name:   "format characters",
			value:  "4%E2%80%AE2%E2%80%8B%EF%BB%BF",
			assert: isTarget42,
		},
		{
			// U+2028 (Zl) and U+2029 (Zp).
			name:   "line and paragraph separators",
			value:  "4%E2%80%A82%E2%80%A9",
			assert: isTarget42,
		},
		{
			name:   "invalid UTF-8",
			value:  "4%FF2%C3",
			assert: isTarget42,
		},
		{
			// 1 + 2*200 bytes: a cut at 256 bytes would split a character, so
			// the cut moves back to its start.
			name:  "oversized, cut on a character boundary",
			value: "a" + strings.Repeat("%C3%A9", 200),
			assert: func(t *testing.T, target string) {
				t.Helper()

				assert.Equal(t, "a"+strings.Repeat("é", 127), target)
				assert.LessOrEqual(t, len(target), 256)
				assert.True(t, utf8.ValidString(target))
			},
		},
		{
			name:  "oversized, exactly at the bound",
			value: strings.Repeat("x", 300),
			assert: func(t *testing.T, target string) {
				t.Helper()

				assert.Equal(t, strings.Repeat("x", 256), target)
			},
		},
	}

	ops := &identity.AssignedRole{ID: "g-ops", Name: "ops", Primary: true}
	nonSuper := &identity.Principal{ID: "u-ops", Username: "ops@example.com", Roles: []*identity.AssignedRole{ops}, ActiveRole: ops}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newAdminCookieWorld(t, adminCookieSetup{principal: nonSuper})

			out := w.send(t, http.MethodGet, "/admin/users/"+tc.value)
			require.ErrorAs(t, out.err, new(admin.EscalationError), "refused by the super check")
			assert.Empty(t, out.served)

			denied := w.events.named(event.AdminAccessDenied)
			require.Len(t, denied, 1)
			tc.assert(t, denied[0].Target)
		})
	}
}

// TestAdminSuperOnlyBehindSessionBearer pins that the session-bearer opt-in
// never widens who is served: a caller whose active role is set but is not a
// super role is refused as any other caller (Review Focus 5).
func TestAdminSuperOnlyBehindSessionBearer(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		mode   bearerMode
		assert func(t *testing.T, out adminOutcome)
	}

	refused := func(t *testing.T, out adminOutcome) {
		t.Helper()

		var escalation admin.EscalationError
		require.ErrorAs(t, out.err, &escalation)
		assert.Equal(t, admin.RuleSuperActor, escalation.Rule)
		assert.Equal(t, http.StatusForbidden, out.status)
		assert.Empty(t, out.served)
	}

	cases := []testCase{
		{name: "session reference", mode: referenceBearer, assert: refused},
		{name: "signed session bearer", mode: signedBearer, assert: refused},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newAdminBearerWorld(t, adminBearerSetup{
				mode: tc.mode,
				roles: func() []*identity.AssignedRole {
					return []*identity.AssignedRole{{ID: "g-ops", Name: "ops", Primary: true}}
				},
				admin: []httpsec.AdminOption{httpsec.WithAdminSessionBearer()},
			})

			tc.assert(t, w.send(t, http.MethodGet, "/admin/users"))
		})
	}
}
