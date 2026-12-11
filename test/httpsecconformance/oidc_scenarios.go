package httpsecconformance

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/session"
	oidctest "github.com/kartaladev/scrty/test/oidc"
)

// The federated identity every OIDC scenario is written against.
const (
	// OIDCProvider is the name the scenarios register the test identity
	// provider under, and so the last segment of every per-provider path.
	OIDCProvider = "corp"

	// OIDCSubject is the external subject the provider asserts, linked to
	// UserID before any request is sent.
	OIDCSubject = "sub-1"

	// OIDCSessionID is the provider's own session identifier on a federated
	// session a scenario pre-creates, and the sid a back-channel logout token
	// names to end it.
	OIDCSessionID = "sid-1"

	// OIDCIDToken is the raw ID token a pre-created federated session holds.
	// It is opaque to everything the scenarios reach except the end-session
	// URL, which carries it back to the provider as the hint.
	OIDCIDToken = "raw.id.token" //nolint:gosec // a fixture, not a credential

	// UnknownOIDCProvider names no registered provider.
	UnknownOIDCProvider = "nope"
)

// OIDCFixture is the federated-login wiring of one run, and what Build
// prepared at the provider before the request was sent.
//
// Build drives every step that happens away from the application — the
// browser at the provider, the provider's own callback — directly against the
// relying party and the test provider, so the one request an adapter serves is
// the step the scenario is about, and the three frameworks are judged on that
// step alone.
type OIDCFixture struct {
	// IDP is the in-process provider, RelyingParty and Handoffs the relying party
	// and handoff store the chain was given.
	IDP          *oidctest.IdentityProvider
	RelyingParty *oidc.RelyingParty
	Handoffs     *oidc.Handoff

	// FlowHandle is the flow cookie's value for a login Build started, and
	// CallbackPath the genuine callback, path and query, the provider sent the
	// browser back to.
	FlowHandle   string
	CallbackPath string

	// HandoffCode is a code a genuine callback conveyed and nothing redeemed.
	HandoffCode string

	// LogoutToken is the back-channel logout token the request carries.
	LogoutToken string
}

// newOIDCFixture wires a provider, a link from OIDCSubject to UserID, and the
// relying party and handoff store a chain's EnableOIDCLogin is given, and
// records them on e.
func newOIDCFixture(t *testing.T, e *Effects, idpOpts ...oidctest.IdentityProviderOption) *OIDCFixture {
	t.Helper()

	return newOIDCFixtureEdited(t, e, nil, idpOpts...)
}

// newOIDCFixtureEdited is newOIDCFixture with edit, when not nil, applied to
// the provider before it is registered.
func newOIDCFixtureEdited(
	t *testing.T, e *Effects, edit func(*oidc.Provider), idpOpts ...oidctest.IdentityProviderOption,
) *OIDCFixture {
	t.Helper()

	idp := oidctest.NewIdentityProvider(t, idpOpts...)

	links := oidc.NewMemoryLinkStore()
	require.NoError(t, links.Insert(t.Context(), oidc.Link{
		Provider:  OIDCProvider,
		Issuer:    idp.Issuer(),
		Subject:   OIDCSubject,
		UserID:    UserID,
		CreatedAt: time.Now(),
	}))

	broker, err := oidc.NewBroker(links, fixtureUsers{})
	require.NoError(t, err)

	provider := idp.Provider(OIDCProvider, oidc.ClientSecretPost)
	if edit != nil {
		edit(&provider)
	}

	registry, err := oidc.NewRegistry(provider)
	require.NoError(t, err)

	relyingParty, err := oidc.NewRelyingParty(registry, broker, oidc.WithOutboundClient(idp.Outbound(t)))
	require.NoError(t, err)

	handoffs, err := oidc.NewHandoff(oidc.NewMemoryHandoffStore(), fixtureUsers{})
	require.NoError(t, err)

	fx := &OIDCFixture{IDP: idp, RelyingParty: relyingParty, Handoffs: handoffs}
	e.OIDC = fx

	return fx
}

// oidcOptions is the federated-login wiring every OIDC scenario shares: the
// chain's own defaults, with the fixture's token generator and sessions.
func oidcOptions(e *Effects) []httpsec.Option {
	return []httpsec.Option{
		httpsec.EnableOIDCLogin(httpsec.OIDCDeps{RelyingParty: e.OIDC.RelyingParty, Handoff: e.OIDC.Handoffs},
			httpsec.WithOIDCTokens(fixtureTokens{}),
			httpsec.WithOIDCSessions(e.Sessions)),
	}
}

// oidcBuild is the Build of a scenario that needs only the wiring, with
// prepare run on the fixture before the request is sent.
func oidcBuild(prepare func(t *testing.T, e *Effects)) func(t *testing.T) ChainSpec {
	return oidcBuildWith(nil, prepare)
}

// oidcBuildWith is oidcBuild over a provider built with idpOpts.
func oidcBuildWith(
	idpOpts []oidctest.IdentityProviderOption, prepare func(t *testing.T, e *Effects),
) func(t *testing.T) ChainSpec {
	return func(t *testing.T) ChainSpec {
		effects := newEffects(t)
		newOIDCFixture(t, effects, idpOpts...)

		if prepare != nil {
			prepare(t, effects)
		}

		return ChainSpec{
			Options: oidcOptions(effects),
			Effects: effects,
			NoRoute: true,
		}
	}
}

// beginLogin starts a login at the relying party and plays the user at the
// provider, leaving the flow cookie and the genuine callback on the fixture.
func beginLogin(t *testing.T, e *Effects) {
	t.Helper()

	fx := e.OIDC

	auth, err := fx.RelyingParty.Authorize(t.Context(), OIDCProvider, "")
	require.NoError(t, err)

	fx.FlowHandle = auth.Handle
	fx.CallbackPath = fx.IDP.Login(t, auth.RedirectURL, map[string]any{"sub": OIDCSubject})
}

// completeLogin completes the login beginLogin started, as the callback
// would, and issues the handoff code that callback conveys.
func completeLogin(t *testing.T, e *Effects) {
	t.Helper()

	beginLogin(t, e)

	fx := e.OIDC

	q := callbackQuery(t, fx.CallbackPath)

	res, err := fx.RelyingParty.Callback(t.Context(), oidc.CallbackParams{Provider: OIDCProvider, Code: q.Get("code"), State: q.Get("state"), Handle: fx.FlowHandle})
	require.NoError(t, err)

	fx.HandoffCode, err = fx.Handoffs.Issue(t.Context(), res, oidc.CookieBinding(oidcBinder))
	require.NoError(t, err)
}

// federatedSession pre-creates a session a federated login opened, and
// records it on e.
func federatedSession(t *testing.T, e *Effects) {
	t.Helper()

	s, err := e.Sessions.Create(t.Context(), UserID, session.WithExternalSession(
		OIDCProvider, e.OIDC.IDP.Issuer(), OIDCSessionID, OIDCIDToken))
	require.NoError(t, err)

	e.SessionID = s.ID
}

// callbackQuery reads the query of a callback path.
func callbackQuery(t *testing.T, path string) url.Values {
	t.Helper()

	u, err := url.Parse(path)
	require.NoError(t, err)

	return u.Query()
}

// withFlowCookie is a GET of target from a browser holding the flow cookie.
func withFlowCookie(target, handle string) RequestSpec {
	return RequestSpec{
		Method:        http.MethodGet,
		Path:          target,
		Header:        map[string]string{"Cookie": httpsec.DefaultOIDCFlowCookieName + "=" + handle},
		ClientAddress: ClientAddress,
	}
}

// oidcBinder is the handoff binding cookie's value held by the browser of
// every scenario that redeems a code completeLogin or assertedLogin issued:
// those codes are bound to it, as the callback binds a code to the browser it
// sets the cookie in.
const oidcBinder = "conformance-browser-binder-0123456789abcdef0123456789"

// postHandoff is a POST of code to the handoff endpoint from the browser
// holding oidcBinder in the handoff binding cookie.
func postHandoff(code string) RequestSpec {
	spec := postForm(httpsec.DefaultOIDCHandoffPath, url.Values{httpsec.DefaultOIDCHandoffParam: {code}})
	spec.Header["Cookie"] = httpsec.OIDCHandoffCookie + "=" + oidcBinder

	return spec
}

// postForm is a URL-encoded POST of values to target.
func postForm(target string, values url.Values) RequestSpec {
	return RequestSpec{
		Method:        http.MethodPost,
		Path:          target,
		Header:        map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		Body:          values.Encode(),
		ClientAddress: ClientAddress,
	}
}

// backchannelPath is where OIDCProvider posts its logout tokens.
const backchannelPath = httpsec.DefaultOIDCBackchannelPath + OIDCProvider

// signLogoutToken signs a logout token for the federated session, corrupted
// by opts.
func signLogoutToken(t *testing.T, e *Effects, opts ...oidctest.TokenOption) {
	t.Helper()

	fx := e.OIDC
	fx.LogoutToken = fx.IDP.LogoutToken(t, map[string]any{
		"aud": fx.IDP.Provider(OIDCProvider, oidc.ClientSecretPost).ClientID,
		"sub": OIDCSubject,
		"sid": OIDCSessionID,
	}, opts...)
}

// responseCookies parses the cookies a response set.
func responseCookies(h http.Header) []*http.Cookie {
	return (&http.Response{Header: h}).Cookies()
}

func oidcScenarios() []Scenario {
	return []Scenario{
		oidcAuthorizeRedirects(),
		oidcCallbackConveysAHandoff(),
		oidcForgedCallbackIsRefused(),
		oidcForeignIssuerIsRefused(),
		oidcBareIssuerIsPresentAndRefused(),
		oidcIssuerBehindASemicolonIsRefused(),
		oidcUndecodableIssuerIsRefused(),
		oidcRepetitionHiddenByAMalformedPairIsRefused(),
		oidcIssuerAfterARawHashIsRefused(),
		oidcRedemptionOpensAFederatedSession(),
		oidcHandoffInTheQueryIsRefused(),
		oidcHandoffWithoutItsBindingIsRefused(),
		oidcBackchannelEndsTheSession(),
		oidcForgedBackchannelIsRefused(),
		oidcUnknownProviderIsNotFound(),
		oidcEncodedSlashInProviderPassesThrough(),
		oidcEncodedDotSegmentAfterProviderIsRefused(),
		oidcLogoutAnswersEndSessionURL(),
	}
}

func oidcAuthorizeRedirects() Scenario {
	return Scenario{
		Name:  "OIDC authorize redirects with a flow cookie",
		Build: oidcBuild(nil),
		Request: sending(RequestSpec{
			Method:        http.MethodGet,
			Path:          httpsec.DefaultOIDCAuthorizePath + OIDCProvider,
			ClientAddress: ClientAddress,
		}),
		Assert: func(t *testing.T, res Result) {
			require.NoError(t, res.Refusal)
			require.Equal(t, http.StatusFound, res.Status)
			assert.False(t, res.NoRouteRan, "the chain answered the authorize endpoint itself")

			loc, err := url.Parse(res.Header.Get("Location"))
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(loc.String(), res.Effects.OIDC.IDP.Issuer()),
				"the browser is sent to the provider: %s", loc)
			q := loc.Query()
			assert.NotEmpty(t, q.Get("state"))
			assert.NotEmpty(t, q.Get("nonce"))
			assert.NotEmpty(t, q.Get("code_challenge"))
			assert.Equal(t, "S256", q.Get("code_challenge_method"))

			cookies := responseCookies(res.Header)
			require.Len(t, cookies, 1, "exactly the flow cookie is set")
			assert.Equal(t, httpsec.DefaultOIDCFlowCookieName, cookies[0].Name)
			assert.NotEmpty(t, cookies[0].Value)
			assert.True(t, cookies[0].HttpOnly)
			assert.Equal(t, httpsec.DefaultOIDCCallbackPath, cookies[0].Path,
				"the cookie is sent to the callback and nowhere else")
		},
	}
}

func oidcCallbackConveysAHandoff() Scenario {
	return Scenario{
		Name:  "OIDC callback redirects with a handoff code",
		Build: oidcBuild(beginLogin),
		Request: func(spec ChainSpec) RequestSpec {
			fx := spec.Effects.OIDC

			return withFlowCookie(fx.CallbackPath, fx.FlowHandle)
		},
		Assert: func(t *testing.T, res Result) {
			require.NoError(t, res.Refusal)
			require.Equal(t, http.StatusFound, res.Status)
			assert.Equal(t, "no-store", res.Header.Get("Cache-Control"))
			assert.Equal(t, "no-referrer", res.Header.Get("Referrer-Policy"))
			assert.False(t, res.NoRouteRan)

			loc, err := url.Parse(res.Header.Get("Location"))
			require.NoError(t, err)
			assert.Empty(t, loc.Host, "no destination is allowed, so the redirect stays on the application")
			assert.Equal(t, "/", loc.Path)
			code := loc.Query().Get(httpsec.DefaultOIDCHandoffParam)
			require.NotEmpty(t, code)

			cookies := map[string]*http.Cookie{}
			for _, c := range responseCookies(res.Header) {
				cookies[c.Name] = c
			}
			require.Len(t, cookies, 2, "the flow cookie is cleared and the handoff binder set")

			flow := cookies[httpsec.DefaultOIDCFlowCookieName]
			require.NotNil(t, flow)
			assert.Negative(t, flow.MaxAge)

			binder := cookies[httpsec.OIDCHandoffCookie]
			require.NotNil(t, binder, "the code is bound to the browser")
			assert.NotEmpty(t, binder.Value)
			assert.Equal(t, "/", binder.Path)
			assert.True(t, binder.HttpOnly)
			assert.True(t, binder.Secure)
			assert.Equal(t, http.SameSiteLaxMode, binder.SameSite)

			assert.Equal(t, 0, res.Effects.ActiveSessions(t), "the callback opens no session")

			redeemed, err := res.Effects.OIDC.Handoffs.Redeem(t.Context(), code, oidc.BindingProof{Cookie: binder.Value})
			require.NoError(t, err, "the conveyed code is live, for the browser holding its binder")
			assert.Equal(t, UserID, redeemed.Principal.ID)
		},
	}
}

func oidcForgedCallbackIsRefused() Scenario {
	return Scenario{
		Name:  "OIDC callback with a forged state is 401 without clearing the cookie",
		Build: oidcBuild(beginLogin),
		Request: func(spec ChainSpec) RequestSpec {
			fx := spec.Effects.OIDC

			// The genuine callback with its state replaced: the code is the
			// provider's own, so only the state can be what is refused.
			u, _ := url.Parse(fx.CallbackPath) // Build's own path, parsed there already
			q := u.Query()
			q.Set("state", "forged")
			u.RawQuery = q.Encode()

			return withFlowCookie(u.String(), fx.FlowHandle)
		},
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusUnauthorized, res.Status)
			assert.Empty(t, res.Body)
			require.ErrorIs(t, res.Refusal, oidc.ErrInvalidState)
			assert.Empty(t, res.Header.Values("Set-Cookie"), "no cookie-clearing header")
			assert.Empty(t, res.Header.Get("Location"))
			assert.False(t, res.NoRouteRan)

			fx := res.Effects.OIDC
			q := callbackQuery(t, fx.CallbackPath)
			_, err := fx.RelyingParty.Callback(t.Context(), oidc.CallbackParams{Provider: OIDCProvider, Code: q.Get("code"), State: q.Get("state"), Handle: fx.FlowHandle})
			assert.NoError(t, err, "the refused callback left the browser's flow completable")
		},
	}
}

func oidcForeignIssuerIsRefused() Scenario {
	return Scenario{
		Name: "OIDC callback naming another issuer is 401 without clearing the cookie",
		Build: oidcBuildWith([]oidctest.IdentityProviderOption{
			oidctest.WithAdvertisedIssuerResponse(), oidctest.WithIssuerInAuthorizationResponse(),
		}, beginLogin),
		Request: func(spec ChainSpec) RequestSpec {
			fx := spec.Effects.OIDC

			// The genuine callback with its iss replaced (RFC 9207): the code and
			// state are the provider's own, so only the issuer can be refused.
			u, _ := url.Parse(fx.CallbackPath) // Build's own path, parsed there already
			q := u.Query()
			q.Set("iss", "https://other.example")
			u.RawQuery = q.Encode()

			return withFlowCookie(u.String(), fx.FlowHandle)
		},
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusUnauthorized, res.Status)
			assert.Empty(t, res.Body)
			require.ErrorIs(t, res.Refusal, oidc.ErrIssuerMismatch)
			assert.Empty(t, res.Header.Values("Set-Cookie"), "no cookie-clearing header")
			assert.Empty(t, res.Header.Get("Location"))
			assert.False(t, res.NoRouteRan)

			fx := res.Effects.OIDC
			q := callbackQuery(t, fx.CallbackPath)
			require.Equal(t, fx.IDP.Issuer(), q.Get("iss"), "the genuine callback carries the provider's own iss")

			_, err := fx.RelyingParty.Callback(t.Context(), oidc.CallbackParams{
				Provider: OIDCProvider, Code: q.Get("code"), State: q.Get("state"), Handle: fx.FlowHandle,
				Issuer: q.Get("iss"), IssuerPresent: true,
			})
			assert.NoError(t, err, "the refused callback left the browser's flow completable")
		},
	}
}

// oidcBareIssuerIsPresentAndRefused pins that a bare "iss" (a key with no "=")
// is a present, empty issuer on every adapter: against a provider that
// requires the parameter it is a mismatch, not a missing one.
func oidcBareIssuerIsPresentAndRefused() Scenario {
	return Scenario{
		Name: "OIDC callback with a bare iss key is refused as a mismatch, not as missing",
		Build: func(t *testing.T) ChainSpec {
			effects := newEffects(t)
			newOIDCFixtureEdited(t, effects,
				func(p *oidc.Provider) { p.IssuerResponse = oidc.IssuerResponseRequired })
			beginLogin(t, effects)

			return ChainSpec{Options: oidcOptions(effects), Effects: effects, NoRoute: true}
		},
		Request: func(spec ChainSpec) RequestSpec {
			fx := spec.Effects.OIDC

			// The genuine callback's code and state, with "iss" as a bare key.
			return withFlowCookie(fx.CallbackPath+"&iss", fx.FlowHandle)
		},
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusUnauthorized, res.Status)
			assert.Empty(t, res.Body)
			require.ErrorIs(t, res.Refusal, oidc.ErrIssuerMismatch)
			assert.NotErrorIs(t, res.Refusal, oidc.ErrIssuerMissing)
			assert.Empty(t, res.Header.Values("Set-Cookie"), "no cookie-clearing header")
			assert.Empty(t, res.Header.Get("Location"))
			assert.False(t, res.NoRouteRan)
		},
	}
}

// oidcIssuerBehindASemicolonIsRefused pins that a ";" in the callback's query
// refuses the callback on every adapter. net/http's own parsing drops the pair
// that holds it, so "iss" would read as absent there and present on Fiber.
func oidcIssuerBehindASemicolonIsRefused() Scenario {
	return oidcMalformedCallbackIsRefused("oidc callback refuses an issuer behind a semicolon",
		func(*OIDCFixture) string { return "iss=https://evil.example;x" })
}

// oidcUndecodableIssuerIsRefused pins that a pair with an invalid
// percent-escape refuses the callback on every adapter, rather than being
// dropped by one and read literally by another.
func oidcUndecodableIssuerIsRefused() Scenario {
	return oidcMalformedCallbackIsRefused("oidc callback refuses an undecodable issuer",
		func(*OIDCFixture) string { return "iss=%zz" })
}

// oidcRepetitionHiddenByAMalformedPairIsRefused pins that a second "iss" an
// adapter's parsing would drop cannot hide the repetition: the genuine issuer
// beside an undecodable one is refused, not read as the genuine one alone.
func oidcRepetitionHiddenByAMalformedPairIsRefused() Scenario {
	return oidcMalformedCallbackIsRefused("oidc callback refuses a repetition hidden by a malformed pair",
		func(fx *OIDCFixture) string { return "iss=" + url.QueryEscape(fx.IDP.Issuer()) + "&iss=%zz" })
}

// oidcIssuerAfterARawHashIsRefused pins that a raw "#" in the callback's
// query refuses the callback on every adapter. net/http and Gin keep it in the
// query while fasthttp cuts the query there, so an "iss" after it would be read
// by two adapters and missed by the third.
func oidcIssuerAfterARawHashIsRefused() Scenario {
	return oidcMalformedCallbackIsRefused("oidc callback refuses an issuer after a raw hash",
		func(*OIDCFixture) string { return "x=#&iss=" + url.QueryEscape("https://evil.example") })
}

// oidcMalformedCallbackIsRefused is a callback carrying a code, the flow's
// real state and the malformed tail extra writes, sent as is so no client
// library normalises it. It must be refused as an invalid state, with no
// cookie-clearing header, leaving the flow for the genuine callback.
func oidcMalformedCallbackIsRefused(name string, extra func(*OIDCFixture) string) Scenario {
	return Scenario{
		Name:  name,
		Build: oidcBuild(beginLogin),
		Request: func(spec ChainSpec) RequestSpec {
			fx := spec.Effects.OIDC

			u, _ := url.Parse(fx.CallbackPath) // Build's own path, parsed there already
			state := u.Query().Get("state")
			target := u.Path + "?code=c&state=" + url.QueryEscape(state) + "&" + extra(fx)

			return withFlowCookie(target, fx.FlowHandle)
		},
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusUnauthorized, res.Status)
			assert.Empty(t, res.Body)
			require.ErrorIs(t, res.Refusal, oidc.ErrInvalidState)
			assert.Empty(t, res.Header.Values("Set-Cookie"), "no cookie-clearing header")
			assert.Empty(t, res.Header.Get("Location"))
			assert.False(t, res.NoRouteRan)

			fx := res.Effects.OIDC
			q := callbackQuery(t, fx.CallbackPath)
			_, err := fx.RelyingParty.Callback(t.Context(), oidc.CallbackParams{
				Provider: OIDCProvider, Code: q.Get("code"), State: q.Get("state"), Handle: fx.FlowHandle,
			})
			assert.NoError(t, err, "the refused callback left the browser's flow completable")
		},
	}
}

func oidcRedemptionOpensAFederatedSession() Scenario {
	return Scenario{
		Name:  "OIDC handoff redemption establishes a federated session",
		Build: oidcBuild(completeLogin),
		Request: func(spec ChainSpec) RequestSpec {
			return postHandoff(spec.Effects.OIDC.HandoffCode)
		},
		Assert: func(t *testing.T, res Result) {
			require.NoError(t, res.Refusal)
			require.Equal(t, http.StatusOK, res.Status)
			assert.Equal(t, "application/json", res.Header.Get("Content-Type"))
			assert.False(t, res.NoRouteRan, "the chain answered the redemption itself")

			var body struct {
				AccessToken string `json:"access_token"`
			}
			require.NoError(t, json.Unmarshal([]byte(res.Body), &body))

			sessionID, ok := strings.CutPrefix(body.AccessToken, tokenPrefix+string(UserID)+".")
			require.True(t, ok, "the access token was issued for the linked user: %q", body.AccessToken)

			require.Equal(t, 1, res.Effects.ActiveSessions(t), "one session was opened")
			s := res.Effects.LoadSession(t, sessionID)
			assert.Equal(t, OIDCProvider, s.ExternalProvider)
			assert.Equal(t, res.Effects.OIDC.IDP.Issuer(), s.ExternalIssuer)
		},
	}
}

func oidcHandoffInTheQueryIsRefused() Scenario {
	// A code in the URL is one written into every log that saw the URL. It is
	// read from the form body alone, and a refusal must not spend it.
	return Scenario{
		Name:  "OIDC handoff code in the query string is refused",
		Build: oidcBuild(completeLogin),
		Request: func(spec ChainSpec) RequestSpec {
			return postForm(httpsec.DefaultOIDCHandoffPath+"?"+url.Values{
				httpsec.DefaultOIDCHandoffParam: {spec.Effects.OIDC.HandoffCode},
			}.Encode(), url.Values{})
		},
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusUnauthorized, res.Status)
			assert.Empty(t, res.Body)
			require.ErrorIs(t, res.Refusal, oidc.ErrInvalidHandoff)
			assert.False(t, res.NoRouteRan)

			assert.Equal(t, 0, res.Effects.ActiveSessions(t), "a refusal opens no session")

			_, err := res.Effects.OIDC.Handoffs.Redeem(t.Context(), res.Effects.OIDC.HandoffCode,
				oidc.BindingProof{Cookie: oidcBinder})
			assert.NoError(t, err, "the refused request did not spend the code")
		},
	}
}

func oidcHandoffWithoutItsBindingIsRefused() Scenario {
	// A code posted by a browser that does not hold the binder it was issued
	// with, the attacker's code in the victim's browser, is refused, and the
	// refusal must not spend it. Every adapter must hand the chain the cookie
	// header the browser sent, and nothing else.
	return Scenario{
		Name:  "OIDC handoff code without its binding cookie is refused",
		Build: oidcBuild(completeLogin),
		Request: func(spec ChainSpec) RequestSpec {
			req := postHandoff(spec.Effects.OIDC.HandoffCode)
			req.Header["Cookie"] = httpsec.OIDCHandoffCookie + "=another-browsers-binder"

			return req
		},
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusUnauthorized, res.Status)
			require.ErrorIs(t, res.Refusal, oidc.ErrInvalidHandoff)
			assert.False(t, res.NoRouteRan)

			assert.Equal(t, 0, res.Effects.ActiveSessions(t), "a refusal opens no session")

			_, err := res.Effects.OIDC.Handoffs.Redeem(t.Context(), res.Effects.OIDC.HandoffCode,
				oidc.BindingProof{Cookie: oidcBinder})
			assert.NoError(t, err, "the refused request did not spend the code")
		},
	}
}

func oidcBackchannelEndsTheSession() Scenario {
	return Scenario{
		Name: "OIDC back-channel logout ends the session named by sid",
		Build: oidcBuild(func(t *testing.T, e *Effects) {
			federatedSession(t, e)
			signLogoutToken(t, e)
		}),
		Request: func(spec ChainSpec) RequestSpec {
			return postForm(backchannelPath, url.Values{"logout_token": {spec.Effects.OIDC.LogoutToken}})
		},
		Assert: func(t *testing.T, res Result) {
			require.NoError(t, res.Refusal)
			assert.Equal(t, http.StatusOK, res.Status)
			assert.Empty(t, res.Body, "the answer says nothing about what was ended")
			assert.Equal(t, "no-store", res.Header.Get("Cache-Control"))
			assert.False(t, res.NoRouteRan)

			assert.Equal(t, 0, res.Effects.ActiveSessions(t), "the named session was ended")
		},
	}
}

func oidcForgedBackchannelIsRefused() Scenario {
	return Scenario{
		Name: "OIDC back-channel with a forged token is 400",
		Build: oidcBuild(func(t *testing.T, e *Effects) {
			federatedSession(t, e)
			signLogoutToken(t, e, oidctest.BadSignature())
		}),
		Request: func(spec ChainSpec) RequestSpec {
			return postForm(backchannelPath, url.Values{"logout_token": {spec.Effects.OIDC.LogoutToken}})
		},
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusBadRequest, res.Status)
			assert.Empty(t, res.Body, "the refusal names no check")
			require.ErrorIs(t, res.Refusal, oidc.ErrInvalidLogoutToken)
			assert.Equal(t, "no-store", res.Header.Get("Cache-Control"))
			assert.False(t, res.NoRouteRan)

			assert.Equal(t, 1, res.Effects.ActiveSessions(t), "a forged token ends nothing")
		},
	}
}

func oidcUnknownProviderIsNotFound() Scenario {
	return Scenario{
		Name:  "OIDC authorize for an unknown provider is 404",
		Build: oidcBuild(nil),
		Request: sending(RequestSpec{
			Method:        http.MethodGet,
			Path:          httpsec.DefaultOIDCAuthorizePath + UnknownOIDCProvider,
			ClientAddress: ClientAddress,
		}),
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusNotFound, res.Status)
			assert.Empty(t, res.Body)
			require.ErrorIs(t, res.Refusal, oidc.ErrUnknownProvider)
			assert.Empty(t, res.Header.Values("Set-Cookie"), "no flow was started")
			assert.False(t, res.NoRouteRan, "the chain refused it before any no-route handler")
		},
	}
}

// oidcEncodedSlashInProviderPassesThrough pins that every adapter hands the
// chain the decoded path, as net/http's URL.Path is: an encoded slash in the
// provider segment decodes to a real one, so the path names no provider and the
// chain passes the request on rather than refusing an unknown provider.
func oidcEncodedSlashInProviderPassesThrough() Scenario {
	return Scenario{
		Name:  "OIDC authorize with an encoded slash in the provider segment passes through",
		Build: oidcBuild(nil),
		Request: sending(RequestSpec{
			Method:        http.MethodGet,
			Path:          httpsec.DefaultOIDCAuthorizePath + OIDCProvider + "%2Fx",
			ClientAddress: ClientAddress,
		}),
		Assert: func(t *testing.T, res Result) {
			require.NotErrorIs(t, res.Refusal, oidc.ErrUnknownProvider,
				"the chain refused a path that names no provider")
			require.NoError(t, res.Refusal)
			assert.True(t, res.NoRouteRan, "the chain passed the request on")
			assert.Equal(t, NoRouteBody, res.Body)
			assert.Empty(t, res.Header.Values("Set-Cookie"), "no flow was started")
		},
	}
}

// oidcEncodedDotSegmentAfterProviderIsRefused pins that every adapter refuses,
// at the chain's entry, a path whose one decode holds a dot segment: the
// provider segment's encoded slash followed by "..". The answer is 400 with no
// body, no route runs and no flow starts.
func oidcEncodedDotSegmentAfterProviderIsRefused() Scenario {
	return Scenario{
		Name:  "OIDC authorize with an encoded dot segment after the provider is refused at the entry",
		Build: oidcBuild(nil),
		Request: sending(RequestSpec{
			Method:        http.MethodGet,
			Path:          httpsec.DefaultOIDCAuthorizePath + OIDCProvider + "%2F..",
			ClientAddress: ClientAddress,
		}),
		Assert: func(t *testing.T, res Result) {
			require.ErrorIs(t, res.Refusal, httpsec.ErrMalformedRequest)
			assert.Equal(t, http.StatusBadRequest, res.Status)
			assert.Empty(t, res.Body)
			assert.Empty(t, res.Header.Values("Set-Cookie"), "no flow was started")
			assert.False(t, res.NoRouteRan, "the chain refused it before any no-route handler")
			assert.False(t, res.RouteRan)
		},
	}
}

func oidcLogoutAnswersEndSessionURL() Scenario {
	return Scenario{
		Name:    "logout of a federated session answers end_session_url",
		Request: authenticatedRequest(http.MethodPost, LogoutPath),
		Build: func(t *testing.T) ChainSpec {
			effects := newEffects(t)
			newOIDCFixture(t, effects)
			federatedSession(t, effects)

			opts := append(bearerOptions(effects),
				httpsec.EnableLogout(httpsec.LogoutDeps{Sessions: effects.Sessions}))

			return ChainSpec{
				Options: append(opts, oidcOptions(effects)...),
				Effects: effects,
				Routes: []Route{{
					Method: http.MethodPost, Path: LogoutPath,
					Status: http.StatusCreated, Body: RouteBody,
				}},
			}
		},
		Assert: func(t *testing.T, res Result) {
			require.NoError(t, res.Refusal)
			require.Equal(t, http.StatusOK, res.Status)
			assert.Equal(t, "no-store", res.Header.Get("Cache-Control"))
			assert.False(t, res.RouteRan, "the route on the logout path did not run")

			var body struct {
				EndSessionURL string `json:"end_session_url"`
			}
			require.NoError(t, json.Unmarshal([]byte(res.Body), &body), "body: %q", res.Body)

			u, err := url.Parse(body.EndSessionURL)
			require.NoError(t, err)
			assert.Equal(t, res.Effects.OIDC.IDP.Issuer()+"/logout", u.Scheme+"://"+u.Host+u.Path)
			assert.Equal(t, OIDCIDToken, u.Query().Get("id_token_hint"))

			assert.Equal(t, 0, res.Effects.ActiveSessions(t), "the local session was ended")
		},
	}
}
