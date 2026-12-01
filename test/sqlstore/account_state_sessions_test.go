package sqlstore_test

import (
	"context"
	"encoding/base64"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/oidcprovider"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token/signingkey"
)

// The OpenID Provider's configuration in this file: one confidential client
// that may hold offline access, on an issuer the provider never serves.
const (
	asIssuer    = "https://id.example.com"
	asClient    = "account-state-rp"
	asSecret    = "account-state-rp-secret-0123456789abcdef"
	asRedirect  = "https://rp.example.com/cb"
	asScope     = "openid offline_access"
	asChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	asVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	asPassword  = "correct horse battery staple"
)

// asCredentials authenticates the client by its secret, in the Authorization
// header its registration defaults to.
func asCredentials() oidcprovider.ClientCredentials {
	return oidcprovider.ClientCredentials{
		Authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte(asClient+":"+asSecret)),
	}
}

// accountState is one case's world: the identity store over its own database,
// the session manager the application signs users in with, a real OpenID
// Provider over the same users, and the user services given both as revokers.
type accountState struct {
	users    *admin.Users
	sessions *session.Sessions
	provider *oidcprovider.Provider
	// ada is the user the case changes, as last written.
	ada admin.User
	// signIns are ada's two sessions.
	signIns []*session.Session
	// refresh is the refresh token of ada's offline grant.
	refresh string

	mu sync.Mutex
	// revoked is every grant revocation the provider reported, in order.
	revoked []event.Event
}

func newAccountState(t *testing.T) *accountState {
	t.Helper()

	ctx := admin.WithSystemActor(t.Context(), "account-state-test")

	conn := migratedIdentityDB(t)
	identityStore := newIdentityStore(t, conn.DB)

	env := &accountState{}

	keys, err := signingkey.New(t.Context(),
		signingkey.WithKeyStore(signingkey.NewMemoryKeyStore()), signingkey.WithAlgs(signingkey.ES256))
	require.NoError(t, err)

	provider, err := oidcprovider.New(oidcprovider.Deps{
		Issuer: asIssuer, Keys: keys, Users: identityStore,
		Clients: []oidcprovider.Client{{
			ID: asClient, Type: oidcprovider.Confidential, Secret: []byte(asSecret),
			RedirectURIs: []string{asRedirect}, Scopes: []string{"openid", "offline_access"},
			GrantTypes: []oidcprovider.GrantType{oidcprovider.GrantAuthorizationCode, oidcprovider.GrantRefreshToken},
			IDTokenAlg: signingkey.ES256,
		}},
		LoginURL: asIssuer + "/login", ConsentURL: asIssuer + "/consent",
		LogoutURL: asIssuer + "/logout", LoggedOutURL: asIssuer + "/bye",
	}, oidcprovider.WithSecurityEvents(env.record))
	require.NoError(t, err)

	memory, err := session.NewMemoryStore()
	require.NoError(t, err)

	// The provider hears of every ended sign-in, as in a deployment.
	sessions, err := session.New(session.WithStore(memory), session.WithEndObserver(provider))
	require.NoError(t, err)

	users, err := admin.NewUsers(identityStore,
		admin.WithSessionRevocation(sessions), admin.WithGrantRevocation(provider))
	require.NoError(t, err)

	ada, err := users.Create(ctx, admin.NewUser{Username: "ada", Name: "Ada"})
	require.NoError(t, err)

	env.users, env.sessions, env.provider, env.ada = users, sessions, provider, ada

	for range 2 {
		s, err := sessions.Create(ctx, ada.ID)
		require.NoError(t, err)
		env.signIns = append(env.signIns, s)
	}

	env.refresh = env.offlineGrant(t, env.signIns[0])
	env.requireSessions(t, true, "before the change")

	return env
}

// offlineGrant runs a real authorization of the client for ada, signed in as
// s, through login and consent to offline access, and returns the refresh
// token the code exchange hands out.
func (e *accountState) offlineGrant(t *testing.T, s *session.Session) string {
	t.Helper()

	ctx := t.Context()

	auth, err := e.provider.Authorize(ctx, oidcprovider.AuthorizeInput{Params: url.Values{
		"client_id": {asClient}, "redirect_uri": {asRedirect}, "response_type": {"code"},
		"scope": {asScope}, "state": {"s"}, "code_challenge": {asChallenge}, "code_challenge_method": {"S256"},
	}})
	require.NoError(t, err)
	loc, err := url.Parse(auth.Location)
	require.NoError(t, err)
	handle := loc.Query().Get(oidcprovider.HandleParam)
	require.NotEmpty(t, handle)

	now := time.Now()
	signIn := &oidcprovider.SignIn{
		User: s.UserID, Family: s.FamilyID, AuthenticatedAt: now, AMR: []string{"pwd"},
		AbsoluteExpiresAt: now.Add(8 * time.Hour),
	}

	login, err := e.provider.Resume(ctx, oidcprovider.ResumeInput{
		Handle: handle, FlowSecret: auth.FlowSecret, SignIn: signIn, IdleTimeout: 15 * time.Minute,
	})
	require.NoError(t, err)

	consent, err := e.provider.Resume(ctx, oidcprovider.ResumeInput{
		Handle: handle, FlowSecret: auth.FlowSecret, SignIn: signIn, IdleTimeout: 15 * time.Minute,
		Answer: &oidcprovider.ConsentAnswer{Scopes: []string{"openid", "offline_access"}},
	})
	require.NoError(t, err, "consent after a login that sent the browser to %s", login.RedirectTo)

	back, err := url.Parse(consent.RedirectTo)
	require.NoError(t, err)
	code := back.Query().Get("code")
	require.NotEmpty(t, code, consent.RedirectTo)

	tokens, err := e.provider.Token(ctx, oidcprovider.TokenRequest{
		Form: url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {asRedirect},
			"code_verifier": {asVerifier},
		},
		Credentials: asCredentials(),
	})
	require.NoError(t, err)
	require.NotEmpty(t, tokens.RefreshToken, "offline_access was granted")

	return tokens.RefreshToken
}

// record keeps each grant revocation the provider reports.
func (e *accountState) record(_ context.Context, ev event.Event) {
	if ev.Name != event.GrantRevoked {
		return
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.revoked = append(e.revoked, ev)
}

// requireGrantRevoked asserts the provider reported ada's offline grant
// revoked with cause: the user services revoked it themselves, not the
// provider on a later refresh.
func (e *accountState) requireGrantRevoked(t *testing.T, cause string) {
	t.Helper()

	e.mu.Lock()
	defer e.mu.Unlock()

	for _, ev := range e.revoked {
		if ev.Cause == cause {
			assert.Equal(t, e.ada.ID, ev.User)
			assert.Equal(t, asClient, ev.Client)

			return
		}
	}

	require.Failf(t, "ada's grant was not revoked", "no grant revocation with cause %q among %v", cause, e.revoked)
}

// refreshErr spends the offline grant's refresh token once.
func (e *accountState) refreshErr(t *testing.T) error {
	t.Helper()

	_, err := e.provider.Token(t.Context(), oidcprovider.TokenRequest{
		Credentials: asCredentials(),
		Form:        url.Values{"grant_type": {"refresh_token"}, "refresh_token": {e.refresh}},
	})

	return err
}

// requireRefreshRefused asserts the offline grant's refresh token is refused
// as an invalid grant.
func (e *accountState) requireRefreshRefused(t *testing.T) {
	t.Helper()

	var refusal *oidcprovider.Error
	require.ErrorAs(t, e.refreshErr(t), &refusal, "the offline refresh token is refused")
	assert.Equal(t, oidcprovider.CodeInvalidGrant, refusal.Code)
}

// requireSessions asserts each of ada's sessions loads, or that none does.
func (e *accountState) requireSessions(t *testing.T, live bool, when string) {
	t.Helper()

	for _, s := range e.signIns {
		_, err := e.sessions.Load(t.Context(), s.ID)
		if live {
			require.NoError(t, err, "ada's session loads %s", when)
		} else {
			require.ErrorIs(t, err, session.ErrNotFound, "no session of ada's loads %s", when)
		}
	}
}

// TestAccountState_EndsSignIns changes ada's account, over the database/sql
// identity store, with a real session manager and OpenID Provider given as
// revokers, and asserts which changes end her sessions and her offline grant.
// A password she sets herself keeps her sessions but still ends the grant.
func TestAccountState_EndsSignIns(t *testing.T) {
	t.Parallel()

	as := func(ctx context.Context, user identity.UserID) context.Context {
		return identity.WithPrincipal(ctx, &identity.Principal{ID: user})
	}

	type testCase struct {
		name   string
		change func(t *testing.T, e *accountState)
		assert func(t *testing.T, e *accountState)
	}

	cases := []testCase{
		{
			name: "deactivation ends every sign-in, even after reactivation",
			change: func(t *testing.T, e *accountState) {
				ctx := as(t.Context(), "root")

				inactive, err := e.users.Deactivate(ctx, e.ada.ID, e.ada.Version)
				require.NoError(t, err)
				require.False(t, inactive.Active)

				e.requireSessions(t, false, "after the deactivation")

				e.ada, err = e.users.Reactivate(ctx, e.ada.ID, inactive.Version)
				require.NoError(t, err)
				require.True(t, e.ada.Active)
			},
			assert: func(t *testing.T, e *accountState) {
				e.requireSessions(t, false, "after the reactivation")
				e.requireGrantRevoked(t, "admin_deactivation")
				e.requireRefreshRefused(t)
			},
		},
		{
			name: "deletion ends every sign-in",
			change: func(t *testing.T, e *accountState) {
				require.NoError(t, e.users.Delete(as(t.Context(), "root"), e.ada.ID, e.ada.Version))
			},
			assert: func(t *testing.T, e *accountState) {
				e.requireSessions(t, false, "after the deletion")
				// A deleted user's refresh is refused whatever was revoked,
				// so the revocation itself is what shows the grant ended.
				e.requireGrantRevoked(t, "admin_deletion")
				e.requireRefreshRefused(t)
			},
		},
		{
			name: "administrator's password set ends every sign-in",
			change: func(t *testing.T, e *accountState) {
				_, err := e.users.SetPassword(as(t.Context(), "root"), e.ada.ID, e.ada.Version, []byte(asPassword))
				require.NoError(t, err)
			},
			assert: func(t *testing.T, e *accountState) {
				e.requireSessions(t, false, "after root set her password")
				e.requireGrantRevoked(t, "admin_password_set")
				e.requireRefreshRefused(t)
			},
		},
		{
			name: "self-service password set keeps her sessions and ends her offline grant",
			change: func(t *testing.T, e *accountState) {
				_, err := e.users.SetPassword(as(t.Context(), e.ada.ID), e.ada.ID, e.ada.Version, []byte(asPassword))
				require.NoError(t, err)
			},
			assert: func(t *testing.T, e *accountState) {
				e.requireSessions(t, true, "after she set her own password")
				e.requireGrantRevoked(t, "admin_password_set")
				e.requireRefreshRefused(t)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			env := newAccountState(t)
			tc.change(t, env)
			tc.assert(t, env)
		})
	}
}
