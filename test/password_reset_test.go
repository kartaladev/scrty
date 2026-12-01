package test_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/oidcprovider"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/store/migrate"
	"github.com/kartaladev/scrty/store/sqlstore"
	"github.com/kartaladev/scrty/test"
	"github.com/kartaladev/scrty/token/signingkey"
)

// The fixtures of TestPasswordResetEndToEnd.
const (
	prIssuer    = "https://id.example.com"
	prClient    = "reset-rp"
	prSecret    = "reset-rp-secret-0123456789abcdef-xyz" //nolint:gosec // G101: a fixture secret
	prRedirect  = "https://rp.example.com/cb"
	prChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	prVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	prOldPass   = "the old password of ada 42!"
	prNewPass   = "a brand new password for ada 43!"
	prInvPass   = "the first password of bob 44!"
	prHoldCap   = 20
	prAdaMail   = "ada@example.com"
	prBobMail   = "bob@example.com"
	prSource    = "203.0.113.9:51000"
)

// prSender captures every message and reports that it does not wait for
// delivery, which the manager requires.
type prSender struct {
	mu   sync.Mutex
	sent []notify.Message
}

func (s *prSender) Send(_ context.Context, m notify.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sent = append(s.sent, m)

	return nil
}

func (*prSender) NonBlocking() bool { return true }

// tokenFor reads the token out of the link of the latest message to address.
func (s *prSender) tokenFor(t *testing.T, address string) string {
	t.Helper()

	s.mu.Lock()
	defer s.mu.Unlock()

	for i := len(s.sent) - 1; i >= 0; i-- {
		if s.sent[i].To != address {
			continue
		}

		_, after, ok := strings.Cut(s.sent[i].TextBody, "#token=")
		require.True(t, ok, "the message to %s carries no link", address)

		return strings.Fields(after)[0]
	}

	require.Failf(t, "no message", "nothing was sent to %s", address)

	return ""
}

func (s *prSender) countFor(address string) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	n := 0

	for _, m := range s.sent {
		if m.To == address {
			n++
		}
	}

	return n
}

// prWorld is the whole deployment: the identity and one-time stores on
// PostgreSQL, a session manager and OpenID Provider that hear of each other's
// endings, a lockout policy, and a chain with form login and password reset.
type prWorld struct {
	users    *admin.Users
	sessions *session.Sessions
	provider *oidcprovider.Provider
	lockout  *lockout.Policy
	sender   *prSender
	resets   *passwordreset.Resets
	chain    *httpsec.Chain

	ada       admin.User
	adaLogins []*session.Session
	refresh   string
}

// newPRWorld builds the deployment. resetOpts are given to the manager after
// its own defaults, so a test may replace one.
func newPRWorld(t *testing.T, resetOpts ...passwordreset.Option) *prWorld {
	t.Helper()

	ss, is := migrate.SecurityState(), migrate.Identity()
	conn := test.RunTestPostgres(t,
		test.WithTestPostgresMigrations(ss.FS(), ss.Dir, ss.VersionTable),
		test.WithTestPostgresMigrations(is.FS(), is.Dir, is.VersionTable),
	)

	identityStore, err := sqlstore.NewIdentityStore(conn.DB)
	require.NoError(t, err)

	tokens, err := sqlstore.NewOneTimeStore(conn.DB)
	require.NoError(t, err)

	keys, err := signingkey.New(t.Context(),
		signingkey.WithKeyStore(signingkey.NewMemoryKeyStore()), signingkey.WithAlgs(signingkey.ES256))
	require.NoError(t, err)

	provider, err := oidcprovider.New(oidcprovider.Deps{
		Issuer: prIssuer, Keys: keys, Users: identityStore,
		Clients: []oidcprovider.Client{{
			ID: prClient, Type: oidcprovider.Confidential, Secret: []byte(prSecret),
			RedirectURIs: []string{prRedirect}, Scopes: []string{"openid", "offline_access"},
			GrantTypes: []oidcprovider.GrantType{oidcprovider.GrantAuthorizationCode, oidcprovider.GrantRefreshToken},
			IDTokenAlg: signingkey.ES256,
		}},
		LoginURL: prIssuer + "/login", ConsentURL: prIssuer + "/consent",
		LogoutURL: prIssuer + "/logout", LoggedOutURL: prIssuer + "/bye",
	})
	require.NoError(t, err)

	memory, err := session.NewMemoryStore()
	require.NoError(t, err)

	sessions, err := session.New(session.WithStore(memory), session.WithEndObserver(provider))
	require.NoError(t, err)

	attempts, err := lockout.NewMemoryAttemptStore()
	require.NoError(t, err)

	lockoutPolicy, err := lockout.New(lockout.WithAttemptStore(attempts), lockout.WithFailureStreakLimit(prHoldCap))
	require.NoError(t, err)

	engine, err := policy.NewEngine(lockoutPolicy)
	require.NoError(t, err)

	pwPolicy, err := password.NewPolicy()
	require.NoError(t, err)

	w := &prWorld{sessions: sessions, provider: provider, lockout: lockoutPolicy, sender: &prSender{}}

	w.users, err = admin.NewUsers(identityStore)
	require.NoError(t, err)

	w.resets, err = passwordreset.New(passwordreset.Deps{
		Users: identityStore, Policy: pwPolicy, Tokens: tokens, Sender: w.sender,
		LinkOrigin: "https://app.example", Sessions: sessions,
	}, append([]passwordreset.Option{passwordreset.WithGrantRevoker(provider)}, resetOpts...)...)
	require.NoError(t, err)

	authenticator, err := authenticate.NewUsernamePasswordAuthenticator(identityStore)
	require.NoError(t, err)

	w.chain, err = httpsec.New(
		httpsec.WithPolicyEngine(engine),
		httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: sessions, Users: identityStore}),
		httpsec.EnableFormLogin(httpsec.FormLoginDeps{
			Authenticator: authenticator, Sessions: sessions, Attempts: lockoutPolicy.Attempts(),
		}),
		httpsec.EnablePasswordReset(w.resets),
	)
	require.NoError(t, err)

	return w
}

// createUser creates an active user with a verified email and, when pw is not
// empty, a password.
func (w *prWorld) createUser(t *testing.T, username, email, pw string) admin.User {
	t.Helper()

	ctx := admin.WithSystemActor(t.Context(), "reset-e2e")

	u, err := w.users.Create(ctx, admin.NewUser{
		Username: username, Name: username, Email: email, EmailVerifiedAt: time.Now().Add(-time.Hour),
	})
	require.NoError(t, err)

	if pw != "" {
		u, err = w.users.SetPassword(ctx, u.ID, u.Version, []byte(pw))
		require.NoError(t, err)
	}

	return u
}

// post sends a form POST to path through the chain.
func (w *prWorld) post(t *testing.T, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()

	body := form.Encode()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Content-Length", strconv.Itoa(len(body)))
	req.RemoteAddr = prSource

	rec := httptest.NewRecorder()
	w.chain.Middleware()(http.NotFoundHandler()).ServeHTTP(rec, req)

	return rec
}

func (w *prWorld) request(t *testing.T, address string) int {
	t.Helper()

	return w.post(t, httpsec.DefaultPasswordResetRequestPath, url.Values{"email": {address}}).Code
}

func (w *prWorld) redeem(t *testing.T, token, pw string) int {
	t.Helper()

	return w.post(t, httpsec.DefaultPasswordResetRedeemPath, url.Values{"token": {token}, "password": {pw}}).Code
}

func (w *prWorld) login(t *testing.T, username, pw string) int {
	t.Helper()

	return w.post(t, httpsec.DefaultLoginPath, url.Values{
		httpsec.DefaultLoginUsernameParam: {username}, httpsec.DefaultLoginPasswordParam: {pw},
	}).Code
}

func (w *prWorld) clientCredentials() oidcprovider.ClientCredentials {
	return oidcprovider.ClientCredentials{
		Authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte(prClient+":"+prSecret)),
	}
}

// offlineGrant runs a real authorization of the client for the user of s, to
// offline access, and returns the refresh token the exchange hands out.
func (w *prWorld) offlineGrant(t *testing.T, s *session.Session) string {
	t.Helper()

	ctx := t.Context()

	auth, err := w.provider.Authorize(ctx, oidcprovider.AuthorizeInput{Params: url.Values{
		"client_id": {prClient}, "redirect_uri": {prRedirect}, "response_type": {"code"},
		"scope": {"openid offline_access"}, "state": {"s"},
		"code_challenge": {prChallenge}, "code_challenge_method": {"S256"},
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

	_, err = w.provider.Resume(ctx, oidcprovider.ResumeInput{
		Handle: handle, FlowSecret: auth.FlowSecret, SignIn: signIn, IdleTimeout: 15 * time.Minute,
	})
	require.NoError(t, err)

	consent, err := w.provider.Resume(ctx, oidcprovider.ResumeInput{
		Handle: handle, FlowSecret: auth.FlowSecret, SignIn: signIn, IdleTimeout: 15 * time.Minute,
		Answer: &oidcprovider.ConsentAnswer{Scopes: []string{"openid", "offline_access"}},
	})
	require.NoError(t, err)

	back, err := url.Parse(consent.RedirectTo)
	require.NoError(t, err)

	code := back.Query().Get("code")
	require.NotEmpty(t, code, consent.RedirectTo)

	tokens, err := w.provider.Token(ctx, oidcprovider.TokenRequest{
		Form: url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {prRedirect},
			"code_verifier": {prVerifier},
		},
		Credentials: w.clientCredentials(),
	})
	require.NoError(t, err)
	require.NotEmpty(t, tokens.RefreshToken)

	return tokens.RefreshToken
}

// refreshErr spends the offline grant's refresh token once.
func (w *prWorld) refreshErr(t *testing.T) error {
	t.Helper()

	_, err := w.provider.Token(t.Context(), oidcprovider.TokenRequest{
		Credentials: w.clientCredentials(),
		Form:        url.Values{"grant_type": {"refresh_token"}, "refresh_token": {w.refresh}},
	})

	return err
}

// signedInAda is a world in which ada has a password, two signed-in devices
// with an offline grant on the first, and an account held by the lockout.
func signedInAda(t *testing.T, resetOpts ...passwordreset.Option) *prWorld {
	t.Helper()

	w := newPRWorld(t, resetOpts...)
	w.ada = w.createUser(t, "ada", prAdaMail, prOldPass)

	for range 2 {
		s, err := w.sessions.Create(t.Context(), w.ada.ID)
		require.NoError(t, err)

		w.adaLogins = append(w.adaLogins, s)
	}

	w.refresh = w.offlineGrant(t, w.adaLogins[0])

	// The hold the lockout sets once failures reach its cap, under the account
	// key the login judges by.
	first := time.Now().Add(-time.Hour)
	for i := range prHoldCap {
		require.NoError(t, w.lockout.Attempts().RecordFailure(t.Context(),
			policy.AccountKey(w.ada.ID).String(), first.Add(time.Duration(i)*time.Second)))
	}

	return w
}

func TestPasswordResetEndToEnd(t *testing.T) {
	t.Parallel()

	t.Run("a reset sets the password, unlocks the account and ends every sign-in", func(t *testing.T) {
		t.Parallel()

		w := signedInAda(t)

		// Before anything: the account is held, so even the right password is
		// refused, and both devices are signed in.
		require.Equal(t, http.StatusUnauthorized, w.login(t, "ada", prOldPass), "the account is held")

		for _, s := range w.adaLogins {
			_, err := w.sessions.Load(t.Context(), s.ID)
			require.NoError(t, err, "a device is signed in before the reset")
		}

		// Request: answered the same for an account and for none, and mails
		// the account's address only.
		require.Equal(t, http.StatusAccepted, w.request(t, "nobody@example.com"))
		assert.Zero(t, w.sender.countFor("nobody@example.com"), "no mail goes to an address with no account")
		require.Equal(t, http.StatusAccepted, w.request(t, prAdaMail))
		require.Equal(t, 1, w.sender.countFor(prAdaMail))

		tok := w.sender.tokenFor(t, prAdaMail)

		require.Equal(t, http.StatusNoContent, w.redeem(t, tok, prNewPass))

		// The old password is refused and the new one accepted: the reset
		// lifted the hold the lockout set.
		assert.Equal(t, http.StatusUnauthorized, w.login(t, "ada", prOldPass), "the old password is refused")
		assert.Equal(t, http.StatusOK, w.login(t, "ada", prNewPass), "the new password is accepted, the hold lifted")

		// Every device's session that existed before is gone.
		for _, s := range w.adaLogins {
			_, err := w.sessions.Load(t.Context(), s.ID)
			require.ErrorIs(t, err, session.ErrNotFound, "a device's session ends with the reset")
		}

		// The refresh token is refused.
		var refusal *oidcprovider.Error

		require.ErrorAs(t, w.refreshErr(t), &refusal, "the offline refresh token is refused")
		assert.Equal(t, oidcprovider.CodeInvalidGrant, refusal.Code)

		// A second redemption of the same token is refused and changes nothing.
		assert.Equal(t, http.StatusBadRequest, w.redeem(t, tok, "yet another password for ada 45!"))
		assert.Equal(t, http.StatusOK, w.login(t, "ada", prNewPass), "the second redemption changed nothing")
	})

	t.Run("an invitation sets the first password of a user created without one", func(t *testing.T) {
		t.Parallel()

		w := newPRWorld(t)
		bob := w.createUser(t, "bob", prBobMail, "")

		require.Equal(t, http.StatusUnauthorized, w.login(t, "bob", prInvPass), "bob has no password yet")

		require.NoError(t, w.resets.Invite(t.Context(), bob.ID))
		require.Equal(t, 1, w.sender.countFor(prBobMail))

		tok := w.sender.tokenFor(t, prBobMail)

		require.Equal(t, http.StatusNoContent, w.redeem(t, tok, prInvPass))
		assert.Equal(t, http.StatusOK, w.login(t, "bob", prInvPass), "the invited password signs bob in")

		// The token is spent, and bob, who now has a password, cannot be invited.
		assert.Equal(t, http.StatusBadRequest, w.redeem(t, tok, "another password for bob 46!"))
		require.ErrorIs(t, w.resets.Invite(t.Context(), bob.ID), passwordreset.ErrInvitationNotAllowed)
	})
}
