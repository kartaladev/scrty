package httpsecconformance

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/token/onetime"
)

// The account every password-reset scenario resets, and the passwords around it.
const (
	prsEmail    = "ada@example.com"
	prsUnknown  = "nobody@example.com"
	prsNew      = "correct horse battery staple"
	prsBase     = "/auth"
	prsLinkHost = "https://app.example"
)

// passwordResetScenarios is every password-reset behaviour that must be
// identical on every adapter: the uniform request, the uniform refusals and the
// base path.
func passwordResetScenarios() []Scenario {
	return []Scenario{
		passwordResetRequestIsUniform(),
		passwordResetRefusalsAreUniform(),
		passwordResetTokenInTheQueryIsNotRead(),
		passwordResetRedeemSetsThePasswordAndEndsSessions(),
		passwordResetBasePath(),
	}
}

// resetAccount is the one stored user behind the scenarios' manager: loads
// return a copy and Update is a compare-and-swap on the stored hash, as the
// shipped stores do it.
type resetAccount struct {
	mu      sync.Mutex
	details identity.Details
}

func newResetAccount() *resetAccount {
	return &resetAccount{details: identity.Details{
		ID: UserID, Username: Username, Name: "Ada", Email: prsEmail,
		EmailVerifiedAt: time.Now().Add(-24 * time.Hour), Active: true,
		Password: []byte("$old-hash"), PasswordChangedAt: time.Now().Add(-time.Hour),
	}}
}

func (a *resetAccount) load() *identity.Details {
	a.mu.Lock()
	defer a.mu.Unlock()

	d := a.details
	d.Password = bytes.Clone(a.details.Password)

	return &d
}

func (a *resetAccount) LoadByEmail(_ context.Context, email string) (*identity.Details, error) {
	if !strings.EqualFold(email, prsEmail) {
		return nil, identity.ErrUserNotFound
	}

	return a.load(), nil
}

func (a *resetAccount) LoadByUserID(_ context.Context, id identity.UserID) (*identity.Details, error) {
	if id != UserID {
		return nil, identity.ErrUserNotFound
	}

	return a.load(), nil
}

func (a *resetAccount) LoadByUsername(_ context.Context, username string) (*identity.Details, error) {
	if username != Username {
		return nil, identity.ErrUserNotFound
	}

	return a.load(), nil
}

func (a *resetAccount) Update(
	_ context.Context, username string, opts ...identity.UserOption,
) (*identity.Details, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if username != a.details.Username {
		return nil, identity.ErrUserNotFound
	}

	change := identity.ApplyUserOptions(opts...)
	if expected, ok := change.ExpectedPassword(); ok && !bytes.Equal(expected, a.details.Password) {
		return nil, identity.ErrNotUpdated
	}

	if change.IsSet(identity.FieldPassword) {
		a.details.Password = bytes.Clone(change.Password)
	}

	if change.IsSet(identity.FieldPasswordChangedAt) {
		a.details.PasswordChangedAt = change.PasswordChangedAt
	}

	d := a.details

	return &d, nil
}

// passwordResetSpec is a chain with password reset enabled over a real manager,
// a real token store and the run's real session manager, and a session
// pre-created for the user so a scenario can see it ended. A mail is read back
// through the effects' outbox.
func passwordResetSpec(t *testing.T, extra ...httpsec.Option) ChainSpec {
	t.Helper()

	effects := newEffects(t)
	liveSession(t, effects)

	policy, err := password.NewPolicy()
	require.NoError(t, err)

	store, err := onetime.NewMemoryStore()
	require.NoError(t, err)

	outbox := &Outbox{}

	resets, err := passwordreset.New(passwordreset.Deps{
		Users: newResetAccount(), Policy: policy, Tokens: store, Sender: outbox,
		LinkOrigin: prsLinkHost, Sessions: effects.Sessions,
	}, passwordreset.WithoutGrantRevocation(), passwordreset.WithLogger(slog.New(slog.DiscardHandler)))
	require.NoError(t, err)

	effects.resetOutbox = outbox

	return ChainSpec{
		Options: append([]httpsec.Option{httpsec.EnablePasswordReset(resets)}, extra...),
		Effects: effects,
		NoRoute: true,
	}
}

// resetPost is a form POST to path from the scenarios' client address.
func resetPost(path string, values url.Values) RequestSpec {
	return RequestSpec{
		Method:        http.MethodPost,
		Path:          path,
		Header:        map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		Body:          values.Encode(),
		ClientAddress: ClientAddress,
	}
}

// emailedToken reads the token out of the link of the latest message sent.
func emailedToken(t *testing.T, outbox *Outbox) string {
	t.Helper()

	sent := outbox.Messages()
	require.NotEmpty(t, sent, "nothing was sent")

	_, after, ok := strings.Cut(sent[len(sent)-1].TextBody, "#token=")
	require.True(t, ok, "the message carries no link")

	return strings.Fields(after)[0]
}

func passwordResetRequestIsUniform() Scenario {
	return Scenario{
		Name: "password reset: a request is answered 202 empty for an address with an account and for one without",
		Build: func(t *testing.T) ChainSpec {
			return passwordResetSpec(t)
		},
		Steps: func(t *testing.T, spec ChainSpec, send func(RequestSpec) Result) {
			outbox := spec.Effects.resetOutbox

			known := send(resetPost(httpsec.DefaultPasswordResetRequestPath, url.Values{"email": {prsEmail}}))
			require.Len(t, outbox.Messages(), 1, "the account's address was mailed")

			unknown := send(resetPost(httpsec.DefaultPasswordResetRequestPath, url.Values{"email": {prsUnknown}}))
			assert.Len(t, outbox.Messages(), 1, "an address with no account was not mailed")

			for name, res := range map[string]Result{"known": known, "unknown": unknown} {
				assert.Equal(t, http.StatusAccepted, res.Status, name)
				assert.Empty(t, res.Body, name)
				assert.Equal(t, "no-store", res.Header.Get("Cache-Control"), name)
				assert.NoError(t, res.Refusal, name)
				assert.False(t, res.NoRouteRan, "%s: the chain answered", name)
			}

			assert.Equal(t, known.Header.Values("Cache-Control"), unknown.Header.Values("Cache-Control"))
		},
	}
}

func passwordResetRefusalsAreUniform() Scenario {
	return Scenario{
		Name: "password reset: every refused redemption is answered with the same 400",
		Build: func(t *testing.T) ChainSpec {
			return passwordResetSpec(t)
		},
		Steps: func(t *testing.T, _ ChainSpec, send func(RequestSpec) Result) {
			redeem := func(token string) Result {
				return send(resetPost(httpsec.DefaultPasswordResetRedeemPath,
					url.Values{"token": {token}, "password": {prsNew}}))
			}

			unknown := redeem("unknown-token")
			empty := redeem("")

			for name, res := range map[string]Result{"unknown": unknown, "empty": empty} {
				assert.Equal(t, http.StatusBadRequest, res.Status, name)
				assert.Equal(t, "no-store", res.Header.Get("Cache-Control"), name)
				assert.Equal(t, "no-referrer", res.Header.Get("Referrer-Policy"), name)
				assert.Equal(t, 1, res.Effects.ActiveSessions(t), "%s: the session is untouched", name)
			}

			assert.Equal(t, unknown.Body, empty.Body, "a missing token reads as an unknown one")
		},
	}
}

func passwordResetTokenInTheQueryIsNotRead() Scenario {
	return Scenario{
		Name: "password reset: a token in the query string is not read and stays redeemable",
		Build: func(t *testing.T) ChainSpec {
			return passwordResetSpec(t)
		},
		Steps: func(t *testing.T, spec ChainSpec, send func(RequestSpec) Result) {
			outbox := spec.Effects.resetOutbox

			send(resetPost(httpsec.DefaultPasswordResetRequestPath, url.Values{"email": {prsEmail}}))

			token := emailedToken(t, outbox)

			inQuery := resetPost(httpsec.DefaultPasswordResetRedeemPath+"?token="+url.QueryEscape(token),
				url.Values{"password": {prsNew}})

			refused := send(inQuery)
			assert.Equal(t, http.StatusBadRequest, refused.Status, "the query string carried no token")

			ok := send(resetPost(httpsec.DefaultPasswordResetRedeemPath,
				url.Values{"token": {token}, "password": {prsNew}}))
			assert.Equal(t, http.StatusNoContent, ok.Status, "the token was not spent by the refused request")
		},
	}
}

func passwordResetRedeemSetsThePasswordAndEndsSessions() Scenario {
	return Scenario{
		Name: "password reset: a redemption answers 204, ends the user's sessions and spends the token",
		Build: func(t *testing.T) ChainSpec {
			return passwordResetSpec(t)
		},
		Steps: func(t *testing.T, spec ChainSpec, send func(RequestSpec) Result) {
			outbox := spec.Effects.resetOutbox

			require.Equal(t, 1, spec.Effects.ActiveSessions(t), "a session exists before the reset")

			send(resetPost(httpsec.DefaultPasswordResetRequestPath, url.Values{"email": {prsEmail}}))

			token := emailedToken(t, outbox)
			form := url.Values{"token": {token}, "password": {prsNew}}

			res := send(resetPost(httpsec.DefaultPasswordResetRedeemPath, form))

			assert.Equal(t, http.StatusNoContent, res.Status, res.Body)
			assert.Empty(t, res.Body)
			assert.Equal(t, "no-store", res.Header.Get("Cache-Control"))
			assert.Equal(t, "no-referrer", res.Header.Get("Referrer-Policy"))
			assert.Zero(t, spec.Effects.ActiveSessions(t), "the reset ended the user's sessions")

			again := send(resetPost(httpsec.DefaultPasswordResetRedeemPath, form))
			assert.Equal(t, http.StatusBadRequest, again.Status, "the token is spent")
		},
	}
}

func passwordResetBasePath() Scenario {
	return Scenario{
		Name: "base path: every adapter answers password reset under /auth and passes /password-reset through",
		Build: func(t *testing.T) ChainSpec {
			return passwordResetSpec(t, httpsec.WithBasePath(prsBase))
		},
		Steps: func(t *testing.T, spec ChainSpec, send func(RequestSpec) Result) {
			outbox := spec.Effects.resetOutbox

			form := url.Values{"email": {prsEmail}}

			res := send(resetPost(prsBase+httpsec.DefaultPasswordResetRequestPath, form))

			assert.Equal(t, http.StatusAccepted, res.Status)
			assert.False(t, res.NoRouteRan, "the chain answered, not the application")
			require.Len(t, outbox.Messages(), 1, "the request under the base path mailed the account")

			assertPassedThrough(t, send(resetPost(httpsec.DefaultPasswordResetRequestPath, form)))
			assert.Len(t, outbox.Messages(), 1, "the unprefixed path sent no mail")

			token := emailedToken(t, outbox)
			redeem := url.Values{"token": {token}, "password": {prsNew}}

			assertPassedThrough(t, send(resetPost(httpsec.DefaultPasswordResetRedeemPath, redeem)))

			ok := send(resetPost(prsBase+httpsec.DefaultPasswordResetRedeemPath, redeem))
			assert.Equal(t, http.StatusNoContent, ok.Status, "the unprefixed redeem did not spend the token")
		},
	}
}
