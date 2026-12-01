package fibersec_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/token/onetime"
)

// The user every password-reset parity row resets, and where it comes from.
const (
	resetParityEmail    = "ada@example.com"
	resetParityUsername = "ada"
	resetParityUserID   = identity.UserID("u-ada")
	resetParitySource   = "203.0.113.9:51000"
	resetParityOrigin   = "https://app.example"
	resetParityPassword = "correct horse battery staple"
)

// resetParityUsers is a one-user store: loads return a copy and Update is a
// compare-and-swap on the stored hash, as the shipped stores do it.
type resetParityUsers struct {
	mu      sync.Mutex
	details identity.Details
}

func (u *resetParityUsers) load() *identity.Details {
	u.mu.Lock()
	defer u.mu.Unlock()

	d := u.details
	d.Password = bytes.Clone(u.details.Password)

	return &d
}

func (u *resetParityUsers) LoadByEmail(_ context.Context, email string) (*identity.Details, error) {
	if !strings.EqualFold(email, resetParityEmail) {
		return nil, identity.ErrUserNotFound
	}

	return u.load(), nil
}

func (u *resetParityUsers) LoadByUserID(_ context.Context, id identity.UserID) (*identity.Details, error) {
	if id != resetParityUserID {
		return nil, identity.ErrUserNotFound
	}

	return u.load(), nil
}

func (u *resetParityUsers) LoadByUsername(_ context.Context, username string) (*identity.Details, error) {
	if username != resetParityUsername {
		return nil, identity.ErrUserNotFound
	}

	return u.load(), nil
}

func (u *resetParityUsers) Update(_ context.Context, username string, opts ...identity.UserOption) (*identity.Details, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	if username != u.details.Username {
		return nil, identity.ErrUserNotFound
	}

	change := identity.ApplyUserOptions(opts...)
	if expected, ok := change.ExpectedPassword(); ok && !bytes.Equal(expected, u.details.Password) {
		return nil, identity.ErrNotUpdated
	}

	if change.IsSet(identity.FieldPassword) {
		u.details.Password = bytes.Clone(change.Password)
	}

	if change.IsSet(identity.FieldPasswordChangedAt) {
		u.details.PasswordChangedAt = change.PasswordChangedAt
	}

	d := u.details

	return &d, nil
}

// resetParitySender keeps every message, and reports it does not wait for
// delivery, which the manager requires.
type resetParitySender struct {
	mu   sync.Mutex
	sent []notify.Message
}

func (s *resetParitySender) Send(_ context.Context, m notify.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sent = append(s.sent, m)

	return nil
}

func (s *resetParitySender) NonBlocking() bool { return true }

// token reads the reset token out of the link of the first message sent.
func (s *resetParitySender) token(t *testing.T) string {
	t.Helper()

	s.mu.Lock()
	defer s.mu.Unlock()

	require.NotEmpty(t, s.sent, "no message was sent")

	_, after, ok := strings.Cut(s.sent[0].TextBody, "#token=")
	require.True(t, ok, "the message carries no link")

	return strings.Fields(after)[0]
}

// resetParityEnder is a session ender that reports success.
type resetParityEnder struct{}

func (resetParityEnder) DeleteByUser(context.Context, identity.UserID) error { return nil }

// resetParityWorld is a chain with password reset enabled over a real manager
// and a real token store, built afresh for each run.
type resetParityWorld struct {
	chain  *httpsec.Chain
	sender *resetParitySender
}

func newResetParityWorld(t *testing.T) *resetParityWorld {
	t.Helper()

	policy, err := password.NewPolicy()
	require.NoError(t, err)

	store, err := onetime.NewMemoryStore()
	require.NoError(t, err)

	sender := &resetParitySender{}

	resets, err := passwordreset.New(passwordreset.Deps{
		Users: &resetParityUsers{details: identity.Details{
			ID: resetParityUserID, Username: resetParityUsername, Email: resetParityEmail,
			EmailVerifiedAt: time.Now().Add(-24 * time.Hour), Active: true, Password: []byte("$old-hash"),
		}},
		Policy:     policy,
		Tokens:     store,
		Sender:     sender,
		LinkOrigin: resetParityOrigin,
		Sessions:   resetParityEnder{},
	}, passwordreset.WithoutGrantRevocation(), passwordreset.WithLogger(slog.New(slog.DiscardHandler)))
	require.NoError(t, err)

	chain, err := httpsec.New(
		httpsec.WithLogger(slog.New(slog.DiscardHandler)),
		httpsec.EnablePasswordReset(resets),
	)
	require.NoError(t, err)

	return &resetParityWorld{chain: chain, sender: sender}
}

// resetParityRequest is one request of a row, built against the world so far.
type resetParityRequest func(t *testing.T, w *resetParityWorld) *http.Request

// resetParityForm is a form POST to path.
func resetParityForm(path string, values func(t *testing.T, w *resetParityWorld) url.Values) resetParityRequest {
	return func(t *testing.T, w *resetParityWorld) *http.Request {
		t.Helper()

		body := values(t, w).Encode()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		// Stated as a header too, since a request an adapter test replays over a raw
		// transport is sent with its headers alone.
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		r.RemoteAddr = resetParitySource

		return r
	}
}

func staticValues(v url.Values) func(*testing.T, *resetParityWorld) url.Values {
	return func(*testing.T, *resetParityWorld) url.Values { return v }
}

// redeemWithSentToken redeems the token the world's sender was given.
func redeemWithSentToken(pw string) resetParityRequest {
	return resetParityForm(httpsec.DefaultPasswordResetRedeemPath,
		func(t *testing.T, w *resetParityWorld) url.Values {
			t.Helper()

			return url.Values{"token": {w.sender.token(t)}, "password": {pw}}
		})
}

var resetParityRows = []struct {
	name     string
	requests []resetParityRequest
	assert   func(t *testing.T, a parityAnswer)
}{
	{
		name: "a request for an address with an account is answered 202, empty and uncacheable",
		requests: []resetParityRequest{resetParityForm(httpsec.DefaultPasswordResetRequestPath,
			staticValues(url.Values{"email": {resetParityEmail}}))},
		assert: func(t *testing.T, a parityAnswer) {
			t.Helper()

			assert.Equal(t, http.StatusAccepted, a.status)
			assert.Empty(t, a.body)
			assert.Equal(t, []string{"no-store"}, a.header["Cache-Control"])
		},
	},
	{
		name: "a request for an address with no account is answered as for one with an account",
		requests: []resetParityRequest{resetParityForm(httpsec.DefaultPasswordResetRequestPath,
			staticValues(url.Values{"email": {"nobody@example.com"}}))},
		assert: func(t *testing.T, a parityAnswer) {
			t.Helper()

			assert.Equal(t, http.StatusAccepted, a.status)
			assert.Empty(t, a.body)
			assert.Equal(t, []string{"no-store"}, a.header["Cache-Control"])
		},
	},
	{
		name: "a redemption of an unknown token is refused as invalid",
		requests: []resetParityRequest{resetParityForm(httpsec.DefaultPasswordResetRedeemPath,
			staticValues(url.Values{"token": {"unknown"}, "password": {resetParityPassword}}))},
		assert: func(t *testing.T, a parityAnswer) {
			t.Helper()

			assert.Equal(t, http.StatusBadRequest, a.status)
			assert.Equal(t, []string{"no-store"}, a.header["Cache-Control"])
		},
	},
	{
		name: "a redemption of the emailed token succeeds with 204",
		requests: []resetParityRequest{
			resetParityForm(httpsec.DefaultPasswordResetRequestPath, staticValues(url.Values{"email": {resetParityEmail}})),
			redeemWithSentToken(resetParityPassword),
		},
		assert: func(t *testing.T, a parityAnswer) {
			t.Helper()

			assert.Equal(t, http.StatusNoContent, a.status)
			assert.Empty(t, a.body)
			assert.Equal(t, []string{"no-store"}, a.header["Cache-Control"])
		},
	},
	{
		name: "a second redemption of the same token is refused as invalid",
		requests: []resetParityRequest{
			resetParityForm(httpsec.DefaultPasswordResetRequestPath, staticValues(url.Values{"email": {resetParityEmail}})),
			redeemWithSentToken(resetParityPassword),
			redeemWithSentToken(resetParityPassword),
		},
		assert: func(t *testing.T, a parityAnswer) {
			t.Helper()

			assert.Equal(t, http.StatusBadRequest, a.status)
		},
	},
	{
		name: "a password the policy refuses is answered 422",
		requests: []resetParityRequest{
			resetParityForm(httpsec.DefaultPasswordResetRequestPath, staticValues(url.Values{"email": {resetParityEmail}})),
			redeemWithSentToken("x"),
		},
		assert: func(t *testing.T, a parityAnswer) {
			t.Helper()

			assert.Equal(t, http.StatusUnprocessableEntity, a.status)
		},
	},
}

// TestPasswordResetParity pins that the request and redeem endpoints answer out
// of fiber as they do out of net/http: the same status, headers and body.
func TestPasswordResetParity(t *testing.T) {
	t.Parallel()

	route := func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusTeapot) }

	for _, tc := range resetParityRows {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			run := func(serve func(*resetParityWorld, *http.Request) parityAnswer) parityAnswer {
				w := newResetParityWorld(t)

				var last parityAnswer

				for _, build := range tc.requests {
					last = serve(w, build(t, w))
				}

				return last
			}

			viaNetHTTP := run(func(w *resetParityWorld, r *http.Request) parityAnswer {
				rec := httptest.NewRecorder()
				w.chain.Middleware()(http.HandlerFunc(route)).ServeHTTP(rec, r)

				return parityOf(rec.Code, rec.Header(), rec.Body.String())
			})

			viaFiber := run(func(w *resetParityWorld, r *http.Request) parityAnswer {
				app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
				app.Use(fibersec.Middleware(w.chain))
				app.Use(func(fc fiber.Ctx) error { return fc.SendStatus(http.StatusTeapot) })

				res := serveFrom(t, app, r, resetParitySource)

				return parityOf(res.status, res.header, res.body)
			})

			tc.assert(t, viaNetHTTP)
			assert.Equal(t, viaNetHTTP, viaFiber)
		})
	}
}
