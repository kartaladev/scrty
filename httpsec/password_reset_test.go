package httpsec_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token/onetime"
)

// The user every password-reset test resets, and where it comes from.
const (
	resetOrigin   = "https://app.example"
	resetEmail    = "ada@example.com"
	resetUsername = "ada"
	resetUserID   = identity.UserID("u-ada")
	resetSource   = "203.0.113.9"

	// resetGoodPassword passes the default password policy, and
	// resetBadPassword is refused by it as too short.
	resetGoodPassword = "correct horse battery staple"
	resetBadPassword  = "x"
)

// resetEpoch is where every reset test's clock starts.
var resetEpoch = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// errResetStoreDown is a user store outage.
var errResetStoreDown = errors.New("password reset test: the user store is down")

// resetUserRow is the one stored user behind the Users mock: loads return a
// copy, and Update is a compare-and-swap on the stored hash, as the shipped
// stores do it.
type resetUserRow struct {
	mu      sync.Mutex
	details identity.Details
	writes  int
}

func (u *resetUserRow) load() *identity.Details {
	u.mu.Lock()
	defer u.mu.Unlock()

	d := u.details
	d.Password = bytes.Clone(u.details.Password)

	return &d
}

func (u *resetUserRow) update(_ context.Context, username string, opts ...identity.UserOption) (*identity.Details, error) {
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

	u.writes++

	d := u.details

	return &d, nil
}

func (u *resetUserRow) writeCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()

	return u.writes
}

// resetSender captures messages, and whether any was sent on a context that
// had already ended.
type resetSender struct {
	capturingSender

	sentEnded atomic.Bool
}

func (s *resetSender) Send(ctx context.Context, m notify.Message) error {
	if ctx.Err() != nil {
		s.sentEnded.Store(true)
	}

	return s.capturingSender.Send(ctx, m)
}

// resetRig is a chain with password reset enabled over a real reset manager,
// a real token store and a real password policy, with doubles only where a
// test has to say what a port answered.
//
// A case's setup runs before build, so expectations it declares are matched
// before the rig's defaults.
type resetRig struct {
	clk      *clockwork.FakeClock
	store    *onetime.MemoryStore
	users    *MockPasswordResetUsers
	row      *resetUserRow
	sender   *resetSender
	sessions *MockSessionEnder
	grants   *MockGrantRevoker
	events   *eventRecorder

	// formAttempts and basicAttempts are the attempt stores of the chain's
	// form login and Basic authentication, which a completed reset clears.
	formAttempts  *MockAttemptStore
	basicAttempts *MockAttemptStore

	// reqCtx and hangUp are a request context a case cancels mid-request,
	// as a client that hangs up does.
	reqCtx context.Context //nolint:containedctx // a case's request context, held only for the case
	hangUp context.CancelFunc

	coreOpts  []passwordreset.Option
	resetOpts []httpsec.PasswordResetOption
	chainOpts []httpsec.Option
}

func newResetRig(t *testing.T) *resetRig {
	t.Helper()

	ctrl := gomock.NewController(t)
	clk := clockwork.NewFakeClockAt(resetEpoch)

	return &resetRig{
		clk:   clk,
		store: must.Must(onetime.NewMemoryStore(onetime.WithMemoryStoreClock(clk))),
		users: NewMockPasswordResetUsers(ctrl),
		row: &resetUserRow{details: identity.Details{
			ID:              resetUserID,
			Username:        resetUsername,
			Email:           resetEmail,
			EmailVerifiedAt: resetEpoch.Add(-24 * time.Hour),
			Active:          true,
			Password:        []byte("$old-hash"),
		}},
		sender:        &resetSender{},
		sessions:      NewMockSessionEnder(ctrl),
		grants:        NewMockGrantRevoker(ctrl),
		events:        &eventRecorder{},
		formAttempts:  NewMockAttemptStore(ctrl),
		basicAttempts: NewMockAttemptStore(ctrl),
	}
}

// manager builds the reset manager over the rig's ports.
func (r *resetRig) manager(t *testing.T) *passwordreset.Resets {
	t.Helper()

	policy, err := password.NewPolicy(password.WithClock(r.clk))
	require.NoError(t, err)

	opts := append([]passwordreset.Option{
		passwordreset.WithClock(r.clk),
		passwordreset.WithGrantRevoker(r.grants),
		passwordreset.WithLogger(slog.New(slog.DiscardHandler)),
	}, r.coreOpts...)

	resets, err := passwordreset.New(passwordreset.Deps{
		Users:      r.users,
		Policy:     policy,
		Tokens:     r.store,
		Sender:     r.sender,
		LinkOrigin: resetOrigin,
		Sessions:   r.sessions,
	}, opts...)
	require.NoError(t, err)

	return resets
}

// build wires the rig's defaults behind whatever the case expected, and
// builds the chain.
func (r *resetRig) build(t *testing.T) *httpsec.Chain {
	t.Helper()

	r.users.EXPECT().LoadByEmail(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, address string) (*identity.Details, error) {
			if address == resetEmail {
				return r.row.load(), nil
			}

			return nil, identity.ErrUserNotFound
		})
	r.users.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, user identity.UserID) (*identity.Details, error) {
			if user == resetUserID {
				return r.row.load(), nil
			}

			return nil, identity.ErrUserNotFound
		})
	r.users.EXPECT().Update(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(r.row.update)
	r.sessions.EXPECT().DeleteByUser(gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
	r.grants.EXPECT().RevokeUserGrants(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
	r.formAttempts.EXPECT().Reset(gomock.Any(), gomock.Any()).AnyTimes().Return(nil)
	r.basicAttempts.EXPECT().Reset(gomock.Any(), gomock.Any()).AnyTimes().Return(nil)

	ctrl := gomock.NewController(t)
	authn := NewMockAuthenticator(ctrl)

	opts := append([]httpsec.Option{
		httpsec.WithClock(r.clk),
		httpsec.WithLogger(slog.New(slog.DiscardHandler)),
		httpsec.EnableSecurityEvents(r.events.sink),
		httpsec.EnableFormLogin(httpsec.FormLoginDeps{
			Authenticator: authn,
			Sessions:      must.Must(session.New()),
			Tokens:        newMockGenerator(ctrl),
			Attempts:      r.formAttempts,
		}),
		httpsec.EnableBasicAuth(httpsec.BasicAuthDeps{Authenticator: authn, Attempts: r.basicAttempts}),
		httpsec.EnablePasswordReset(r.manager(t), r.resetOpts...),
	}, r.chainOpts...)

	c, err := httpsec.New(opts...)
	require.NoError(t, err)

	return c
}

// mint issues a token of purpose for the rig's user, in the rig's store, as
// the reset manager would.
func (r *resetRig) mint(t *testing.T, purpose string) string {
	t.Helper()

	m, err := onetime.New(purpose, onetime.WithStore(r.store), onetime.WithClock(r.clk),
		onetime.WithTokenTTL(30*time.Minute))
	require.NoError(t, err)

	tok, _, err := m.Issue(t.Context(), string(resetUserID))
	require.NoError(t, err)

	return tok
}

// spent reports whether a reset token can no longer be checked.
func (r *resetRig) spent(t *testing.T, tok string) bool {
	t.Helper()

	m, err := onetime.New(passwordreset.PurposeReset, onetime.WithStore(r.store), onetime.WithClock(r.clk))
	require.NoError(t, err)

	_, err = m.Check(t.Context(), tok, "")

	return err != nil
}

// resetPost is a POST of body with contentType from resetSource.
func resetPost(ctx context.Context, path, contentType, body string) *http.Request {
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	req.RemoteAddr = resetSource + ":51000"

	return req
}

// resetForm is a URL-encoded form POST from resetSource.
func resetForm(ctx context.Context, path string, values url.Values) *http.Request {
	return resetPost(ctx, path, "application/x-www-form-urlencoded", values.Encode())
}

// redeemForm posts tok and pw to the default redeem path as a form.
func redeemForm(ctx context.Context, tok, pw string) *http.Request {
	return resetForm(ctx, httpsec.DefaultPasswordResetRedeemPath, url.Values{"token": {tok}, "password": {pw}})
}

// endpointNamed is the chain's entry for operation id, and whether it lists one.
func endpointNamed(c *httpsec.Chain, id string) (httpsec.Endpoint, bool) {
	for _, e := range c.Endpoints() {
		if e.OperationID == id {
			return e, true
		}
	}

	return httpsec.Endpoint{}, false
}

func TestEnablePasswordReset_Construction(t *testing.T) {
	t.Parallel()

	// undecided is a manager that has not decided about grants.
	undecided := func(t *testing.T, opts ...passwordreset.Option) *passwordreset.Resets {
		t.Helper()

		policy, err := password.NewPolicy()
		require.NoError(t, err)

		ctrl := gomock.NewController(t)

		r, err := passwordreset.New(passwordreset.Deps{
			Users:      NewMockPasswordResetUsers(ctrl),
			Policy:     policy,
			Tokens:     must.Must(onetime.NewMemoryStore()),
			Sender:     &capturingSender{},
			LinkOrigin: resetOrigin,
			Sessions:   NewMockSessionEnder(ctrl),
		}, opts...)
		require.NoError(t, err)

		return r
	}

	decided := func(t *testing.T) *passwordreset.Resets {
		t.Helper()

		return undecided(t, passwordreset.WithoutGrantRevocation())
	}

	// providerChain is a chain running the OpenID Provider.
	providerChain := func(t *testing.T, opts ...httpsec.Option) []httpsec.Option {
		t.Helper()

		w := newGrantWorld(t)

		return append([]httpsec.Option{
			httpsec.WithClock(w.clk),
			httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: w.sessions, Users: w.users}),
			httpsec.EnableJWKSEndpoint(tokenKeys()),
			httpsec.EnableSecurityHeaders(),
			httpsec.EnableCSRFProtection(),
			httpsec.EnableOIDCProvider(w.p),
		}, opts...)
	}

	// listed asserts the chain lists both endpoints at the two paths, each a
	// POST requiring nothing.
	listed := func(request, redeem string) func(t *testing.T, c *httpsec.Chain, err error) {
		return func(t *testing.T, c *httpsec.Chain, err error) {
			t.Helper()

			require.NoError(t, err)

			for id, path := range map[string]string{
				httpsec.OperationPasswordResetRequest: request,
				httpsec.OperationPasswordResetRedeem:  redeem,
			} {
				e, ok := endpointNamed(c, id)
				require.True(t, ok, "%s is not listed", id)
				assert.Equal(t, path, e.Path, id)
				assert.Equal(t, []string{http.MethodPost}, e.Methods, id)
				assert.Equal(t, httpsec.RequiresNothing, e.Requires, id)
				assert.Equal(t, httpsec.MatchExact, e.Match, id)
				assert.Equal(t, httpsec.OtherMethodsPassThrough, e.OtherMethods, id)
			}
		}
	}

	refused := func(contains string) func(t *testing.T, c *httpsec.Chain, err error) {
		return func(t *testing.T, c *httpsec.Chain, err error) {
			t.Helper()

			require.ErrorIs(t, err, httpsec.ErrConfig)
			assert.Nil(t, c)
			assert.ErrorContains(t, err, contains)
		}
	}

	type testCase struct {
		name   string
		opts   func(t *testing.T) []httpsec.Option
		assert func(t *testing.T, c *httpsec.Chain, err error)
	}

	cases := []testCase{
		{
			name: "default paths are listed",
			opts: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{httpsec.EnablePasswordReset(decided(t))}
			},
			assert: listed("/password-reset", "/password-reset/redeem"),
		},
		{
			name: "consumer paths are listed",
			opts: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{httpsec.EnablePasswordReset(decided(t),
					httpsec.WithPasswordResetRequestPath("/auth/forgot"),
					httpsec.WithPasswordResetRedeemPath("/auth/forgot/redeem"))}
			},
			assert: listed("/auth/forgot", "/auth/forgot/redeem"),
		},
		{
			name: "the base path moves both endpoints",
			opts: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{httpsec.WithBasePath("/api/v1/auth"), httpsec.EnablePasswordReset(decided(t))}
			},
			assert: listed("/api/v1/auth/password-reset", "/api/v1/auth/password-reset/redeem"),
		},
		{
			name: "a request path colliding with form login is refused",
			opts: func(t *testing.T) []httpsec.Option {
				h := newAuthHarness(t)

				return []httpsec.Option{
					httpsec.EnableFormLogin(h.formLoginDeps()),
					httpsec.EnablePasswordReset(decided(t),
						httpsec.WithPasswordResetRequestPath(httpsec.DefaultLoginPath)),
				}
			},
			assert: refused("WithPasswordResetRequestPath"),
		},
		{
			name: "enabled twice is refused",
			opts: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{
					httpsec.EnablePasswordReset(decided(t)),
					httpsec.EnablePasswordReset(decided(t),
						httpsec.WithPasswordResetRequestPath("/other/forgot"),
						httpsec.WithPasswordResetRedeemPath("/other/forgot/redeem")),
				}
			},
			assert: refused("EnablePasswordReset was given twice"),
		},
		{
			name: "an undecided manager on a provider chain is refused",
			opts: func(t *testing.T) []httpsec.Option {
				return providerChain(t, httpsec.EnablePasswordReset(undecided(t)))
			},
			assert: refused("passwordreset.WithGrantRevoker"),
		},
		{
			name: "a manager that keeps grants is accepted on a provider chain",
			opts: func(t *testing.T) []httpsec.Option {
				return providerChain(t, httpsec.EnablePasswordReset(decided(t)))
			},
			assert: func(t *testing.T, _ *httpsec.Chain, err error) { t.Helper(); require.NoError(t, err) },
		},
		{
			name: "an undecided manager on a chain without the provider is accepted",
			opts: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{httpsec.EnablePasswordReset(undecided(t))}
			},
			assert: listed("/password-reset", "/password-reset/redeem"),
		},
		{
			name: "no manager is refused",
			opts: func(*testing.T) []httpsec.Option {
				return []httpsec.Option{httpsec.EnablePasswordReset(nil)}
			},
			assert: refused("EnablePasswordReset needs a password-reset manager"),
		},
		{
			name: "an empty path is refused",
			opts: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{httpsec.EnablePasswordReset(decided(t), httpsec.WithPasswordResetRedeemPath(""))}
			},
			assert: refused("WithPasswordResetRedeemPath"),
		},
		{
			name: "a nil limiter is refused",
			opts: func(t *testing.T) []httpsec.Option {
				var l *ratelimit.MemoryLimiter

				return []httpsec.Option{httpsec.EnablePasswordReset(decided(t), httpsec.WithPasswordResetRequestLimiter(l))}
			},
			assert: refused("WithPasswordResetRequestLimiter"),
		},
		{
			name: "a body limit of zero is refused",
			opts: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{httpsec.EnablePasswordReset(decided(t), httpsec.WithPasswordResetBodyLimit(0))}
			},
			assert: refused("WithPasswordResetBodyLimit"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, err := httpsec.New(tc.opts(t)...)
			tc.assert(t, c, err)
		})
	}
}

func TestPasswordReset_RequestEndpoint(t *testing.T) {
	t.Parallel()

	// accepted asserts the uniform answer: 202, empty, no-store, nothing
	// passed on.
	accepted := func(t *testing.T, out served) {
		t.Helper()

		require.NoError(t, out.err)
		assert.Equal(t, http.StatusAccepted, out.rec.Code)
		assert.Empty(t, out.rec.Body.String())
		assert.Equal(t, "no-store", out.rec.Header().Get("Cache-Control"))
		assert.False(t, out.handlerRan, "the request endpoint never passes the request on")
	}

	type testCase struct {
		name   string
		setup  func(t *testing.T, r *resetRig)
		send   func(t *testing.T, r *resetRig, c *httpsec.Chain) served
		assert func(t *testing.T, r *resetRig, out served)
	}

	known := func(t *testing.T, _ *resetRig, c *httpsec.Chain) served {
		return serve(t, c, resetForm(t.Context(), httpsec.DefaultPasswordResetRequestPath, url.Values{"email": {resetEmail}}))
	}

	cases := []testCase{
		{
			name: "a known address is accepted and sent a link",
			send: known,
			assert: func(t *testing.T, r *resetRig, out served) {
				accepted(t, out)
				assert.Equal(t, 1, r.sender.count())
			},
		},
		{
			name: "a known and an unknown address answer alike",
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) served {
				first := known(t, r, c)
				second := serve(t, c, resetForm(t.Context(), httpsec.DefaultPasswordResetRequestPath,
					url.Values{"email": {"nobody@example.com"}}))

				require.NoError(t, second.err)
				assert.Equal(t, first.rec.Code, second.rec.Code)
				assert.Equal(t, first.rec.Header(), second.rec.Header())
				assert.Equal(t, first.rec.Body.String(), second.rec.Body.String())

				return second
			},
			assert: func(t *testing.T, r *resetRig, out served) {
				accepted(t, out)
				assert.Equal(t, 1, r.sender.count(), "only the known address is sent a link")
			},
		},
		{
			name: "a JSON body is read",
			send: func(t *testing.T, _ *resetRig, c *httpsec.Chain) served {
				return serve(t, c, resetPost(t.Context(), httpsec.DefaultPasswordResetRequestPath,
					"application/json", `{"email":"`+resetEmail+`"}`))
			},
			assert: func(t *testing.T, r *resetRig, out served) {
				accepted(t, out)
				assert.Equal(t, 1, r.sender.count())
			},
		},
		{
			name: "a malformed body is accepted and sends nothing",
			send: func(t *testing.T, _ *resetRig, c *httpsec.Chain) served {
				return serve(t, c, resetPost(t.Context(), httpsec.DefaultPasswordResetRequestPath,
					"application/json", `{"email":`))
			},
			assert: func(t *testing.T, r *resetRig, out served) {
				accepted(t, out)
				assert.Zero(t, r.sender.count())
			},
		},
		{
			name: "a body that cannot be read is accepted and sends nothing",
			send: func(t *testing.T, _ *resetRig, c *httpsec.Chain) served {
				req := resetForm(t.Context(), httpsec.DefaultPasswordResetRequestPath, url.Values{"email": {resetEmail}})
				req.Body = io.NopCloser(iotest.ErrReader(errors.New("connection reset by peer")))

				return serve(t, c, req)
			},
			assert: func(t *testing.T, r *resetRig, out served) {
				accepted(t, out)
				assert.Zero(t, r.sender.count())
			},
		},
		{
			name: "a stalled user store still answers 202 once the manager's bound ends it",
			setup: func(_ *testing.T, r *resetRig) {
				r.coreOpts = append(r.coreOpts, passwordreset.WithRequestTimeout(50*time.Millisecond))
				r.users.EXPECT().LoadByEmail(gomock.Any(), resetEmail).Times(1).
					DoAndReturn(func(ctx context.Context, _ string) (*identity.Details, error) {
						select {
						case <-ctx.Done():
							return nil, ctx.Err()
						case <-time.After(5 * time.Second):
							return nil, errResetStoreDown
						}
					})
			},
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) served {
				start := time.Now()
				out := known(t, r, c)
				assert.Less(t, time.Since(start), 2*time.Second, "the request is bounded")

				return out
			},
			assert: func(t *testing.T, r *resetRig, out served) {
				accepted(t, out)
				assert.Zero(t, r.sender.count())
			},
		},
		{
			name: "a body above 64 KiB is refused as too large",
			send: func(t *testing.T, _ *resetRig, c *httpsec.Chain) served {
				return serve(t, c, resetForm(t.Context(), httpsec.DefaultPasswordResetRequestPath,
					url.Values{"email": {resetEmail}, "pad": {strings.Repeat("a", 64<<10)}}))
			},
			assert: func(t *testing.T, r *resetRig, out served) {
				require.ErrorIs(t, out.err, httpsec.ErrRequestTooLarge)
				assert.Equal(t, http.StatusRequestEntityTooLarge, httpsec.StatusForError(out.err))
				assert.False(t, out.handlerRan)
				assert.Zero(t, r.sender.count())
			},
		},
		{
			name: "a GET passes on",
			send: func(t *testing.T, _ *resetRig, c *httpsec.Chain) served {
				return serve(t, c, getFrom(t.Context(), httpsec.DefaultPasswordResetRequestPath+"?email="+
					url.QueryEscape(resetEmail), resetSource))
			},
			assert: func(t *testing.T, r *resetRig, out served) {
				require.NoError(t, out.err)
				assert.True(t, out.handlerRan)
				assert.Zero(t, r.sender.count())
			},
		},
		{
			name: "a throttled source is accepted and nothing is looked up",
			setup: func(_ *testing.T, r *resetRig) {
				r.resetOpts = append(r.resetOpts, httpsec.WithPasswordResetRequestLimiter(
					must.Must(ratelimit.NewMemoryLimiter(1, time.Hour))))
				// The first request is counted and looked up; the second is
				// throttled, and the store is not asked again.
				r.users.EXPECT().LoadByEmail(gomock.Any(), resetEmail).Return(r.row.load(), nil).Times(1)
			},
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) served {
				accepted(t, known(t, r, c))

				return known(t, r, c)
			},
			assert: func(t *testing.T, r *resetRig, out served) {
				accepted(t, out)
				assert.Equal(t, 1, r.sender.count(), "only the first request sent a link")
			},
		},
		{
			name: "a Host header of another site does not change the link",
			send: func(t *testing.T, _ *resetRig, c *httpsec.Chain) served {
				req := resetForm(t.Context(), httpsec.DefaultPasswordResetRequestPath, url.Values{"email": {resetEmail}})
				req.Host = "evil.example"
				req.Header.Set("X-Forwarded-Host", "evil.example")

				return serve(t, c, req)
			},
			assert: func(t *testing.T, r *resetRig, out served) {
				accepted(t, out)
				assert.True(t, strings.HasPrefix(r.sender.lastLink(t), resetOrigin+"/password-reset/confirm#token="),
					"the link is %q", r.sender.lastLink(t))
				assert.NotContains(t, r.sender.lastLink(t), "evil.example")
			},
		},
		{
			name: "a failed automation challenge is refused before any lookup",
			setup: func(t *testing.T, r *resetRig) {
				v := NewMockChallengeVerifier(gomock.NewController(t))
				v.EXPECT().Verify(gomock.Any(), gomock.Any(), gomock.Any()).Return(httpsec.ChallengeRefuse, nil).Times(1)
				r.chainOpts = append(r.chainOpts, httpsec.EnableAutomationChallenge(v,
					httpsec.WithChallengeFlows(httpsec.ChallengeFlowPasswordResetRequest)))
				r.users.EXPECT().LoadByEmail(gomock.Any(), gomock.Any()).Times(0)
			},
			send: known,
			assert: func(t *testing.T, r *resetRig, out served) {
				require.ErrorIs(t, out.err, httpsec.ErrChallengeRequired)
				assert.Equal(t, http.StatusForbidden, httpsec.StatusForError(out.err))
				assert.Zero(t, r.sender.count())
			},
		},
		{
			name: "a passing automation challenge lets the request through",
			setup: func(t *testing.T, r *resetRig) {
				v := NewMockChallengeVerifier(gomock.NewController(t))
				v.EXPECT().Verify(gomock.Any(), gomock.Any(), gomock.Any()).Return(httpsec.ChallengePass, nil).Times(1)
				r.chainOpts = append(r.chainOpts, httpsec.EnableAutomationChallenge(v,
					httpsec.WithChallengeFlows(httpsec.ChallengeFlowPasswordResetRequest)))
			},
			send: known,
			assert: func(t *testing.T, r *resetRig, out served) {
				accepted(t, out)
				assert.Equal(t, 1, r.sender.count())
			},
		},
		{
			name: "a client that hangs up after the lookup still gets its link",
			setup: func(t *testing.T, r *resetRig) {
				r.reqCtx, r.hangUp = context.WithCancel(t.Context())
				r.users.EXPECT().LoadByEmail(gomock.Any(), resetEmail).Times(1).
					DoAndReturn(func(context.Context, string) (*identity.Details, error) {
						r.hangUp()

						return r.row.load(), nil
					})
			},
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) served {
				return serveContext(r.reqCtx, t, c, resetForm(r.reqCtx, httpsec.DefaultPasswordResetRequestPath,
					url.Values{"email": {resetEmail}}))
			},
			assert: func(t *testing.T, r *resetRig, out served) {
				accepted(t, out)
				assert.Equal(t, 1, r.sender.count())
				assert.False(t, r.sender.sentEnded.Load(), "the reset is issued detached from the client's cancellation")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newResetRig(t)
			if tc.setup != nil {
				tc.setup(t, r)
			}

			c := r.build(t)

			tc.assert(t, r, tc.send(t, r, c))
		})
	}
}

func TestPasswordReset_RedeemEndpoint(t *testing.T) {
	t.Parallel()

	// refusedInvalid asserts the uniform refusal: ErrInvalidReset, 400, and
	// the redeem headers.
	refusedInvalid := func(t *testing.T, out served) {
		t.Helper()

		require.ErrorIs(t, out.err, passwordreset.ErrInvalidReset)
		assert.Equal(t, http.StatusBadRequest, httpsec.StatusForError(out.err))
		assert.False(t, out.handlerRan)
		assert.Equal(t, "no-referrer", out.rec.Header().Get("Referrer-Policy"))
		assert.Equal(t, "no-store", out.rec.Header().Get("Cache-Control"))
	}

	// chargedOnce makes the redeem limiter refuse a source after one charged
	// refusal, so whether a refusal was charged shows in the next redemption.
	chargedOnce := func(_ *testing.T, r *resetRig) {
		r.resetOpts = append(r.resetOpts, httpsec.WithPasswordResetRedeemLimiter(
			must.Must(ratelimit.NewMemoryLimiter(1, time.Hour))))
	}

	// thenRedeems redeems a fresh valid token after out, and reports what that
	// answered: refused if out was charged, accepted if it was not.
	thenRedeems := func(t *testing.T, r *resetRig, c *httpsec.Chain) served {
		t.Helper()

		return serve(t, c, redeemForm(t.Context(), r.mint(t, passwordreset.PurposeReset), resetGoodPassword))
	}

	// changeFailed asserts one failed password change was reported for the
	// rig's user, with cause.
	changeFailed := func(t *testing.T, r *resetRig, cause string) {
		t.Helper()

		failed := r.events.named(event.AuthnPasswordChangeFail)
		require.Len(t, failed, 1)
		assert.Equal(t, resetUserID, failed[0].User)
		assert.Equal(t, event.OutcomeFailure, failed[0].Outcome)
		assert.Equal(t, cause, failed[0].Cause)
	}

	type result struct {
		first, after served
		token        string
	}

	type testCase struct {
		name   string
		setup  func(t *testing.T, r *resetRig)
		send   func(t *testing.T, r *resetRig, c *httpsec.Chain) result
		assert func(t *testing.T, r *resetRig, res result)
	}

	cases := []testCase{
		{
			name: "success answers 204, clears lockout, reports and signs nobody in",
			setup: func(_ *testing.T, r *resetRig) {
				for _, s := range []*MockAttemptStore{r.formAttempts, r.basicAttempts} {
					s.EXPECT().Reset(gomock.Any(), acctKey(resetUserID)).Return(nil).Times(1)
					s.EXPECT().Reset(gomock.Any(), identKey(resetUsername)).Return(nil).Times(1)
				}
			},
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				tok := r.mint(t, passwordreset.PurposeReset)

				return result{first: serve(t, c, redeemForm(t.Context(), tok, resetGoodPassword)), token: tok}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				out := res.first
				require.NoError(t, out.err)
				assert.Equal(t, http.StatusNoContent, out.rec.Code)
				assert.Empty(t, out.rec.Body.String())
				assert.False(t, out.handlerRan)
				assert.Empty(t, out.rec.Result().Cookies(), "no credential") //nolint:bodyclose // a recorder's result has no body to close
				assert.Empty(t, out.rec.Header().Get("Authorization"))
				assert.Equal(t, "no-referrer", out.rec.Header().Get("Referrer-Policy"))
				assert.Equal(t, "no-store", out.rec.Header().Get("Cache-Control"))
				assert.Equal(t, 1, r.row.writeCount())
				assert.True(t, r.spent(t, res.token))

				changed := r.events.named(event.AuthnPasswordChange)
				require.Len(t, changed, 1)
				assert.Equal(t, resetUserID, changed[0].User)
				assert.Equal(t, event.OutcomeSuccess, changed[0].Outcome)
				assert.Equal(t, "password_reset", changed[0].Cause)
				assert.Empty(t, r.events.named(event.SignInEnded))
				assert.Empty(t, r.events.named(event.GrantRevokeFailed))
			},
		},
		{
			name: "an accepted invitation reports its via",
			setup: func(_ *testing.T, r *resetRig) {
				r.row.details.Password = nil
			},
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				return result{first: serve(t, c, redeemForm(t.Context(), r.mint(t, passwordreset.PurposeInvitation), resetGoodPassword))}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.NoError(t, res.first.err)
				assert.Equal(t, http.StatusNoContent, res.first.rec.Code)

				changed := r.events.named(event.AuthnPasswordChange)
				require.Len(t, changed, 1)
				assert.Equal(t, "invitation", changed[0].Cause)
			},
		},
		{
			name:  "an invalid token is refused 400 and charged",
			setup: chargedOnce,
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				first := serve(t, c, redeemForm(t.Context(), "not-a-token", resetGoodPassword))

				return result{first: first, after: thenRedeems(t, r, c)}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				refusedInvalid(t, res.first)
				refusedInvalid(t, res.after)
				assert.Zero(t, r.row.writeCount())
				assert.Empty(t, r.events.named(event.AuthnPasswordChange))
			},
		},
		{
			name: "a token only in the query is refused and stays unspent",
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				tok := r.mint(t, passwordreset.PurposeReset)
				req := resetPost(t.Context(), httpsec.DefaultPasswordResetRedeemPath+"?"+
					url.Values{"token": {tok}, "password": {resetGoodPassword}}.Encode(),
					"application/x-www-form-urlencoded", "")

				return result{first: serve(t, c, req), token: tok}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				refusedInvalid(t, res.first)
				assert.False(t, r.spent(t, res.token))
				assert.Zero(t, r.row.writeCount())
			},
		},
		{
			name:  "a policy refusal answers 422, keeps the token and is charged",
			setup: chargedOnce,
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				tok := r.mint(t, passwordreset.PurposeReset)
				first := serve(t, c, redeemForm(t.Context(), tok, resetBadPassword))

				return result{first: first, after: thenRedeems(t, r, c), token: tok}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.ErrorIs(t, res.first.err, password.ErrPasswordRejected)
				assert.Equal(t, http.StatusUnprocessableEntity, httpsec.StatusForError(res.first.err))
				assert.Equal(t, "no-referrer", res.first.rec.Header().Get("Referrer-Policy"))
				assert.False(t, r.spent(t, res.token))
				refusedInvalid(t, res.after)
				assert.Empty(t, r.events.named(event.AuthnPasswordChangeFail), "a refusal before the consume is not a failed change")
			},
		},
		{
			name: "a policy refusal is not charged when the consumer opted out",
			setup: func(t *testing.T, r *resetRig) {
				chargedOnce(t, r)
				r.resetOpts = append(r.resetOpts, httpsec.WithPasswordResetCountRefusals(false))
			},
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				first := serve(t, c, redeemForm(t.Context(), r.mint(t, passwordreset.PurposeReset), resetBadPassword))

				return result{first: first, after: thenRedeems(t, r, c)}
			},
			assert: func(t *testing.T, _ *resetRig, res result) {
				require.ErrorIs(t, res.first.err, password.ErrPasswordRejected)
				require.NoError(t, res.after.err)
				assert.Equal(t, http.StatusNoContent, res.after.rec.Code)
			},
		},
		{
			name: "a dependency failure answers 500, keeps the token and is not charged",
			setup: func(t *testing.T, r *resetRig) {
				chargedOnce(t, r)
				r.users.EXPECT().LoadByUserID(gomock.Any(), resetUserID).Return(nil, errResetStoreDown).Times(1)
			},
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				tok := r.mint(t, passwordreset.PurposeReset)
				first := serve(t, c, redeemForm(t.Context(), tok, resetGoodPassword))
				spentAfterFirst := r.spent(t, tok)
				require.False(t, spentAfterFirst, "the token is kept")

				return result{first: first, after: serve(t, c, redeemForm(t.Context(), tok, resetGoodPassword)), token: tok}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.Error(t, res.first.err)
				assert.NotErrorIs(t, res.first.err, passwordreset.ErrInvalidReset)
				assert.Equal(t, http.StatusInternalServerError, httpsec.StatusForError(res.first.err))
				require.NoError(t, res.after.err, "the source was not charged, and the kept token redeems")
				assert.Equal(t, http.StatusNoContent, res.after.rec.Code)
				assert.Empty(t, r.events.named(event.AuthnPasswordChangeFail), "a failure before the consume is not a failed change")
			},
		},
		{
			name: "a password changed meanwhile answers 409",
			setup: func(_ *testing.T, r *resetRig) {
				r.users.EXPECT().Update(gomock.Any(), resetUsername, gomock.Any()).Return(nil, identity.ErrNotUpdated).Times(1)
			},
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				tok := r.mint(t, passwordreset.PurposeReset)

				return result{first: serve(t, c, redeemForm(t.Context(), tok, resetGoodPassword)), token: tok}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.ErrorIs(t, res.first.err, identity.ErrNotUpdated)
				assert.Equal(t, http.StatusConflict, httpsec.StatusForError(res.first.err))
				assert.True(t, r.spent(t, res.token), "the token was spent before the write")
				assert.Empty(t, r.events.named(event.AuthnPasswordChange))
				changeFailed(t, r, "password_reset")
			},
		},
		{
			name: "an invitation that fails after the consume reports its cause",
			setup: func(_ *testing.T, r *resetRig) {
				r.row.details.Password = nil
				r.users.EXPECT().Update(gomock.Any(), resetUsername, gomock.Any()).Return(nil, errResetStoreDown).Times(1)
			},
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				return result{first: serve(t, c, redeemForm(t.Context(), r.mint(t, passwordreset.PurposeInvitation), resetGoodPassword))}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.Error(t, res.first.err)
				assert.Equal(t, http.StatusInternalServerError, httpsec.StatusForError(res.first.err))
				changeFailed(t, r, "invitation")
			},
		},
		{
			name:  "a throttled source is refused before any check",
			setup: chargedOnce,
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				require.ErrorIs(t, serve(t, c, redeemForm(t.Context(), "not-a-token", resetGoodPassword)).err,
					passwordreset.ErrInvalidReset)

				tok := r.mint(t, passwordreset.PurposeReset)

				return result{first: serve(t, c, redeemForm(t.Context(), tok, resetGoodPassword)), token: tok}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				refusedInvalid(t, res.first)
				assert.False(t, r.spent(t, res.token), "a throttled source spends nothing")
				assert.Zero(t, r.row.writeCount())
			},
		},
		{
			name: "a JSON body is read when the Content-Type says JSON",
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				tok := r.mint(t, passwordreset.PurposeReset)

				return result{first: serve(t, c, resetPost(t.Context(), httpsec.DefaultPasswordResetRedeemPath,
					"application/json", `{"token":"`+tok+`","password":"`+resetGoodPassword+`"}`))}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.NoError(t, res.first.err)
				assert.Equal(t, http.StatusNoContent, res.first.rec.Code)
				assert.Equal(t, 1, r.row.writeCount())
			},
		},
		{
			name: "a JSON body declared as a form is read as a form",
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				tok := r.mint(t, passwordreset.PurposeReset)

				return result{first: serve(t, c, resetPost(t.Context(), httpsec.DefaultPasswordResetRedeemPath,
					"application/x-www-form-urlencoded", `{"token":"`+tok+`","password":"`+resetGoodPassword+`"}`)),
					token: tok}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				refusedInvalid(t, res.first)
				assert.False(t, r.spent(t, res.token))
			},
		},
		{
			name: "a form body declared as JSON is read as JSON",
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				tok := r.mint(t, passwordreset.PurposeReset)

				return result{first: serve(t, c, resetPost(t.Context(), httpsec.DefaultPasswordResetRedeemPath,
					"application/json", url.Values{"token": {tok}, "password": {resetGoodPassword}}.Encode())),
					token: tok}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				refusedInvalid(t, res.first)
				assert.False(t, r.spent(t, res.token))
			},
		},
		{
			name: "a body above 64 KiB is refused as too large",
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				tok := r.mint(t, passwordreset.PurposeReset)

				return result{first: serve(t, c, resetForm(t.Context(), httpsec.DefaultPasswordResetRedeemPath,
					url.Values{"token": {tok}, "password": {strings.Repeat("a", 64<<10)}})), token: tok}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.ErrorIs(t, res.first.err, httpsec.ErrRequestTooLarge)
				assert.Equal(t, http.StatusRequestEntityTooLarge, httpsec.StatusForError(res.first.err))
				assert.False(t, r.spent(t, res.token))
			},
		},
		{
			name: "a GET passes on and reads no token",
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				tok := r.mint(t, passwordreset.PurposeReset)

				return result{first: serve(t, c, getFrom(t.Context(), httpsec.DefaultPasswordResetRedeemPath+"?token="+
					url.QueryEscape(tok), resetSource)), token: tok}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.NoError(t, res.first.err)
				assert.True(t, res.first.handlerRan)
				assert.False(t, r.spent(t, res.token))
			},
		},
		{
			name: "a request with no Authorization header is processed",
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				req := redeemForm(t.Context(), r.mint(t, passwordreset.PurposeReset), resetGoodPassword)
				require.Empty(t, req.Header.Get("Authorization"))

				return result{first: serve(t, c, req)}
			},
			assert: func(t *testing.T, _ *resetRig, res result) {
				require.NoError(t, res.first.err)
				assert.Equal(t, http.StatusNoContent, res.first.rec.Code)
			},
		},
		{
			name: "a stale Basic credential the client still sends is not read",
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				req := redeemForm(t.Context(), r.mint(t, passwordreset.PurposeReset), resetGoodPassword)
				req.SetBasicAuth("ada", "old-password")

				return result{first: serve(t, c, req)}
			},
			assert: func(t *testing.T, _ *resetRig, res result) {
				require.NoError(t, res.first.err)
				assert.Equal(t, http.StatusNoContent, res.first.rec.Code)
			},
		},
		{
			name: "sessions not ended are reported, and the reset stands",
			setup: func(_ *testing.T, r *resetRig) {
				r.sessions.EXPECT().DeleteByUser(gomock.Any(), resetUserID).Return(errResetStoreDown).Times(1)
			},
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				return result{first: serve(t, c, redeemForm(t.Context(), r.mint(t, passwordreset.PurposeReset), resetGoodPassword))}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.NoError(t, res.first.err)
				assert.Equal(t, http.StatusNoContent, res.first.rec.Code)

				ended := r.events.named(event.SignInEnded)
				require.Len(t, ended, 1)
				assert.Equal(t, event.OutcomeFailure, ended[0].Outcome)
				assert.Equal(t, resetUserID, ended[0].User)
				assert.Equal(t, "password_reset", ended[0].Cause)
				assert.Len(t, r.events.named(event.AuthnPasswordChange), 1)
			},
		},
		{
			name: "grants not revoked are reported, and the reset stands",
			setup: func(_ *testing.T, r *resetRig) {
				r.grants.EXPECT().RevokeUserGrants(gomock.Any(), resetUserID, "password_reset").
					Return(errResetStoreDown).Times(1)
			},
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				return result{first: serve(t, c, redeemForm(t.Context(), r.mint(t, passwordreset.PurposeReset), resetGoodPassword))}
			},
			assert: func(t *testing.T, r *resetRig, res result) {
				require.NoError(t, res.first.err)
				assert.Equal(t, http.StatusNoContent, res.first.rec.Code)

				failed := r.events.named(event.GrantRevokeFailed)
				require.Len(t, failed, 1)
				assert.Equal(t, resetUserID, failed[0].User)
				assert.Empty(t, r.events.named(event.SignInEnded))
			},
		},
		{
			name: "a lockout store that cannot clear does not change the answer",
			setup: func(_ *testing.T, r *resetRig) {
				r.formAttempts.EXPECT().Reset(gomock.Any(), gomock.Any()).Return(errResetStoreDown).Times(2)
			},
			send: func(t *testing.T, r *resetRig, c *httpsec.Chain) result {
				return result{first: serve(t, c, redeemForm(t.Context(), r.mint(t, passwordreset.PurposeReset), resetGoodPassword))}
			},
			assert: func(t *testing.T, _ *resetRig, res result) {
				require.NoError(t, res.first.err)
				assert.Equal(t, http.StatusNoContent, res.first.rec.Code)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := newResetRig(t)
			if tc.setup != nil {
				tc.setup(t, r)
			}

			c := r.build(t)

			tc.assert(t, r, tc.send(t, r, c))
		})
	}
}

// TestPasswordReset_RedeemRaisesCredentialChanged pins the credential_changed
// signal a completed reset raises. It stands apart from the redeem table
// because it needs the signal stream's rig, which runs in a synctest bubble
// with streams open before the redemption.
func TestPasswordReset_RedeemRaisesCredentialChanged(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		rr := newResetRig(t)
		// The stream rig's user is u-1, and its sessions must survive the
		// reset for its streams to hear the signal.
		rr.row.details.ID = "u-1"
		rr.coreOpts = append(rr.coreOpts, passwordreset.WithoutSessionRevocation())

		rr.users.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).AnyTimes().
			DoAndReturn(func(context.Context, identity.UserID) (*identity.Details, error) { return rr.row.load(), nil })
		rr.users.EXPECT().Update(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(rr.row.update)
		rr.grants.EXPECT().RevokeUserGrants(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().Return(nil)

		r := newStreamRig(t, streamSetup{signals: sourcesSignals, opts: func(*streamRig) []httpsec.Option {
			return []httpsec.Option{httpsec.EnablePasswordReset(rr.manager(t))}
		}})

		signIn := r.signIn(t)
		streams := []*riggedStream{r.open(t, signIn.ID)}

		m, err := onetime.New(passwordreset.PurposeReset, onetime.WithStore(rr.store), onetime.WithClock(rr.clk))
		require.NoError(t, err)

		tok, _, err := m.Issue(t.Context(), "u-1")
		require.NoError(t, err)

		status := r.callAs(t, "", httpsec.DefaultPasswordResetRedeemPath,
			url.Values{"token": {tok}, "password": {resetGoodPassword}}.Encode())
		require.Equal(t, http.StatusNoContent, status)

		heardOnly(t, httpsec.CredentialPassword, streams)
	})
}
