package httpsec_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate"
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

// The reset trigger route of ada, the user the tests administer.
const adminResetPath = "/admin/users/" + string(adminAda) + "/password-reset"

// adminResetEmail is ada's address. It must never appear in an answer or an
// event.
const adminResetEmail = "ada@example.com"

// errAdminResetHostile is a dependency failure whose text names ada's address
// and which wraps a refusal the status table answers 401, as a consumer's port
// may build its errors. The route must answer it by what it is, an outage,
// and never echo its text.
var errAdminResetHostile = fmt.Errorf("lookup of %s at db.internal failed: %w", adminResetEmail,
	authenticate.ErrAuthenticationFailed)

// adminResetWorld is a cookie chain serving the administration endpoints with
// the reset trigger over a real reset manager: a real token store and policy,
// with strict doubles for the target check, the user loader, the sender and,
// where a case gives one, the trigger budget.
type adminResetWorld struct {
	chain   *httpsec.Chain
	clk     *clockwork.FakeClock
	checker *MockAdminTargetChecker
	loader  *MockPasswordResetUsers
	sender  *MockSender
	tokens  *onetime.MemoryStore
	events  *eventRecorder
	logs    *capturingHandler

	// reqCtx is every request's context, and hangUp ends it, as a client that
	// hangs up mid-request does.
	reqCtx context.Context //nolint:containedctx // the world's request context, held only for the case
	hangUp context.CancelFunc

	mu   sync.Mutex
	sent []notify.Message
}

// adminResetSetup is what a world is built with.
type adminResetSetup struct {
	// principal is the caller, the super administrator when nil; anonymous
	// sends the request with no caller at all.
	principal *identity.Principal
	anonymous bool

	// signedIn is how long ago the caller signed in.
	signedIn time.Duration

	// noRoute builds the endpoints without WithAdminPasswordReset.
	noRoute bool

	// resets are options of the reset manager on top of the world's own.
	resets func(t *testing.T, w *adminResetWorld) []passwordreset.Option

	// tokens, when set, is the token store the reset manager is given, built
	// over the world's own.
	tokens func(store *onetime.MemoryStore) onetime.Store
}

// adminAdaDetails is ada as the reset manager loads her: active, with a
// verified email, and a password unless noPassword.
func adminAdaDetails(now time.Time, noPassword bool) *identity.Details {
	d := &identity.Details{
		ID:              adminAda,
		Username:        "ada",
		Email:           adminResetEmail,
		EmailVerifiedAt: now.Add(-48 * time.Hour),
		Active:          true,
		Password:        []byte("$hash"),
	}

	if noPassword {
		d.Password = nil
	}

	return d
}

func newAdminResetWorld(t *testing.T, setup adminResetSetup) *adminResetWorld {
	t.Helper()

	ctrl := gomock.NewController(t)
	clk := clockwork.NewFakeClockAt(adminSignedIn)

	w := &adminResetWorld{
		clk:     clk,
		checker: NewMockAdminTargetChecker(ctrl),
		loader:  NewMockPasswordResetUsers(ctrl),
		sender:  NewMockSender(ctrl),
		tokens:  must.Must(onetime.NewMemoryStore(onetime.WithMemoryStoreClock(clk))),
		events:  &eventRecorder{},
		logs:    &capturingHandler{},
	}

	w.reqCtx, w.hangUp = context.WithCancel(t.Context())
	t.Cleanup(w.hangUp)

	policy, err := password.NewPolicy(password.WithClock(clk))
	require.NoError(t, err)

	resetOpts := []passwordreset.Option{
		passwordreset.WithClock(clk),
		passwordreset.WithoutGrantRevocation(),
		passwordreset.WithLogger(slog.New(slog.DiscardHandler)),
	}
	if setup.resets != nil {
		resetOpts = append(resetOpts, setup.resets(t, w)...)
	}

	var tokens onetime.Store = w.tokens
	if setup.tokens != nil {
		tokens = setup.tokens(w.tokens)
	}

	resets, err := passwordreset.New(passwordreset.Deps{
		Users:      w.loader,
		Policy:     policy,
		Tokens:     tokens,
		Sender:     nonBlockingSender{w.sender},
		LinkOrigin: resetOrigin,
		Sessions:   NewMockSessionEnder(ctrl),
	}, resetOpts...)
	require.NoError(t, err)

	revoker, err := session.New()
	require.NoError(t, err)

	users, err := admin.NewUsers(adminUserStore{
		UserStore:     NewMockAdminUserStore(ctrl),
		GuardReporter: adminReporter(t, true),
		TargetChecker: w.checker,
		AuditInTx:     NewMockAdminAuditInTx(ctrl),
	}, admin.WithSessionRevocation(revoker), admin.WithEmailChangeNotice(resets.EmailChangeNotifier()))
	require.NoError(t, err)

	deps := adminDeps(t)
	deps.Users = users

	var adminOpts []httpsec.AdminOption
	if !setup.noRoute {
		adminOpts = append(adminOpts, httpsec.WithAdminPasswordReset(resets))
	}

	chainOpts := []httpsec.Option{
		httpsec.WithClock(clk),
		httpsec.WithLogger(slog.New(w.logs)),
		httpsec.EnableSecurityEvents(w.events.sink),
	}

	if !setup.anonymous {
		principal := setup.principal
		if principal == nil {
			principal = adminSuperPrincipal()
		}

		s := adminSessionOf(principal, clk.Now().Add(-setup.signedIn))
		chainOpts = append(chainOpts,
			httpsec.RegisterInterceptor(adminSessionCarrier{s: s, principal: principal}, httpsec.OrderBearerToken))
	}

	chainOpts = append(chainOpts, adminCookieChain()...)
	chainOpts = append(chainOpts, httpsec.EnableAdminEndpoints(deps, adminOpts...))

	w.chain, err = httpsec.New(chainOpts...)
	require.NoError(t, err)

	return w
}

// loads makes the loader answer d for ada, and identity.ErrUserNotFound for
// anyone else.
func (w *adminResetWorld) loads(d *identity.Details, err error) {
	w.loader.EXPECT().LoadByUserID(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, id identity.UserID) (*identity.Details, error) {
			if id != adminAda || (d == nil && err == nil) {
				return nil, identity.ErrUserNotFound
			}

			return d, err
		})
}

// sends makes the sender record every message and answer err.
func (w *adminResetWorld) sends(err error) {
	w.sender.EXPECT().Send(gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(_ context.Context, m notify.Message) error {
			w.mu.Lock()
			defer w.mu.Unlock()

			w.sent = append(w.sent, m)

			return err
		})
}

// messages is every message handed to the sender.
func (w *adminResetWorld) messages() []notify.Message {
	w.mu.Lock()
	defer w.mu.Unlock()

	return append([]notify.Message(nil), w.sent...)
}

// adminResetOutcome is the route's answer.
type adminResetOutcome struct {
	err        error
	status     int
	header     http.Header
	body       string
	handlerRan bool
}

// post sends method to path with body (none when empty) as the world's
// caller.
func (w *adminResetWorld) post(t *testing.T, method, path, body string) adminResetOutcome {
	t.Helper()

	if body == "" {
		return w.answer(t, adminRequest(w.reqCtx, method, path))
	}

	return w.postReader(t, method, path, strings.NewReader(body))
}

// postReader sends method to path with body as the request's body, as the
// world's caller.
func (w *adminResetWorld) postReader(t *testing.T, method, path string, body io.Reader) adminResetOutcome {
	t.Helper()

	req := httptest.NewRequestWithContext(w.reqCtx, method, path, body)
	req.RemoteAddr = "203.0.113.7:51000"
	req.Header.Set(httpsec.DefaultCSRFTokenHeader, adminCSRFToken)
	req.Header.Set("Content-Type", "application/json")

	return w.answer(t, req)
}

// answer serves req through the chain and reports the route's answer.
func (w *adminResetWorld) answer(t *testing.T, req *http.Request) adminResetOutcome {
	t.Helper()

	out := serveContext(w.reqCtx, t, w.chain, req)

	status := out.rec.Code
	if out.err != nil {
		status = httpsec.StatusForError(out.err)
	}

	return adminResetOutcome{
		err: out.err, status: status, header: out.rec.Header(), body: out.rec.Body.String(), handlerRan: out.handlerRan,
	}
}

// firstByteThenFail is a body that yields one byte and fails, and counts, any
// further Read: a route that reads past the first byte is told so.
type firstByteThenFail struct {
	mu    sync.Mutex
	reads int
}

func (b *firstByteThenFail) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.reads++
	if b.reads > 1 {
		return 0, errors.New("read past the first byte")
	}

	if len(p) == 0 {
		return 0, nil
	}

	p[0] = '{'

	return 1, nil
}

// count is the number of Read calls made on the body.
func (b *firstByteThenFail) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.reads
}

// adminResetDoc is the 202 body.
type adminResetDoc struct {
	Queued    string    `json:"queued"`
	ExpiresAt time.Time `json:"expires_at"`
}

// assertQueued asserts a 202 naming kind and expiring at expires, with no link,
// no token and no address in the answer, and one message sent to ada.
func assertQueued(t *testing.T, w *adminResetWorld, out adminResetOutcome, kind string, expires time.Time) {
	t.Helper()

	require.NoError(t, out.err)
	require.Equal(t, http.StatusAccepted, out.status, "body: %s", out.body)
	assert.Equal(t, "application/json", out.header.Get("Content-Type"))
	assert.Equal(t, "no-store", out.header.Get("Cache-Control"))
	assert.Empty(t, out.header.Get("ETag"), "no versioned record was written")

	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(out.body), &raw))
	assert.ElementsMatch(t, []string{"queued", "expires_at"}, keysOf(raw), "the body names what was queued and when it expires, nothing else")

	var doc adminResetDoc
	require.NoError(t, json.Unmarshal([]byte(out.body), &doc))
	assert.Equal(t, kind, doc.Queued)
	assert.True(t, expires.Equal(doc.ExpiresAt), "expires_at %s, want %s", doc.ExpiresAt, expires)
	assert.Contains(t, out.body, expires.UTC().Format(time.RFC3339), "expires_at is RFC 3339 in UTC")

	for _, leak := range []string{resetOrigin, "token", adminResetEmail, "http"} {
		assert.NotContains(t, out.body, leak, "the answer carries no link and no address")
	}

	msgs := w.messages()
	require.Len(t, msgs, 1, "one message queued")
	assert.Equal(t, adminResetEmail, msgs[0].To)
}

// assertNothingSent asserts no message reached the sender.
func assertNothingSent(t *testing.T, w *adminResetWorld) {
	t.Helper()

	assert.Empty(t, w.messages(), "nothing was sent")
}

// assertNoBodyLeak asserts the refusal's answer names neither the address nor
// a dependency's words.
func assertNoBodyLeak(t *testing.T, out adminResetOutcome) {
	t.Helper()

	for _, leak := range []string{adminResetEmail, "db.internal", "token"} {
		assert.NotContains(t, out.body, leak)
	}
}

// unavailableRecords is every record of a trigger that could not be queued.
func (w *adminResetWorld) unavailableRecords() []slog.Record {
	var out []slog.Record

	for _, r := range w.logs.records() {
		if strings.Contains(r.Message, "password reset could not be queued") {
			out = append(out, r)
		}
	}

	return out
}

// tokenOf is the token the link of m carries in its fragment.
func tokenOf(t *testing.T, m notify.Message) string {
	t.Helper()

	link := linkPattern.FindString(m.TextBody)
	require.NotEmpty(t, link, "the message carries no link")

	u, err := url.Parse(link)
	require.NoError(t, err)

	values, err := url.ParseQuery(u.Fragment)
	require.NoError(t, err)

	tok := values.Get("token")
	require.NotEmpty(t, tok, "the link carries no token")

	return tok
}

// failingInserts is a token store whose every insert fails with err, as a
// consumer's store may fail with an error of its own making.
type failingInserts struct {
	*onetime.MemoryStore

	err error
}

func (s failingInserts) Insert(context.Context, onetime.Token) error { return s.err }

func (s failingInserts) InsertWithin(context.Context, onetime.Token, time.Time, int) (bool, error) {
	return false, s.err
}

// chargerAnswering is a trigger budget whose every charge answers exceeded and
// err.
func chargerAnswering(t *testing.T, exceeded bool, err error) ratelimit.Charger {
	t.Helper()

	c := httpsec.NewMockCharger(gomock.NewController(t))
	c.EXPECT().Charge(gomock.Any(), gomock.Any()).AnyTimes().Return(ratelimit.Receipt{}, exceeded, err)

	return c
}

// TestAdminPasswordReset pins the reset trigger route: who may call it, the
// steps after the administration checks (the target check, then the
// trigger), the 202 answer, and every refusal with its status.
func TestAdminPasswordReset(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		setup  adminResetSetup
		method string
		path   string
		body   string
		// reader, when set, is the request body instead of body.
		reader  io.Reader
		arrange func(t *testing.T, w *adminResetWorld)
		assert  func(t *testing.T, w *adminResetWorld, out adminResetOutcome)
	}

	// allowed lets the target check pass for ada.
	allowed := func(w *adminResetWorld) {
		w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)
	}

	// queuesTo arranges a target check that passes, a loader answering d and a
	// sender answering err.
	queuesTo := func(d func(now time.Time) *identity.Details, err error) func(t *testing.T, w *adminResetWorld) {
		return func(_ *testing.T, w *adminResetWorld) {
			allowed(w)
			w.loads(d(w.clk.Now()), nil)
			w.sends(err)
		}
	}

	ada := func(now time.Time) *identity.Details { return adminAdaDetails(now, false) }

	// refusedFor asserts a 409 naming reason, nothing sent and no address.
	refusedFor := func(reason string) func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
		return func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
			t.Helper()

			require.ErrorIs(t, out.err, passwordreset.ErrTriggerNotAllowed)
			assert.Equal(t, http.StatusConflict, out.status)

			var refusal *passwordreset.TriggerRefusal
			require.ErrorAs(t, out.err, &refusal)
			assert.Equal(t, reason, refusal.Reason)

			assertNothingSent(t, w)
			assertNoBodyLeak(t, out)
		}
	}

	// escalated asserts a 403 by rule, with nothing loaded or sent.
	escalated := func(rule admin.EscalationRule) func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
		return func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
			t.Helper()

			var esc admin.EscalationError
			require.ErrorAs(t, out.err, &esc)
			assert.Equal(t, rule, esc.Rule)
			assert.Equal(t, http.StatusForbidden, out.status)
			assertNothingSent(t, w)
		}
	}

	// outage asserts a 500 behind fixed text, whatever the dependency's error
	// wraps: no Retry-After, no trigger event, nothing sent and no leak.
	outage := func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
		t.Helper()

		require.Error(t, out.err)
		assert.Equal(t, http.StatusInternalServerError, out.status)
		assert.Empty(t, out.header.Get("Retry-After"))
		assert.Empty(t, w.events.named(event.AdminPasswordResetTriggered), "an outage reports no trigger event")
		assert.NotContains(t, out.err.Error(), adminResetEmail)
		assertNoBodyLeak(t, out)
		assertNothingSent(t, w)
	}

	// oneByte is the body of the one-byte bound case.
	oneByte := firstByteThenFail{}

	cases := []testCase{
		{
			name:    "a reset is queued for a user with a password and a verified email",
			arrange: queuesTo(ada, nil),
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				assertQueued(t, w, out, "reset", w.clk.Now().Add(30*time.Minute))

				// The link sent is a triggered reset's, redeemable under its
				// own purpose.
				tok := tokenOf(t, w.messages()[0])
				m, err := onetime.New(passwordreset.PurposeAdminReset, onetime.WithStore(w.tokens), onetime.WithClock(w.clk))
				require.NoError(t, err)

				_, err = m.Check(t.Context(), tok, "")
				assert.NoError(t, err, "the queued link is live")
			},
		},
		{
			name: "an invitation is queued for a user with no password",
			arrange: queuesTo(func(now time.Time) *identity.Details {
				return adminAdaDetails(now, true)
			}, nil),
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				assertQueued(t, w, out, "invitation", w.clk.Now().Add(72*time.Hour))
			},
		},
		{
			name:  "not opted in, the request reaches the consumer's handler",
			setup: adminResetSetup{noRoute: true},
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.NoError(t, out.err)
				assert.True(t, out.handlerRan, "no administration operation answered")
				assertNothingSent(t, w)
			},
		},
		{
			name: "a caller whose active role is not super is refused before anything is read",
			setup: adminResetSetup{principal: func() *identity.Principal {
				ops := &identity.AssignedRole{ID: "g-ops", Name: "ops", Primary: true}

				return &identity.Principal{ID: "u-ops", Username: "ops@example.com", Roles: []*identity.AssignedRole{ops}, ActiveRole: ops}
			}()},
			assert: escalated(admin.RuleSuperActor),
		},
		{
			name: "own account",
			arrange: func(_ *testing.T, w *adminResetWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(admin.EscalationError{Rule: admin.RuleSelf})
			},
			assert: escalated(admin.RuleSelf),
		},
		{
			name: "a caller demoted since the HTTP check",
			arrange: func(_ *testing.T, w *adminResetWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(admin.EscalationError{Rule: admin.RuleSuperActor})
			},
			assert: escalated(admin.RuleSuperActor),
		},
		{
			name: "an unknown user",
			arrange: func(_ *testing.T, w *adminResetWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(admin.ErrNotFound)
			},
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, admin.ErrNotFound)
				assert.Equal(t, http.StatusNotFound, out.status)
				assertNothingSent(t, w)
			},
		},
		{
			name: "a user deleted between the target check and the trigger",
			arrange: func(_ *testing.T, w *adminResetWorld) {
				allowed(w)
				w.loads(nil, nil)
			},
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, admin.ErrNotFound)
				assert.Equal(t, http.StatusNotFound, out.status)
				assertNothingSent(t, w)
			},
		},
		{
			name: "an inactive user",
			arrange: queuesTo(func(now time.Time) *identity.Details {
				d := adminAdaDetails(now, false)
				d.Active = false

				return d
			}, nil),
			assert: refusedFor(passwordreset.ReasonInactive),
		},
		{
			name: "an email changed an hour ago",
			arrange: queuesTo(func(now time.Time) *identity.Details {
				d := adminAdaDetails(now, false)
				d.EmailChangedAt = now.Add(-time.Hour)

				return d
			}, nil),
			assert: refusedFor(passwordreset.ReasonEmailRecentlyChanged),
		},
		{
			name: "no verified email",
			arrange: queuesTo(func(now time.Time) *identity.Details {
				d := adminAdaDetails(now, false)
				d.EmailVerifiedAt = time.Time{}

				return d
			}, nil),
			assert: refusedFor(passwordreset.ReasonNoVerifiedEmail),
		},
		{
			name: "a consumer check refuses",
			setup: adminResetSetup{resets: func(*testing.T, *adminResetWorld) []passwordreset.Option {
				return []passwordreset.Option{passwordreset.WithChecks(func(context.Context, *identity.Details) error {
					return errors.New("held by the consumer")
				})}
			}},
			arrange: queuesTo(ada, nil),
			assert:  refusedFor(passwordreset.ReasonRefusedByCheck),
		},
		{
			name: "a spent budget answers 429 with Retry-After in whole seconds, rounded up",
			setup: adminResetSetup{resets: func(t *testing.T, _ *adminResetWorld) []passwordreset.Option {
				return []passwordreset.Option{
					passwordreset.WithTriggerTargetLimit(chargerAnswering(t, true, nil), 90*time.Minute+500*time.Millisecond),
				}
			}},
			arrange: queuesTo(ada, nil),
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, passwordreset.ErrTriggerLimited)
				assert.Equal(t, http.StatusTooManyRequests, out.status)
				assert.Equal(t, "5401", out.header.Get("Retry-After"))
				assertNothingSent(t, w)
			},
		},
		{
			name:    "a full queue answers 503 and the issued link is refused afterwards",
			arrange: queuesTo(ada, notify.ErrQueueFull),
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, passwordreset.ErrTriggerUnavailable)
				assert.Equal(t, http.StatusServiceUnavailable, out.status)
				assertNoBodyLeak(t, out)

				msgs := w.messages()
				require.Len(t, msgs, 1, "the message was offered to the sender")

				m, err := onetime.New(passwordreset.PurposeAdminReset, onetime.WithStore(w.tokens), onetime.WithClock(w.clk))
				require.NoError(t, err)

				_, err = m.Check(t.Context(), tokenOf(t, msgs[0]), "")
				assert.Error(t, err, "the link that was never queued is refused at redemption")

				records := w.unavailableRecords()
				require.Len(t, records, 1, "the outage is logged once")
				assert.Equal(t, slog.LevelError, records[0].Level)

				records[0].Attrs(func(a slog.Attr) bool {
					assert.NotContains(t, a.Value.String(), adminResetEmail, "the record names no address")

					return true
				})
			},
		},
		{
			name: "a caller who hangs up during the trigger is answered 503 and not logged as an outage",
			setup: adminResetSetup{resets: func(t *testing.T, w *adminResetWorld) []passwordreset.Option {
				c := httpsec.NewMockCharger(gomock.NewController(t))
				c.EXPECT().Charge(gomock.Any(), gomock.Any()).
					DoAndReturn(func(ctx context.Context, _ string) (ratelimit.Receipt, bool, error) {
						w.hangUp()

						return ratelimit.Receipt{}, true, ctx.Err()
					})

				return []passwordreset.Option{passwordreset.WithTriggerActorLimit(c, time.Hour)}
			}},
			arrange: queuesTo(ada, nil),
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, passwordreset.ErrTriggerUnavailable)
				assert.Equal(t, http.StatusServiceUnavailable, out.status)
				assert.Empty(t, w.unavailableRecords(), "a hang-up is no outage")
				assertNothingSent(t, w)
			},
		},
		{
			name: "a budget that cannot decide answers 503 even when its error wraps a refusal of another status",
			setup: adminResetSetup{resets: func(t *testing.T, _ *adminResetWorld) []passwordreset.Option {
				return []passwordreset.Option{
					passwordreset.WithTriggerTargetLimit(chargerAnswering(t, true, errAdminResetHostile), time.Hour),
				}
			}},
			arrange: queuesTo(ada, nil),
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, passwordreset.ErrTriggerUnavailable)
				assert.Equal(t, http.StatusServiceUnavailable, out.status)
				assert.NotContains(t, out.err.Error(), adminResetEmail)
				assertNoBodyLeak(t, out)
				assertNothingSent(t, w)
			},
		},
		{
			name: "a sender error embedding a refusal and a 401 still answers 503",
			arrange: queuesTo(ada, errors.Join(
				&passwordreset.TriggerRefusal{Reason: passwordreset.ReasonInactive},
				authenticate.ErrAuthenticationFailed,
			)),
			assert: func(t *testing.T, _ *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, passwordreset.ErrTriggerUnavailable)
				assert.NotErrorIs(t, out.err, authenticate.ErrAuthenticationFailed)
				assert.NotErrorIs(t, out.err, passwordreset.ErrTriggerNotAllowed)
				assert.Equal(t, http.StatusServiceUnavailable, out.status)
				assert.Empty(t, out.header.Get("Retry-After"))
				assertNoBodyLeak(t, out)
			},
		},
		{
			name: "a sender error embedding a spent budget still answers 503, with no Retry-After",
			arrange: queuesTo(ada, errors.Join(
				&passwordreset.TriggerLimited{RetryAfter: 24 * time.Hour},
				errAdminResetHostile,
			)),
			assert: func(t *testing.T, _ *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, passwordreset.ErrTriggerUnavailable)
				assert.NotErrorIs(t, out.err, passwordreset.ErrTriggerLimited)
				assert.Equal(t, http.StatusServiceUnavailable, out.status)
				assert.Empty(t, out.header.Get("Retry-After"))
				assertNoBodyLeak(t, out)
			},
		},
		{
			name: "a charger error embedding a refusal and a spent budget still answers 503",
			setup: adminResetSetup{resets: func(t *testing.T, _ *adminResetWorld) []passwordreset.Option {
				hostile := errors.Join(
					&passwordreset.TriggerRefusal{Reason: passwordreset.ReasonInactive},
					&passwordreset.TriggerLimited{RetryAfter: 24 * time.Hour},
					authenticate.ErrAuthenticationFailed,
				)

				return []passwordreset.Option{
					passwordreset.WithTriggerTargetLimit(chargerAnswering(t, true, hostile), time.Hour),
				}
			}},
			arrange: queuesTo(ada, nil),
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, passwordreset.ErrTriggerUnavailable)
				assert.Equal(t, http.StatusServiceUnavailable, out.status)
				assert.Empty(t, out.header.Get("Retry-After"))
				assertNothingSent(t, w)
			},
		},
		{
			name: "a loader failure is an outage, 500, whatever it wraps",
			arrange: func(_ *testing.T, w *adminResetWorld) {
				allowed(w)
				w.loads(nil, errAdminResetHostile)
			},
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.Error(t, out.err)
				assert.Equal(t, http.StatusInternalServerError, out.status)
				assert.NotContains(t, out.err.Error(), adminResetEmail)
				assertNoBodyLeak(t, out)
				assertNothingSent(t, w)
			},
		},
		{
			name: "a loader failure wrapping no actor is an outage, 500, not 401",
			arrange: func(_ *testing.T, w *adminResetWorld) {
				allowed(w)
				w.loads(nil, fmt.Errorf("lookup failed: %w", admin.ErrNoActor))
			},
			assert: outage,
		},
		{
			name: "a loader failure wrapping a trigger refusal is an outage, 500, not 409",
			arrange: func(_ *testing.T, w *adminResetWorld) {
				allowed(w)
				w.loads(nil, fmt.Errorf("lookup failed: %w",
					&passwordreset.TriggerRefusal{Reason: passwordreset.ReasonInactive}))
			},
			assert: outage,
		},
		{
			name: "a loader failure that is a bare trigger refusal is an outage, 500, not 409",
			arrange: func(_ *testing.T, w *adminResetWorld) {
				allowed(w)
				w.loads(nil, &passwordreset.TriggerRefusal{Reason: passwordreset.ReasonNoVerifiedEmail})
			},
			assert: outage,
		},
		{
			name: "a loader failure wrapping a spent budget is an outage, 500, not 429",
			arrange: func(_ *testing.T, w *adminResetWorld) {
				allowed(w)
				w.loads(nil, fmt.Errorf("lookup failed: %w", &passwordreset.TriggerLimited{RetryAfter: time.Hour}))
			},
			assert: outage,
		},
		{
			name: "a loader failure wrapping an unavailable trigger is an outage, 500, not 503",
			arrange: func(_ *testing.T, w *adminResetWorld) {
				allowed(w)
				w.loads(nil, fmt.Errorf("lookup failed: %w", passwordreset.ErrTriggerUnavailable))
			},
			assert: outage,
		},
		{
			name: "a loader answering a wrapped not-found, as its contract allows, is 404",
			arrange: func(_ *testing.T, w *adminResetWorld) {
				allowed(w)
				w.loads(nil, fmt.Errorf("no row: %w", identity.ErrUserNotFound))
			},
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, admin.ErrNotFound)
				assert.Equal(t, http.StatusNotFound, out.status)
				assert.Empty(t, w.events.named(event.AdminPasswordResetTriggered))
				assertNothingSent(t, w)
			},
		},
		{
			name: "a token-store failure wrapping a trigger refusal is an outage, 500, not 409",
			setup: adminResetSetup{tokens: func(store *onetime.MemoryStore) onetime.Store {
				return failingInserts{MemoryStore: store, err: fmt.Errorf("insert failed: %w",
					&passwordreset.TriggerRefusal{Reason: passwordreset.ReasonInactive})}
			}},
			arrange: queuesTo(ada, nil),
			assert:  outage,
		},
		{
			name: "a token-store failure wrapping not-found is an outage, 500, not 404",
			setup: adminResetSetup{tokens: func(store *onetime.MemoryStore) onetime.Store {
				return failingInserts{MemoryStore: store, err: fmt.Errorf("insert failed: %w", identity.ErrUserNotFound)}
			}},
			arrange: queuesTo(ada, nil),
			assert:  outage,
		},
		{
			name: "a non-empty body is 422, before the target is checked",
			body: `{"email":"other@example.com"}`,
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, httpsec.ErrAdminFieldRefused)
				assert.Equal(t, http.StatusUnprocessableEntity, out.status)
				assertNothingSent(t, w)
			},
		},
		{
			name: "an empty JSON object is a body too",
			body: `{}`,
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				assert.Equal(t, http.StatusUnprocessableEntity, out.status)
				assertNothingSent(t, w)
			},
		},
		{
			name:   "a body is refused after its first byte, without a second Read",
			reader: &oneByte,
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, httpsec.ErrAdminFieldRefused)
				assert.Equal(t, http.StatusUnprocessableEntity, out.status)
				assert.Equal(t, 1, oneByte.count(), "the route reads one byte and no more")
				assertNothingSent(t, w)
			},
		},
		{
			name:  "no caller is 401",
			setup: adminResetSetup{anonymous: true},
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				assert.Equal(t, http.StatusUnauthorized, out.status)
				assertNothingSent(t, w)
			},
		},
		{
			name:  "a sign-in older than the recency window",
			setup: adminResetSetup{signedIn: time.Hour},
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				require.ErrorIs(t, out.err, httpsec.ErrReauthenticationRequired)
				assert.Equal(t, http.StatusForbidden, out.status)
				assertNothingSent(t, w)
			},
		},
		{
			name:   "another method is 405 naming POST",
			method: http.MethodGet,
			assert: func(t *testing.T, w *adminResetWorld, out adminResetOutcome) {
				t.Helper()

				assert.Equal(t, http.StatusMethodNotAllowed, out.status)
				assert.Equal(t, http.MethodPost, out.header.Get("Allow"))
				assertNothingSent(t, w)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newAdminResetWorld(t, tc.setup)
			if tc.arrange != nil {
				tc.arrange(t, w)
			}

			method := tc.method
			if method == "" {
				method = http.MethodPost
			}

			path := tc.path
			if path == "" {
				path = adminResetPath
			}

			if tc.reader != nil {
				tc.assert(t, w, w.postReader(t, method, path, tc.reader))

				return
			}

			tc.assert(t, w, w.post(t, method, path, tc.body))
		})
	}
}

// TestAdminPasswordResetEvent pins the event the trigger route reports: one
// AdminPasswordResetTriggered naming the administrator, the user's
// identifier and what was queued, or the refusal's cause, and never the
// address. A refusal of who may administer reports AdminAccessDenied instead.
func TestAdminPasswordResetEvent(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		setup   adminResetSetup
		arrange func(w *adminResetWorld)
		assert  func(t *testing.T, w *adminResetWorld)
	}

	// arrange passes the target check, loads d, and sends with err.
	arrange := func(d func(now time.Time) *identity.Details, err error) func(w *adminResetWorld) {
		return func(w *adminResetWorld) {
			w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)
			w.loads(d(w.clk.Now()), nil)
			w.sends(err)
		}
	}

	ada := func(now time.Time) *identity.Details { return adminAdaDetails(now, false) }

	// one asserts exactly one trigger event, with outcome, factor and cause,
	// naming the caller and ada and carrying no address.
	one := func(outcome, factorWord, cause string) func(t *testing.T, w *adminResetWorld) {
		return func(t *testing.T, w *adminResetWorld) {
			t.Helper()

			got := w.events.named(event.AdminPasswordResetTriggered)
			require.Len(t, got, 1, "one trigger event")

			e := got[0]
			assert.Equal(t, outcome, e.Outcome)
			assert.Equal(t, factorWord, string(e.Factor))
			assert.Equal(t, cause, e.Cause)
			assert.Equal(t, string(adminSelf), e.Actor)
			assert.Equal(t, string(adminAda), e.Target)
			assert.Empty(t, e.Changed)
			assert.NotContains(t, fmt.Sprintf("%+v", e), adminResetEmail, "the event never carries the address")
			assert.Empty(t, w.events.named(event.AdminAccessDenied))
		}
	}

	refused := func(cause string) func(t *testing.T, w *adminResetWorld) {
		return one(event.OutcomeFailure, "", cause)
	}

	withDetails := func(change func(d *identity.Details, now time.Time)) func(now time.Time) *identity.Details {
		return func(now time.Time) *identity.Details {
			d := adminAdaDetails(now, false)
			change(d, now)

			return d
		}
	}

	cases := []testCase{
		{name: "reset queued", arrange: arrange(ada, nil), assert: one(event.OutcomeSuccess, "reset", "")},
		{
			name:    "invitation queued",
			arrange: arrange(func(now time.Time) *identity.Details { return adminAdaDetails(now, true) }, nil),
			assert:  one(event.OutcomeSuccess, "invitation", ""),
		},
		{
			name:    "refused, inactive",
			arrange: arrange(withDetails(func(d *identity.Details, _ time.Time) { d.Active = false }), nil),
			assert:  refused(passwordreset.ReasonInactive),
		},
		{
			name: "refused, email recently changed",
			arrange: arrange(withDetails(func(d *identity.Details, now time.Time) {
				d.EmailChangedAt = now.Add(-time.Hour)
			}), nil),
			assert: refused(passwordreset.ReasonEmailRecentlyChanged),
		},
		{
			name:    "refused, no verified email",
			arrange: arrange(withDetails(func(d *identity.Details, _ time.Time) { d.EmailVerifiedAt = time.Time{} }), nil),
			assert:  refused(passwordreset.ReasonNoVerifiedEmail),
		},
		{
			name: "refused by a consumer check",
			setup: adminResetSetup{resets: func(*testing.T, *adminResetWorld) []passwordreset.Option {
				return []passwordreset.Option{passwordreset.WithChecks(func(context.Context, *identity.Details) error {
					return errors.New("held")
				})}
			}},
			arrange: arrange(ada, nil),
			assert:  refused(passwordreset.ReasonRefusedByCheck),
		},
		{
			name: "refused, budget spent",
			setup: adminResetSetup{resets: func(t *testing.T, _ *adminResetWorld) []passwordreset.Option {
				return []passwordreset.Option{passwordreset.WithTriggerActorLimit(chargerAnswering(t, true, nil), time.Hour)}
			}},
			arrange: arrange(ada, nil),
			assert:  refused("limited"),
		},
		{
			name:    "refused, queue full",
			arrange: arrange(ada, notify.ErrQueueFull),
			assert:  refused("unavailable"),
		},
		{
			name: "own account reports an access denial, not a trigger",
			arrange: func(w *adminResetWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(admin.EscalationError{Rule: admin.RuleSelf})
			},
			assert: func(t *testing.T, w *adminResetWorld) {
				t.Helper()

				assert.Empty(t, w.events.named(event.AdminPasswordResetTriggered))

				denied := w.events.named(event.AdminAccessDenied)
				require.Len(t, denied, 1)
				assert.Equal(t, string(admin.RuleSelf), denied[0].Cause)
				assert.Equal(t, httpsec.OperationAdminUsersPasswordReset, denied[0].Operation)
				assert.Equal(t, string(adminAda), denied[0].Target)
			},
		},
		{
			name: "an unknown user reports nothing",
			arrange: func(w *adminResetWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(admin.ErrNotFound)
			},
			assert: func(t *testing.T, w *adminResetWorld) {
				t.Helper()

				assert.Empty(t, w.events.named(event.AdminPasswordResetTriggered))
				assert.Empty(t, w.events.named(event.AdminAccessDenied))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newAdminResetWorld(t, tc.setup)
			tc.arrange(w)

			w.post(t, http.MethodPost, adminResetPath, "")
			tc.assert(t, w)
		})
	}
}

// adminTriggerResets is a reset manager a construction test hands to
// WithAdminPasswordReset: strict doubles nobody calls, and grants decided
// (WithoutGrantRevocation) or left undecided.
func adminTriggerResets(t *testing.T, grantsDecided bool) *passwordreset.Resets {
	t.Helper()

	ctrl := gomock.NewController(t)

	policy, err := password.NewPolicy()
	require.NoError(t, err)

	opts := []passwordreset.Option{passwordreset.WithLogger(slog.New(slog.DiscardHandler))}
	if grantsDecided {
		opts = append(opts, passwordreset.WithoutGrantRevocation())
	}

	resets, err := passwordreset.New(passwordreset.Deps{
		Users:      NewMockPasswordResetUsers(ctrl),
		Policy:     policy,
		Tokens:     must.Must(onetime.NewMemoryStore()),
		Sender:     nonBlockingSender{NewMockSender(ctrl)},
		LinkOrigin: resetOrigin,
		Sessions:   NewMockSessionEnder(ctrl),
	}, opts...)
	require.NoError(t, err)

	return resets
}
