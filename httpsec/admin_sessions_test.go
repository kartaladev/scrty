package httpsec_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/eventsink"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
)

// The administration session view's tests run the real handler over a real
// session manager on the world's clock, whose store is a memory store that a
// row may make answer a listing of its own (a stored sign-in the manager's
// creation would have cleaned, or an outage), and over a user service whose
// target checker is a strict double: a check nobody expected fails the row.

// The families of ada's two crafted sign-ins: the laptop, used last, and the
// phone.
var (
	adminAdaLaptop = id.MustParse("0190f0a0-0000-7000-8000-000000000001")
	adminAdaPhone  = id.MustParse("0190f0a0-0000-7000-8000-000000000002")
)

// adminSessionsListPath is ada's sign-ins on the view.
const adminSessionsListPath = "/admin/users/u-ada/sessions"

// adminSessionsStore is a memory store whose listing a row may replace, and
// which counts the listings asked of it.
type adminSessionsStore struct {
	session.Store

	list   func(ctx context.Context, user identity.UserID) ([]*session.Session, error)
	listed atomic.Int32
}

func (s *adminSessionsStore) ListByUser(ctx context.Context, user identity.UserID, now time.Time) ([]*session.Session, error) {
	s.listed.Add(1)

	if s.list != nil {
		return s.list(ctx, user)
	}

	return s.Store.ListByUser(ctx, user, now)
}

// adminSessionsWorld is a cookie chain serving the administration endpoints
// with the session view on, over a real session manager.
type adminSessionsWorld struct {
	chain    *httpsec.Chain
	clk      *clockwork.FakeClock
	sessions *session.Sessions
	store    *adminSessionsStore
	checker  *MockAdminTargetChecker
	events   *eventRecorder
	logs     *capturingHandler
}

// adminSessionsSetup is what a session-view world is built with: the caller
// (the super administrator when nil), a listing the store answers instead of
// its own, and the endpoints' options after the view's.
type adminSessionsSetup struct {
	principal *identity.Principal
	list      func(ctx context.Context, user identity.UserID) ([]*session.Session, error)
	admin     []httpsec.AdminOption
}

func newAdminSessionsWorld(t *testing.T, setup adminSessionsSetup) *adminSessionsWorld {
	t.Helper()

	ctrl := gomock.NewController(t)
	clk := clockwork.NewFakeClockAt(adminSignedIn)

	w := &adminSessionsWorld{
		clk:     clk,
		store:   &adminSessionsStore{Store: must.Must(session.NewMemoryStore(session.WithMemoryStoreClock(clk))), list: setup.list},
		checker: NewMockAdminTargetChecker(ctrl),
		events:  &eventRecorder{},
		logs:    &capturingHandler{},
	}

	var err error

	w.sessions, err = session.New(session.WithClock(clk), session.WithStore(w.store))
	require.NoError(t, err)

	users, err := admin.NewUsers(adminUserStore{
		UserStore:     NewMockAdminUserStore(ctrl),
		GuardReporter: adminReporter(t, true),
		TargetChecker: w.checker,
		AuditInTx:     NewMockAdminAuditInTx(ctrl),
	}, admin.WithSessionRevocation(w.sessions))
	require.NoError(t, err)

	deps := adminDeps(t)
	deps.Users = users

	principal := setup.principal
	if principal == nil {
		principal = adminSuperPrincipal()
	}

	opts := append([]httpsec.AdminOption{httpsec.WithAdminSessionView(w.sessions)}, setup.admin...)

	chainOpts := []httpsec.Option{
		httpsec.WithClock(clk),
		httpsec.WithLogger(slog.New(w.logs)),
		httpsec.EnableSecurityEvents(w.events.sink),
		httpsec.RegisterInterceptor(adminSessionCarrier{s: adminSessionOf(principal, clk.Now()), principal: principal},
			httpsec.OrderBearerToken),
	}
	chainOpts = append(chainOpts, adminCookieChain()...)
	chainOpts = append(chainOpts, httpsec.EnableAdminEndpoints(deps, opts...))

	w.chain, err = httpsec.New(chainOpts...)
	require.NoError(t, err)

	return w
}

// signIn stores a sign-in of user through the manager, which records no
// client metadata (no WithSessionMetadata).
func (w *adminSessionsWorld) signIn(t *testing.T, user identity.UserID) *session.Session {
	t.Helper()

	s, err := w.sessions.Create(t.Context(), user, session.WithFirstFactor(factor.Password))
	require.NoError(t, err)

	return s
}

// send runs method on path through the world's chain, on ctx.
func (w *adminSessionsWorld) send(ctx context.Context, t *testing.T, method, path string) adminUsersOutcome {
	t.Helper()

	out := serveContext(ctx, t, w.chain, adminRequest(ctx, method, path))

	status := out.rec.Code
	if out.err != nil {
		status = httpsec.StatusForError(out.err) //nolint:contextcheck // the status table takes no context; ctx only carries the request
	}

	return adminUsersOutcome{err: out.err, status: status, header: out.rec.Header(), body: out.rec.Body.Bytes()}
}

// adminDeepError wraps err in 999 layers, a chain whose walk goes past the
// budget the session view reads a listing's error with.
func adminDeepError(err error) error {
	for range 999 {
		err = fmt.Errorf("layer: %w", err)
	}

	return err
}

// adminSpentCharger is a list budget's charger that answers the administrator's
// budget is spent.
func adminSpentCharger(t *testing.T) ratelimit.Charger {
	t.Helper()

	c := httpsec.NewMockCharger(gomock.NewController(t))
	c.EXPECT().Charge(gomock.Any(), "u-admin").Return(ratelimit.Receipt{}, true, nil)

	return c
}

// adminChargerDown is a list budget's charger whose backend cannot answer.
func adminChargerDown(t *testing.T) ratelimit.Charger {
	t.Helper()

	return roleChargerDown(t)
}

// adminSessionsNonSuper is the administrator's identity holding only a role
// that is not super.
func adminSessionsNonSuper() *identity.Principal {
	roles := adminOpsRoles()

	return &identity.Principal{ID: "u-admin", Username: "root@example.com", Roles: roles, ActiveRole: roles[0]}
}

// adminStoredSignIn is a live session of ada's family f, last used used ago,
// carrying the client metadata given.
func adminStoredSignIn(f id.ID, used time.Duration, clientIP, userAgent string) *session.Session {
	return &session.Session{
		ID:                "s-" + f.String(),
		UserID:            adminAda,
		FamilyID:          f,
		CreatedAt:         adminSignedIn.Add(-48 * time.Hour),
		FamilyCreatedAt:   adminSignedIn.Add(-48 * time.Hour),
		LastAccessedAt:    adminSignedIn.Add(-used),
		AuthenticatedAt:   adminSignedIn.Add(-48 * time.Hour),
		IdleExpiresAt:     adminSignedIn.Add(time.Hour),
		AbsoluteExpiresAt: adminSignedIn.Add(24 * time.Hour),
		FirstFactor:       factor.Password,
		ClientIP:          clientIP,
		UserAgent:         userAgent,
	}
}

// adminListing is a store listing that answers sessions.
func adminListing(sessions ...*session.Session) func(context.Context, identity.UserID) ([]*session.Session, error) {
	return func(context.Context, identity.UserID) ([]*session.Session, error) { return sessions, nil }
}

// adminSessionDocs decodes the view's default document, as generic members,
// after asserting the answer is a JSON 200 never cached.
func adminSessionDocs(t *testing.T, out adminUsersOutcome) []map[string]any {
	t.Helper()

	require.NoError(t, out.err)
	require.Equal(t, http.StatusOK, out.status, "body: %s", out.body)
	assert.Equal(t, "application/json", out.header.Get("Content-Type"))
	assert.Equal(t, "no-store", out.header.Get("Cache-Control"))
	require.True(t, json.Valid(out.body), "the body is valid JSON: %q", out.body)

	var doc struct {
		Sessions []map[string]any `json:"sessions"`
	}
	require.NoError(t, json.Unmarshal(out.body, &doc))
	require.NotNil(t, doc.Sessions, "sessions is a list, never null: %s", out.body)

	return doc.Sessions
}

// adminSignInMembers are the members of one listed sign-in, exactly: never
// current, never a session identifier.
var adminSignInMembers = []string{"handle", "created_at", "last_used_at", "first_factor", "pending", "client_ip", "user_agent"}

// assertSignInMembers asserts doc carries exactly the view's members.
func assertSignInMembers(t *testing.T, doc map[string]any) {
	t.Helper()

	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}

	assert.ElementsMatch(t, adminSignInMembers, keys)
}

// TestAdminSessionViewDeclared pins the opt-in (D1): the view is listed by
// Chain.Endpoints only when the consumer gives WithAdminSessionView, under the
// administration prefix and base path, as a GET template that refuses other
// methods; a nil value or a misplaced companion option is refused at
// construction; and without the opt-in the path is the application's.
func TestAdminSessionViewDeclared(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		basePath string
		opts     func(t *testing.T) []httpsec.AdminOption
		assert   func(t *testing.T, c *httpsec.Chain, err error)
	}

	view := func(extra ...httpsec.AdminOption) func(t *testing.T) []httpsec.AdminOption {
		return func(t *testing.T) []httpsec.AdminOption {
			t.Helper()

			return append([]httpsec.AdminOption{httpsec.WithAdminSessionView(must.Must(session.New()))}, extra...)
		}
	}

	listedAt := func(path string) func(t *testing.T, c *httpsec.Chain, err error) {
		return func(t *testing.T, c *httpsec.Chain, err error) {
			t.Helper()

			require.NoError(t, err)

			e, ok := findEndpoint(c.Endpoints(), httpsec.OperationAdminSessionsList)
			require.True(t, ok, "the view is listed")
			assert.Equal(t, "scrty.admin.sessions.list", e.OperationID)
			assert.Equal(t, []string{http.MethodGet}, e.Methods)
			assert.Equal(t, path, e.Path)
			assert.Equal(t, httpsec.MatchTemplate, e.Match)
			assert.Equal(t, httpsec.OtherMethodsRefused, e.OtherMethods)
			assert.Equal(t, httpsec.RequiresSessionOrBearer, e.Requires)
			assert.Equal(t, "WithAdminPrefix", e.PlacedBy)
			assert.Empty(t, e.SharesPath, "one method on its path")
		}
	}

	refusedConfig := func(t *testing.T, _ *httpsec.Chain, err error) {
		t.Helper()

		require.ErrorIs(t, err, httpsec.ErrConfig)
	}

	allow := authorize.Requirement(func(context.Context) error { return nil })

	cases := []testCase{
		{name: "listed under the default prefix", opts: view(), assert: listedAt("/admin/users/{id}/sessions")},
		{
			name:     "listed under a consumer prefix and base path",
			basePath: "/auth",
			opts:     view(httpsec.WithAdminPrefix("/manage")),
			assert:   listedAt("/auth/manage/users/{id}/sessions"),
		},
		{
			name: "a nil session manager is refused",
			opts: func(*testing.T) []httpsec.AdminOption {
				return []httpsec.AdminOption{httpsec.WithAdminSessionView(nil)}
			},
			assert: refusedConfig,
		},
		{name: "a nil responder is refused", opts: view(httpsec.WithAdminSessionListResponder(nil)), assert: refusedConfig},
		{
			name: "a responder without the view is refused",
			opts: func(*testing.T) []httpsec.AdminOption {
				return []httpsec.AdminOption{httpsec.WithAdminSessionListResponder(func(*httpsec.Exchange, identity.UserID, []session.SignIn) error {
					return nil
				})}
			},
			assert: refusedConfig,
		},
		{
			name: "a requirement on the view without the view is refused",
			opts: func(*testing.T) []httpsec.AdminOption {
				return []httpsec.AdminOption{httpsec.WithAdminOperation(httpsec.OperationAdminSessionsList, allow)}
			},
			assert: func(t *testing.T, c *httpsec.Chain, err error) {
				t.Helper()

				refusedConfig(t, c, err)
				assert.ErrorContains(t, err, httpsec.OperationAdminSessionsList, "the refusal names the operation")
				assert.ErrorContains(t, err, "WithAdminSessionView", "the refusal names the option that serves it")
			},
		},
		{
			name: "a requirement on the view, given before the view, is accepted",
			opts: func(t *testing.T) []httpsec.AdminOption {
				return append([]httpsec.AdminOption{httpsec.WithAdminOperation(httpsec.OperationAdminSessionsList, allow)}, view()(t)...)
			},
			assert: listedAt("/admin/users/{id}/sessions"),
		},
		{
			name: "not opted in, the view is not listed and its path is the application's",
			opts: func(*testing.T) []httpsec.AdminOption { return nil },
			assert: func(t *testing.T, c *httpsec.Chain, err error) {
				t.Helper()

				require.NoError(t, err)

				_, listed := findEndpoint(c.Endpoints(), httpsec.OperationAdminSessionsList)
				assert.False(t, listed)

				out := serve(t, c, adminGet(t.Context(), adminSessionsListPath))
				require.NoError(t, out.err)
				assert.True(t, out.handlerRan, "the request reaches the consumer's handler")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opts := append(adminCookieChain(), httpsec.EnableAdminEndpoints(adminDeps(t), tc.opts(t)...))
			if tc.basePath != "" {
				opts = append(opts, httpsec.WithBasePath(tc.basePath))
			}

			c, err := httpsec.New(opts...)
			tc.assert(t, c, err)
		})
	}
}

// TestAdminSessionViewMethods pins OtherMethodsRefused on the view: a method
// other than GET answers 405 naming GET, never cached, before any check, so
// nothing is listed, no event is emitted and no sign-in ends. HEAD is refused
// as on every other administration GET route.
func TestAdminSessionViewMethods(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		method string
	}

	cases := []testCase{
		{name: "DELETE ends no sign-in", method: http.MethodDelete},
		{name: "HEAD is refused as on every other administration GET route", method: http.MethodHead},
		{name: "POST is refused", method: http.MethodPost},
		{name: "PUT is refused", method: http.MethodPut},
	}

	// Every row asserts the same: 405 naming GET, never cached, nothing
	// listed, no event, and ada's sign-ins all still live.
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newAdminSessionsWorld(t, adminSessionsSetup{})
			w.signIn(t, adminAda)
			w.signIn(t, adminAda)

			out := w.send(t.Context(), t, tc.method, adminSessionsListPath)

			require.NoError(t, out.err)
			assert.Equal(t, http.StatusMethodNotAllowed, out.status)
			assert.Equal(t, http.MethodGet, out.header.Get("Allow"))
			assert.Equal(t, "no-store", out.header.Get("Cache-Control"))
			assert.Empty(t, out.body)
			assert.Zero(t, w.store.listed.Load(), "nothing listed")
			assert.Empty(t, w.events.all(), "no event")

			left, err := w.sessions.ListSignIns(t.Context(), adminAda, nil)
			require.NoError(t, err)
			assert.Len(t, left, 2, "no sign-in ended")
		})
	}
}

// errAdminResponder is an error a consumer's responder returns that wraps
// a refusal the status table answers 401: the view still answers 500.
var errAdminResponder = fmt.Errorf("template broke: %w", httpsec.ErrAuthenticationRequired)

// TestAdminSessionViewResponse pins the view's answer (D2): the user's live
// sign-ins newest-used first, each with the self-service view's members less
// current, the metadata members present and empty when not collected, never
// null, valid JSON whatever a stored user agent holds, never cached; the
// listing's outage 503 and any other failure 500; and the consumer's
// responder, handed the user and the list, whose failure is 500 and logged.
func TestAdminSessionViewResponse(t *testing.T) {
	t.Parallel()

	type received struct {
		user  identity.UserID
		list  []session.SignIn
		calls int
	}

	type testCase struct {
		name string
		// list, when set, is what the store answers; otherwise ada signs in
		// twice through the manager, which records no metadata.
		list func(ctx context.Context, user identity.UserID) ([]*session.Session, error)
		// responder, when set, replaces the answer and records what it got.
		responder func(got *received) httpsec.AdminSessionListResponder
		// hangUpWith, when set, cancels the request's own context inside the
		// store's listing, which then fails with this error.
		hangUpWith error
		assert     func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome, got *received)
	}

	// The table has no ctx modifier: a modifier runs before the request and
	// cannot cancel it from inside the store's listing, which is the moment
	// these rows need, so hangUpWith does it.
	cases := []testCase{
		{
			name: "two sign-ins, newest-used first, with no current marker and no session identifier",
			list: adminListing(
				adminStoredSignIn(adminAdaPhone, 3*time.Hour, "198.51.100.9", "Phone/1.0"),
				adminStoredSignIn(adminAdaLaptop, time.Minute, "203.0.113.5", "Laptop/2.0"),
			),
			assert: func(t *testing.T, _ *adminSessionsWorld, out adminUsersOutcome, _ *received) {
				t.Helper()

				docs := adminSessionDocs(t, out)
				require.Len(t, docs, 2)

				for _, d := range docs {
					assertSignInMembers(t, d)
				}

				assert.Equal(t, adminAdaLaptop.String(), docs[0]["handle"], "the one used last comes first")
				assert.Equal(t, adminAdaPhone.String(), docs[1]["handle"])
				assert.Equal(t, "203.0.113.5", docs[0]["client_ip"])
				assert.Equal(t, "Laptop/2.0", docs[0]["user_agent"])
				assert.Equal(t, "password", docs[0]["first_factor"])
				assert.Nil(t, docs[0]["pending"])
				assert.Equal(t, adminSignedIn.Add(-time.Minute).Format(time.RFC3339Nano), docs[0]["last_used_at"])
				assert.NotContains(t, string(out.body), "s-"+adminAdaLaptop.String(), "no session identifier")
				assert.NotContains(t, string(out.body), "current")
			},
		},
		{
			name: "times stored in another zone are written in UTC, as every other administration route does",
			list: func(context.Context, identity.UserID) ([]*session.Session, error) {
				zone := time.FixedZone("WIB", 7*60*60)
				s := adminStoredSignIn(adminAdaLaptop, time.Minute, "203.0.113.5", "Laptop/2.0")
				s.FamilyCreatedAt = s.FamilyCreatedAt.In(zone)
				s.LastAccessedAt = s.LastAccessedAt.In(zone)

				return []*session.Session{s}, nil
			},
			assert: func(t *testing.T, _ *adminSessionsWorld, out adminUsersOutcome, _ *received) {
				t.Helper()

				docs := adminSessionDocs(t, out)
				require.Len(t, docs, 1)

				assert.Equal(t, adminSignedIn.Add(-48*time.Hour).UTC().Format(time.RFC3339Nano), docs[0]["created_at"])
				assert.Equal(t, adminSignedIn.Add(-time.Minute).UTC().Format(time.RFC3339Nano), docs[0]["last_used_at"])
				assert.NotContains(t, string(out.body), "+07:00")
			},
		},
		{
			name: "metadata not collected: the members are present and empty",
			assert: func(t *testing.T, _ *adminSessionsWorld, out adminUsersOutcome, _ *received) {
				t.Helper()

				docs := adminSessionDocs(t, out)
				require.Len(t, docs, 2)

				for _, d := range docs {
					assertSignInMembers(t, d)
					assert.Equal(t, "", d["client_ip"])
					assert.Equal(t, "", d["user_agent"])
				}
			},
		},
		{
			name: "no sign-ins: an empty list, never null",
			list: adminListing(),
			assert: func(t *testing.T, _ *adminSessionsWorld, out adminUsersOutcome, _ *received) {
				t.Helper()

				assert.Empty(t, adminSessionDocs(t, out))
				assert.JSONEq(t, `{"sessions":[]}`, string(out.body))
			},
		},
		{
			name: "a stored user agent with invalid UTF-8 and control characters is answered as valid JSON",
			list: adminListing(adminStoredSignIn(adminAdaLaptop, time.Minute, "203.0.113.5", "Bad\xff\xfeAgent\x00\x1b[31m ")),
			assert: func(t *testing.T, _ *adminSessionsWorld, out adminUsersOutcome, _ *received) {
				t.Helper()

				docs := adminSessionDocs(t, out)
				require.Len(t, docs, 1)

				ua, ok := docs[0]["user_agent"].(string)
				require.True(t, ok)
				assert.Contains(t, ua, "Agent")
				assert.NotContains(t, string(out.body), "\x00", "no raw control character in the body")
				assert.NotContains(t, string(out.body), "\x1b")
			},
		},
		{
			name: "the session store cannot list: 503",
			list: func(context.Context, identity.UserID) ([]*session.Session, error) {
				return nil, errors.New("dial tcp sessions.internal:5432: connection refused")
			},
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome, _ *received) {
				t.Helper()

				require.ErrorIs(t, out.err, session.ErrListUnavailable)
				assert.Equal(t, http.StatusServiceUnavailable, out.status)
				assert.Equal(t, "no-store", out.header.Get("Cache-Control"))
				assert.Empty(t, out.body)
				assert.NotContains(t, out.err.Error(), "sessions.internal", "the store's text is not carried")

				// The outage is logged once, by the error's type and the
				// operation, naming no handle, address, agent, user or text.
				var logged []slog.Record

				for _, r := range w.logs.records() {
					if r.Message == "httpsec: the administration session view could not list the user's sign-ins" {
						logged = append(logged, r)
					}
				}

				require.Len(t, logged, 1, "the outage is logged once")

				var text strings.Builder

				logged[0].Attrs(func(a slog.Attr) bool {
					text.WriteString(a.String())

					return true
				})

				assert.Contains(t, text.String(), httpsec.OperationAdminSessionsList)

				for _, secret := range []string{
					adminAdaLaptop.String(), adminAdaPhone.String(), "u-ada", "203.0.113.5", "Laptop/2.0", "sessions.internal", "connection refused",
				} {
					assert.NotContains(t, text.String(), secret)
				}
			},
		},
		{
			name: "the store's error wraps admin.ErrNotFound: still 503, and no event",
			list: func(context.Context, identity.UserID) ([]*session.Session, error) {
				return nil, fmt.Errorf("store: %w", admin.ErrNotFound)
			},
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome, _ *received) {
				t.Helper()

				require.ErrorIs(t, out.err, session.ErrListUnavailable)
				assert.Equal(t, http.StatusServiceUnavailable, out.status)
				assert.Equal(t, "no-store", out.header.Get("Cache-Control"))
				assert.Empty(t, w.events.all(), "no event")
			},
		},
		{
			name: "the store's error wraps admin.ErrEscalation: still 503, and no AdminAccessDenied",
			list: func(context.Context, identity.UserID) ([]*session.Session, error) {
				return nil, fmt.Errorf("store: %w", admin.ErrEscalation)
			},
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome, _ *received) {
				t.Helper()

				require.ErrorIs(t, out.err, session.ErrListUnavailable)
				assert.Equal(t, http.StatusServiceUnavailable, out.status)
				assert.Empty(t, w.events.named(event.AdminAccessDenied), "no AdminAccessDenied")
				assert.Empty(t, w.events.all(), "no event")
			},
		},
		{
			name: "a store error chain at the walk budget: still 503, outage logged once, no event",
			list: func(context.Context, identity.UserID) ([]*session.Session, error) {
				return nil, adminDeepError(errors.New("dial tcp sessions.internal:5432: connection refused"))
			},
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome, _ *received) {
				t.Helper()

				require.Error(t, out.err)
				assert.Equal(t, http.StatusServiceUnavailable, out.status)
				assert.Equal(t, "no-store", out.header.Get("Cache-Control"))
				assert.Empty(t, out.body)
				assert.Empty(t, w.events.all(), "no event")

				var outage, aborted int

				for _, r := range w.logs.records() {
					switch r.Message {
					case "httpsec: the administration session view could not list the user's sign-ins":
						outage++
					case "httpsec: error classification aborted":
						aborted++
					}
				}

				assert.Equal(t, 1, outage, "the outage is logged once")
				assert.Zero(t, aborted, "the status is read from the root, with no aborted classification")
			},
		},
		{
			name:       "a listing failure that is no outage, the caller hanging up: 500, not 503",
			hangUpWith: context.Canceled,
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome, _ *received) {
				t.Helper()

				require.Error(t, out.err)
				assert.NotErrorIs(t, out.err, session.ErrListUnavailable)
				assert.Equal(t, http.StatusInternalServerError, out.status)
				assert.Empty(t, out.body)

				for _, r := range w.logs.records() {
					assert.NotEqual(t, "httpsec: the administration session view could not list the user's sign-ins", r.Message,
						"a hang-up is no outage and writes no outage record")
				}
			},
		},
		{
			name:       "the store cancels the request then fails, past the walk budget: 503 and the outage record",
			hangUpWith: adminDeepError(errors.New("store down")),
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome, _ *received) {
				t.Helper()

				require.Error(t, out.err)
				assert.Equal(t, http.StatusServiceUnavailable, out.status)
				assert.Empty(t, out.body)

				var outage int

				for _, r := range w.logs.records() {
					if r.Message == "httpsec: the administration session view could not list the user's sign-ins" {
						outage++
					}
				}

				assert.Equal(t, 1, outage, "the outage is logged once")
			},
		},
		{
			name: "the consumer's responder receives ada's identifier and her sign-ins and answers",
			list: adminListing(
				adminStoredSignIn(adminAdaPhone, 3*time.Hour, "198.51.100.9", "Phone/1.0"),
				adminStoredSignIn(adminAdaLaptop, time.Minute, "203.0.113.5", "Laptop/2.0"),
			),
			responder: func(got *received) httpsec.AdminSessionListResponder {
				return func(ex *httpsec.Exchange, user identity.UserID, list []session.SignIn) error {
					got.user, got.list = user, list
					got.calls++

					ex.Writer.WriteHeader(http.StatusAccepted)

					return nil
				}
			},
			assert: func(t *testing.T, _ *adminSessionsWorld, out adminUsersOutcome, got *received) {
				t.Helper()

				require.NoError(t, out.err)
				assert.Equal(t, http.StatusAccepted, out.status)
				assert.Equal(t, 1, got.calls)
				assert.Equal(t, adminAda, got.user)

				handles := make([]id.ID, 0, len(got.list))
				for _, si := range got.list {
					handles = append(handles, si.Handle)
					assert.False(t, si.Current, "no sign-in is the administrator's own")
				}

				assert.ElementsMatch(t, []id.ID{adminAdaLaptop, adminAdaPhone}, handles)
				assert.Equal(t, "no-store", out.header.Get("Cache-Control"))
			},
		},
		{
			name: "the consumer's responder fails: 500 whatever its error wraps, and logged without the sign-ins",
			list: adminListing(adminStoredSignIn(adminAdaLaptop, time.Minute, "203.0.113.5", "Laptop/2.0")),
			responder: func(got *received) httpsec.AdminSessionListResponder {
				return func(*httpsec.Exchange, identity.UserID, []session.SignIn) error {
					got.calls++

					return errAdminResponder
				}
			},
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome, got *received) {
				t.Helper()

				assert.Equal(t, 1, got.calls)
				require.ErrorIs(t, out.err, errAdminResponder, "the consumer's error stays reachable")
				assert.Equal(t, http.StatusInternalServerError, out.status)

				var logged []slog.Record

				for _, r := range w.logs.records() {
					if r.Message == "httpsec: the administration session view's responder failed" {
						logged = append(logged, r)
					}
				}

				require.Len(t, logged, 1, "the failure is logged once")

				var text strings.Builder

				logged[0].Attrs(func(a slog.Attr) bool {
					text.WriteString(a.String())

					return true
				})

				for _, secret := range []string{adminAdaLaptop.String(), "203.0.113.5", "Laptop/2.0", "template broke"} {
					assert.NotContains(t, text.String(), secret)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			list := tc.list
			if tc.hangUpWith != nil {
				list = func(context.Context, identity.UserID) ([]*session.Session, error) {
					cancel()

					return nil, tc.hangUpWith
				}
			}

			got := &received{}

			var opts []httpsec.AdminOption
			if tc.responder != nil {
				opts = append(opts, httpsec.WithAdminSessionListResponder(tc.responder(got)))
			}

			w := newAdminSessionsWorld(t, adminSessionsSetup{list: list, admin: opts})
			w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(nil)

			if tc.list == nil && tc.hangUpWith == nil {
				w.signIn(t, adminAda)
				w.signIn(t, adminAda)
			}

			out := w.send(ctx, t, http.MethodGet, adminSessionsListPath)

			assert.Equal(t, int32(1), w.store.listed.Load(), "listed once")
			tc.assert(t, w, out, got)
		})
	}
}

// adminRefusedRow asserts a refusal with status that lists nothing, is never
// cached, and emits exactly the access denials causes names, each for the
// view and the target.
func adminRefusedRow(status int, target string, causes ...string) func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome) {
	return func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome) {
		t.Helper()

		require.Error(t, out.err)
		assert.Equal(t, status, out.status)
		assert.Equal(t, "no-store", out.header.Get("Cache-Control"))
		assert.Zero(t, w.store.listed.Load(), "nothing listed")

		denied := w.events.named(event.AdminAccessDenied)

		got := make([]string, 0, len(denied))
		for _, e := range denied {
			got = append(got, e.Cause)
			assert.Equal(t, httpsec.OperationAdminSessionsList, e.Operation)
			assert.Equal(t, target, e.Target)
			assert.Equal(t, "u-admin", e.Actor)
		}

		if len(causes) == 0 {
			causes = []string{}
		}

		assert.Equal(t, causes, got)
	}
}

// TestAdminSessionViewTarget pins who may be viewed and in what order (D3):
// the administration check order up to and including the list budget, then
// the user service's target check, then the listing. Each refusal lists
// nothing, is never cached, and each 403 emits an AdminAccessDenied naming
// its rule.
func TestAdminSessionViewTarget(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name      string
		principal *identity.Principal
		admin     []httpsec.AdminOption
		// charger, when set, is the list budget's charger.
		charger func(t *testing.T) ratelimit.Charger
		path    string
		// check, when set, is what the target check answers; nil means the
		// check must not run.
		check  func() error
		assert func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome)
	}

	refuse := func(err error) func() error { return func() error { return err } }

	cases := []testCase{
		{
			name:      "a caller whose active role is not super: 403 at the HTTP check",
			principal: adminSessionsNonSuper(),
			assert:    adminRefusedRow(http.StatusForbidden, string(adminAda), string(admin.RuleSuperActor)),
		},
		{
			name:   "a caller demoted since the HTTP check: 403 by the target check",
			check:  refuse(admin.EscalationError{Rule: admin.RuleSuperActor}),
			assert: adminRefusedRow(http.StatusForbidden, string(adminAda), string(admin.RuleSuperActor)),
		},
		{
			name:   "an unknown user: 404",
			check:  refuse(admin.ErrNotFound),
			assert: adminRefusedRow(http.StatusNotFound, string(adminAda)),
		},
		{
			name:   "the administrator's own sign-ins: 403 self",
			path:   "/admin/users/u-admin/sessions",
			check:  refuse(admin.EscalationError{Rule: admin.RuleSelf}),
			assert: adminRefusedRow(http.StatusForbidden, string(adminSelf), string(admin.RuleSelf)),
		},
		{
			name:   "the target check cannot reach its store: 500, never a listing",
			check:  refuse(adminStoreOutage),
			assert: adminRefusedRow(http.StatusInternalServerError, string(adminAda)),
		},
		{
			name:    "the list budget is spent: 429 with Retry-After, before the target check",
			charger: adminSpentCharger,
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome) {
				t.Helper()

				adminRefusedRow(http.StatusTooManyRequests, string(adminAda))(t, w, out)
				require.ErrorIs(t, out.err, httpsec.ErrAdminListThrottled)
				assert.Equal(t, "60", out.header.Get("Retry-After"))
			},
		},
		{
			name:    "the list budget cannot be decided: 503, before the target check",
			charger: adminChargerDown,
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome) {
				t.Helper()

				adminRefusedRow(http.StatusServiceUnavailable, string(adminAda))(t, w, out)
				require.ErrorIs(t, out.err, httpsec.ErrAdminListUnavailable)
			},
		},
		{
			name: "the consumer's added requirement denies: 403 requirement, before the budget and the target check",
			admin: []httpsec.AdminOption{httpsec.WithAdminOperation(httpsec.OperationAdminSessionsList,
				func(context.Context) error { return authorize.ErrAccessDenied })},
			assert: adminRefusedRow(http.StatusForbidden, string(adminAda), "requirement"),
		},
		{
			name: "an identifier holding an encoded slash: 400, nothing checked",
			path: "/admin/users/a%2Fb/sessions",
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome) {
				t.Helper()

				adminRefusedRow(http.StatusBadRequest, "")(t, w, out)
				require.ErrorIs(t, out.err, httpsec.ErrMalformedRequest)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opts := tc.admin
			if tc.charger != nil {
				opts = append(opts, httpsec.WithAdminListLimiter(tc.charger(t), time.Minute))
			}

			w := newAdminSessionsWorld(t, adminSessionsSetup{principal: tc.principal, admin: opts})

			path := tc.path
			if path == "" {
				path = adminSessionsListPath
			}

			if tc.check != nil {
				user := identity.UserID(strings.TrimSuffix(strings.TrimPrefix(path, "/admin/users/"), "/sessions"))
				w.checker.EXPECT().CheckTarget(gomock.Any(), user).Return(tc.check())
			}

			tc.assert(t, w, w.send(t.Context(), t, http.MethodGet, path))
		})
	}
}

// TestAdminSessionViewEvent pins the listing's record (D4): one
// SessionsListedByAdmin for each listing the session store returns, written
// before the answer so a responder that fails still leaves it, naming the
// administrator as Actor and the listed user as Target and nothing a sign-in
// holds; none for a refusal or a failed listing; and a sink that panics
// changes neither the answer nor the log's silence about the event.
func TestAdminSessionViewEvent(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name      string
		principal *identity.Principal
		list      func(ctx context.Context, user identity.UserID) ([]*session.Session, error)
		admin     []httpsec.AdminOption
		// charger, when set, is the list budget's charger.
		charger func(t *testing.T) ratelimit.Charger
		// check is what the target check answers; nil means it must not run.
		check func() error
		// panics makes the event sink panic on every delivery.
		panics bool
		// hangUp makes the caller hang up inside the store's listing, which then fails with the
		// caller's own cancellation.
		hangUp bool
		// hangUpAfter makes the caller hang up just after the store's listing returned its sign-ins.
		hangUpAfter bool
		assert      func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome)
	}

	// The table has no ctx modifier, and keeps the hangUp flags: a modifier runs before the request
	// and cannot cancel it from inside, or just after, the store's listing, which is when these
	// rows need the cancellation.

	proceed := func() error { return nil }

	refuse := func(err error) func() error { return func() error { return err } }

	// listed asserts exactly one SessionsListedByAdmin, naming the
	// administrator and ada, and carrying nothing of ada's sign-ins.
	listed := func(t *testing.T, w *adminSessionsWorld) {
		t.Helper()

		got := w.events.named(event.SessionsListedByAdmin)
		require.Len(t, got, 1, "one event for the listing")

		e := got[0]
		assert.Equal(t, event.OutcomeSuccess, e.Outcome)
		assert.Equal(t, string(adminSelf), e.Actor)
		assert.Equal(t, string(adminAda), e.Target)
		assert.Empty(t, e.Cause)
		assert.Empty(t, e.Operation)
		assert.Empty(t, e.Changed)

		// Every field, rendered: nothing a listed sign-in holds is in it.
		rendered := fmt.Sprintf("%+v", e)

		for _, held := range []string{
			adminAdaLaptop.String(), adminAdaPhone.String(), "s-" + adminAdaLaptop.String(), "s-" + adminAdaPhone.String(),
			"198.51.100.9", "203.0.113.5", "Phone/1.0", "Laptop/2.0",
		} {
			assert.NotContains(t, rendered, held)
		}
	}

	// none asserts no SessionsListedByAdmin was reported.
	none := func(status int) func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome) {
		return func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome) {
			t.Helper()

			require.Error(t, out.err)
			assert.Equal(t, status, out.status)
			assert.Empty(t, w.events.named(event.SessionsListedByAdmin), "nothing was listed for the caller")
		}
	}

	cases := []testCase{
		{
			name: "two sign-ins: one event with the actor and the target, and nothing of the sign-ins",
			list: adminListing(
				adminStoredSignIn(adminAdaPhone, 3*time.Hour, "198.51.100.9", "Phone/1.0"),
				adminStoredSignIn(adminAdaLaptop, time.Minute, "203.0.113.5", "Laptop/2.0"),
			),
			check: proceed,
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome) {
				t.Helper()

				require.Len(t, adminSessionDocs(t, out), 2)
				listed(t, w)
			},
		},
		{
			name:  "no sign-ins: 200 with an empty list, and still one event",
			list:  adminListing(),
			check: proceed,
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome) {
				t.Helper()

				require.NoError(t, out.err)
				assert.Equal(t, http.StatusOK, out.status)
				assert.JSONEq(t, `{"sessions":[]}`, string(out.body))
				listed(t, w)
			},
		},
		{
			name: "a consumer's responder that answers: one event",
			list: adminListing(adminStoredSignIn(adminAdaLaptop, time.Minute, "203.0.113.5", "Laptop/2.0")),
			admin: []httpsec.AdminOption{httpsec.WithAdminSessionListResponder(
				func(ex *httpsec.Exchange, _ identity.UserID, _ []session.SignIn) error {
					ex.Writer.WriteHeader(http.StatusAccepted)

					return nil
				})},
			check: proceed,
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome) {
				t.Helper()

				require.NoError(t, out.err)
				assert.Equal(t, http.StatusAccepted, out.status)
				listed(t, w)
			},
		},
		{
			name: "a consumer's responder that fails: 500, and still one event (the listing was read)",
			list: adminListing(adminStoredSignIn(adminAdaLaptop, time.Minute, "203.0.113.5", "Laptop/2.0")),
			admin: []httpsec.AdminOption{httpsec.WithAdminSessionListResponder(
				func(*httpsec.Exchange, identity.UserID, []session.SignIn) error { return errAdminResponder })},
			check: proceed,
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome) {
				t.Helper()

				require.Error(t, out.err)
				assert.Equal(t, http.StatusInternalServerError, out.status)
				listed(t, w)
			},
		},
		{
			name: "the session store cannot list: 503, and no event",
			list: func(context.Context, identity.UserID) ([]*session.Session, error) {
				return nil, errors.New("connection refused")
			},
			check:  proceed,
			assert: none(http.StatusServiceUnavailable),
		},
		{
			// Every other store failure is an outage (the row above), so a hang-up is the one listing
			// failure of another kind; it is no more listed than an outage is.
			name:   "the caller hangs up during the listing: 500, and no event",
			check:  proceed,
			hangUp: true,
			assert: none(http.StatusInternalServerError),
		},
		{
			// D4: the record survives a hang-up that follows the listing, because the sink is called
			// without the request's cancellation; a sink that drops an event whose context is done
			// would otherwise lose it.
			name:        "the caller hangs up after the listing was read: the sink still gets the one event, on a live context",
			list:        adminListing(adminStoredSignIn(adminAdaLaptop, time.Minute, "203.0.113.5", "Laptop/2.0")),
			check:       proceed,
			hangUpAfter: true,
			assert: func(t *testing.T, w *adminSessionsWorld, _ adminUsersOutcome) {
				t.Helper()

				listed(t, w)

				w.events.mu.Lock()
				defer w.events.mu.Unlock()

				assert.Equal(t, []bool{false}, w.events.ended, "the sink's context is not the cancelled request's")
			},
		},
		{
			name:      "a caller who is not a super administrator: 403, and no listing event",
			principal: adminSessionsNonSuper(),
			assert:    none(http.StatusForbidden),
		},
		{
			name:   "an unknown user: 404, and no event",
			check:  refuse(admin.ErrNotFound),
			assert: none(http.StatusNotFound),
		},
		{
			name:    "the list budget is spent: 429, and no event",
			charger: adminSpentCharger,
			assert:  none(http.StatusTooManyRequests),
		},
		{
			name:    "the list budget cannot be decided: 503, and no event",
			charger: adminChargerDown,
			assert:  none(http.StatusServiceUnavailable),
		},
		{
			name:   "the event sink panics: still 200, the panic recovered and logged without the event",
			list:   adminListing(adminStoredSignIn(adminAdaLaptop, time.Minute, "203.0.113.5", "Laptop/2.0")),
			check:  proceed,
			panics: true,
			assert: func(t *testing.T, w *adminSessionsWorld, out adminUsersOutcome) {
				t.Helper()

				require.Len(t, adminSessionDocs(t, out), 1)

				var recovered int

				for _, r := range w.logs.records() {
					if r.Message == eventsink.MsgSinkPanicked {
						recovered++

						assert.Equal(t, []string{"panic_type", "frames"}, attrKeys(r), "nothing of the event reaches the log")
					}
				}

				assert.Equal(t, 1, recovered, "the recovered panic is logged once")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opts := tc.admin
			if tc.charger != nil {
				opts = append(opts, httpsec.WithAdminListLimiter(tc.charger(t), time.Minute))
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			list := tc.list
			if tc.hangUp {
				list = func(context.Context, identity.UserID) ([]*session.Session, error) {
					cancel()

					return nil, context.Canceled
				}
			}

			if tc.hangUpAfter {
				read := list

				list = func(ctx context.Context, user identity.UserID) ([]*session.Session, error) {
					sessions, err := read(ctx, user)
					cancel()

					return sessions, err
				}
			}

			w := newAdminSessionsWorld(t, adminSessionsSetup{principal: tc.principal, list: list, admin: opts})

			if tc.panics {
				w.events.before = func(context.Context, event.Event) { panic("sink down") }
			}

			if tc.check != nil {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(tc.check())
			}

			tc.assert(t, w, w.send(ctx, t, http.MethodGet, adminSessionsListPath))
		})
	}
}
