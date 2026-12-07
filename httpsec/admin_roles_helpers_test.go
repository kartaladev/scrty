package httpsec_test

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
)

// The role and assignment route tests run the real handlers over strict store
// doubles: a store call a row did not expect fails the test, so "nothing was
// written" and "the store was never asked" are shown by the doubles, not
// asserted by hand.

// roleWorld is a cookie chain serving the administration endpoints whose
// role and assignment services sit over the doubles it exposes. targets is
// the user store's write-guard checker: the assignment routes ask
// Users.CheckTarget about the user before a precondition that cannot name a
// version by itself.
type roleWorld struct {
	chain       *httpsec.Chain
	roles       *MockAdminRoleStore
	assignments *MockAdminAssignmentStore
	targets     *MockAdminTargetChecker
	users       *MockAdminUserStore
	events      *eventRecorder
}

// roleWorldSetup is what a role world varies: the caller (a super
// administrator by default), a second caller a request names with the
// roleActorHeader (none by default), and the endpoints' options.
type roleWorldSetup struct {
	principal *identity.Principal
	other     *identity.Principal
	admin     []httpsec.AdminOption
}

// roleActorHeader names, on a request, the second caller of a world that has
// one (roleWorldSetup.other); a request without it is the first caller's.
const roleActorHeader = "X-Test-Actor"

// roleActorCarrier publishes the session of the caller a request names: the
// second one when it carries roleActorHeader, the first otherwise.
type roleActorCarrier struct {
	adminCookieMarker

	first, other adminSessionCarrier
}

// Intercept hands the request to the carrier of the caller it names.
func (c roleActorCarrier) Intercept(ex *httpsec.Exchange, next httpsec.Next) error {
	if ex.Request.Header(roleActorHeader) != "" {
		return c.other.Intercept(ex, next)
	}

	return c.first.Intercept(ex, next)
}

// newRoleWorld builds the world: a fresh sign-in of the setup's caller, and
// the guarded role, assignment and user services over strict doubles.
func newRoleWorld(t *testing.T, setup roleWorldSetup) *roleWorld {
	t.Helper()

	principal := setup.principal
	if principal == nil {
		principal = adminSuperPrincipal()
	}

	ctrl := gomock.NewController(t)
	w := &roleWorld{
		roles:       NewMockAdminRoleStore(ctrl),
		assignments: NewMockAdminAssignmentStore(ctrl),
		targets:     NewMockAdminTargetChecker(ctrl),
		users:       NewMockAdminUserStore(ctrl),
		events:      &eventRecorder{},
	}

	deps := adminDeps(t)

	sessions, err := session.New()
	require.NoError(t, err)

	deps.Users, err = admin.NewUsers(adminUserStore{
		UserStore:     w.users,
		GuardReporter: adminReporter(t, true),
		TargetChecker: w.targets,
		AuditInTx:     NewMockAdminAuditInTx(ctrl),
	}, admin.WithSessionRevocation(sessions))
	require.NoError(t, err)

	deps.Roles, err = admin.NewRoles(adminRoleStore{
		RoleStore:     w.roles,
		GuardReporter: adminReporter(t, true),
		TargetChecker: NewMockAdminTargetChecker(ctrl),
		AuditInTx:     NewMockAdminAuditInTx(ctrl),
	})
	require.NoError(t, err)

	deps.Assignments, err = admin.NewAssignments(adminAssignmentStore{
		AssignmentStore: w.assignments,
		GuardReporter:   adminReporter(t, true),
		TargetChecker:   NewMockAdminTargetChecker(ctrl),
		AuditInTx:       NewMockAdminAuditInTx(ctrl),
	})
	require.NoError(t, err)

	clk := clockwork.NewFakeClockAt(adminSignedIn)
	s := adminSessionOf(principal, clk.Now())

	var carrier httpsec.Interceptor = adminSessionCarrier{s: s, principal: principal}
	if setup.other != nil {
		carrier = roleActorCarrier{
			first: adminSessionCarrier{s: s, principal: principal},
			other: adminSessionCarrier{s: adminSessionOf(setup.other, clk.Now()), principal: setup.other},
		}
	}

	opts := []httpsec.Option{
		httpsec.WithClock(clk),
		httpsec.WithLogger(slog.New(&capturingHandler{})),
		httpsec.EnableSecurityEvents(w.events.sink),
		httpsec.RegisterInterceptor(carrier, httpsec.OrderBearerToken),
	}
	opts = append(opts, adminCookieChain()...)
	opts = append(opts, httpsec.EnableAdminEndpoints(deps, setup.admin...))

	w.chain, err = httpsec.New(opts...)
	require.NoError(t, err)

	return w
}

// roleReq is one request to the endpoints.
type roleReq struct {
	method, path string

	// body is the JSON document sent, with Content-Type application/json
	// unless headers replace it.
	body string

	// ifMatch is the If-Match line sent, none when empty.
	ifMatch string

	// headers replaces or adds request headers, applied last.
	headers map[string]string
}

// roleAnswer is what a request got: the status the chain's refusal or the
// handler answered, the refusal itself, and the answer as the client reads
// it.
type roleAnswer struct {
	status int
	err    error
	header http.Header
	body   string
}

// send runs req through the world's chain as its signed-in caller, with the
// CSRF token a page of the application presents.
func (w *roleWorld) send(t *testing.T, req roleReq) roleAnswer {
	t.Helper()

	r := httptest.NewRequestWithContext(t.Context(), req.method, req.path, strings.NewReader(req.body))
	r.RemoteAddr = "203.0.113.7:51000"
	r.Header.Set(httpsec.DefaultCSRFTokenHeader, adminCSRFToken)

	if req.body != "" {
		r.Header.Set("Content-Type", "application/json")
	}

	if req.ifMatch != "" {
		r.Header.Set("If-Match", req.ifMatch)
	}

	for name, value := range req.headers {
		r.Header.Set(name, value)
	}

	out := serve(t, w.chain, r)

	status := out.rec.Code
	if out.err != nil {
		status = httpsec.StatusForError(out.err)
	}

	return roleAnswer{status: status, err: out.err, header: out.rec.Header(), body: out.rec.Body.String()}
}

// roleDoc reads an answer's body as one JSON object.
func roleDoc(t *testing.T, a roleAnswer) map[string]any {
	t.Helper()

	var doc map[string]any

	require.NoError(t, json.Unmarshal([]byte(a.body), &doc), "the answer is a JSON object: %q", a.body)

	return doc
}

// roleItems reads the list member key of an answer's JSON object.
func roleItems(t *testing.T, a roleAnswer, key string) []map[string]any {
	t.Helper()

	raw, ok := roleDoc(t, a)[key].([]any)
	require.True(t, ok, "member %q is a list: %q", key, a.body)

	items := make([]map[string]any, len(raw))
	for i, v := range raw {
		items[i], ok = v.(map[string]any)
		require.True(t, ok, "item %d is an object", i)
	}

	return items
}

// roleChargerDown is a list budget that cannot be decided.
func roleChargerDown(t *testing.T) *httpsec.MockCharger {
	t.Helper()

	c := httpsec.NewMockCharger(gomock.NewController(t))
	c.EXPECT().Charge(gomock.Any(), gomock.Any()).
		Return(ratelimit.Receipt{}, true, errors.New("budget store down")).AnyTimes()
	c.EXPECT().Refund(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

	return c
}
