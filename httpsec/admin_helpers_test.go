package httpsec_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/session"
)

// The stores the administration services are built over in these tests: each
// service's store double, with the optional ports a guarded, audited store
// implements beside it. Whether the guards are on is the reporter's answer.
type (
	adminUserStore struct {
		admin.UserStore
		admin.GuardReporter
		admin.TargetChecker
		admin.AuditInTx
	}
	adminRoleStore struct {
		admin.RoleStore
		admin.GuardReporter
		admin.TargetChecker
		admin.AuditInTx
	}
	adminAssignmentStore struct {
		admin.AssignmentStore
		admin.GuardReporter
		admin.TargetChecker
		admin.AuditInTx
	}
)

// adminSetup says how the administration services of a test are built. Its
// zero value is the safe wiring EnableAdminEndpoints accepts: every store
// guarded, sessions revoked, no grant revocation and fail-open audit.
type adminSetup struct {
	// unguarded names the services whose store reports the guards off.
	unguardedUsers, unguardedRoles, unguardedAssignments bool

	// noSessionRevocation builds Users without a session revoker, and
	// grantRevocation with a grant revoker.
	noSessionRevocation bool
	grantRevocation     bool

	// auditRequired builds the services with admin.WithAuditRequired over an
	// audit sink; auditRequiredExceptUsers, auditRequiredExceptRoles and
	// auditRequiredExceptAssignments leave it off that service alone.
	auditRequired                  bool
	auditRequiredExceptUsers       bool
	auditRequiredExceptRoles       bool
	auditRequiredExceptAssignments bool

	// emailChangeNotice builds Users with an email-change notifier, as the
	// reset trigger route requires (WithAdminPasswordReset).
	emailChangeNotice bool
}

// adminReporter is a guard report that never changes.
func adminReporter(t *testing.T, enabled bool) admin.GuardReporter {
	t.Helper()

	r := NewMockAdminGuardReporter(gomock.NewController(t))
	r.EXPECT().WriteGuards().Return(admin.GuardReport{Enabled: enabled}).AnyTimes()

	return r
}

// adminDepsFor builds the three services as setup says. The stores are strict
// doubles: a store call nobody expected fails the test, so a test that only
// builds a chain proves construction reads nothing from the stores.
func adminDepsFor(t *testing.T, setup adminSetup) httpsec.AdminDeps {
	t.Helper()

	ctrl := gomock.NewController(t)

	audit := func(required bool) []admin.RequiredAuditOption {
		if !required {
			return nil
		}

		return []admin.RequiredAuditOption{admin.WithAuditRequired()}
	}

	sink := admin.WithAudit(func(context.Context, admin.Change) error { return nil })

	userOpts := []admin.UsersOption{sink}
	if !setup.noSessionRevocation {
		sessions, err := session.New()
		require.NoError(t, err)

		userOpts = append(userOpts, admin.WithSessionRevocation(sessions))
	}

	if setup.grantRevocation {
		userOpts = append(userOpts, admin.WithGrantRevocation(NewMockAdminGrantRevoker(ctrl)))
	}

	if setup.emailChangeNotice {
		userOpts = append(userOpts, admin.WithEmailChangeNotice(
			func(context.Context, identity.UserID, string, time.Time) error { return nil }))
	}

	for _, o := range audit(setup.auditRequired && !setup.auditRequiredExceptUsers) {
		userOpts = append(userOpts, o)
	}

	users, err := admin.NewUsers(adminUserStore{
		UserStore:     NewMockAdminUserStore(ctrl),
		GuardReporter: adminReporter(t, !setup.unguardedUsers),
		TargetChecker: NewMockAdminTargetChecker(ctrl),
		AuditInTx:     NewMockAdminAuditInTx(ctrl),
	}, userOpts...)
	require.NoError(t, err)

	roleOpts := []admin.RolesOption{sink}
	for _, o := range audit(setup.auditRequired && !setup.auditRequiredExceptRoles) {
		roleOpts = append(roleOpts, o)
	}

	roles, err := admin.NewRoles(adminRoleStore{
		RoleStore:     NewMockAdminRoleStore(ctrl),
		GuardReporter: adminReporter(t, !setup.unguardedRoles),
		TargetChecker: NewMockAdminTargetChecker(ctrl),
		AuditInTx:     NewMockAdminAuditInTx(ctrl),
	}, roleOpts...)
	require.NoError(t, err)

	assignmentOpts := []admin.AssignmentsOption{sink}
	for _, o := range audit(setup.auditRequired && !setup.auditRequiredExceptAssignments) {
		assignmentOpts = append(assignmentOpts, o)
	}

	assignments, err := admin.NewAssignments(adminAssignmentStore{
		AssignmentStore: NewMockAdminAssignmentStore(ctrl),
		GuardReporter:   adminReporter(t, !setup.unguardedAssignments),
		TargetChecker:   NewMockAdminTargetChecker(ctrl),
		AuditInTx:       NewMockAdminAuditInTx(ctrl),
	}, assignmentOpts...)
	require.NoError(t, err)

	return httpsec.AdminDeps{Users: users, Roles: roles, Assignments: assignments}
}

// adminDeps is adminDepsFor with the safe wiring.
func adminDeps(t *testing.T) httpsec.AdminDeps {
	t.Helper()

	return adminDepsFor(t, adminSetup{})
}

// adminCookieMarker marks a test chain as a cookie chain: it authenticates
// nothing itself and passes every request on. The harnesses carry their
// session with an interceptor of their own, which stands in for the cookie;
// this marker makes the chain require CSRF protection and framing-forbidding
// headers, as a cookie chain does, so the administration endpoints accept the
// chain's sessions as cookie sessions.
type adminCookieMarker struct{}

func (adminCookieMarker) AuthenticatesByCookie() {}

func (adminCookieMarker) Intercept(ex *httpsec.Exchange, next httpsec.Next) error { return next(ex) }

// adminCookieChain is what makes a test chain a cookie chain the
// administration endpoints accept: the marker, CSRF protection and the
// security headers.
func adminCookieChain() []httpsec.Option {
	return []httpsec.Option{
		httpsec.RegisterInterceptor(adminCookieMarker{}, httpsec.OrderBearerToken),
		httpsec.EnableCSRFProtection(),
		httpsec.EnableSecurityHeaders(),
	}
}

// adminSuperPrincipal is a caller whose active role is a super role.
func adminSuperPrincipal() *identity.Principal {
	root := &identity.AssignedRole{ID: "g-root", Name: "root", Primary: true, SuperRole: true}

	return &identity.Principal{ID: "u-admin", Username: "root@example.com", Roles: []*identity.AssignedRole{root}, ActiveRole: root}
}

// adminCarrier publishes s for principal at the bearer slot, as a consumer's
// cookie authenticator does: it checks the request's CSRF token against the
// session first (httpsec.CheckCSRFToken), refusing with its error, and hands
// on the session it checked. It marks the chain a cookie chain.
type adminCarrier struct {
	adminCookieMarker

	sessions  *session.Sessions
	s         *session.Session
	principal *identity.Principal
}

// Intercept loads the session afresh and publishes it with the principal.
func (c adminCarrier) Intercept(ex *httpsec.Exchange, next httpsec.Next) error {
	loaded, err := c.sessions.Load(ex.Context(), c.s.ID)
	if err != nil {
		return next(ex)
	}

	if err := httpsec.CheckCSRFToken(ex, loaded); err != nil {
		return err
	}

	adminPublish(ex, loaded, c.principal)

	return next(ex)
}

// adminGet is a GET of path.
func adminGet(ctx context.Context, path string) *http.Request {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	req.RemoteAddr = "203.0.113.7:51000"

	return req
}

// adminRoute is one administration operation as a request names it: its
// method, a path that reaches it, and the path value an access-denied event
// names as its target, empty for a route that names none.
type adminRoute struct {
	op, method, path, target string
}

// adminRoutes is a request for every administration operation, in the
// inventory's order.
var adminRoutes = []adminRoute{
	{httpsec.OperationAdminUsersList, http.MethodGet, "/admin/users", ""},
	{httpsec.OperationAdminUsersCreate, http.MethodPost, "/admin/users", ""},
	{httpsec.OperationAdminUsersGet, http.MethodGet, "/admin/users/42", "42"},
	{httpsec.OperationAdminUsersUpdate, http.MethodPatch, "/admin/users/42", "42"},
	{httpsec.OperationAdminUsersDeactivate, http.MethodPost, "/admin/users/42/deactivate", "42"},
	{httpsec.OperationAdminUsersReactivate, http.MethodPost, "/admin/users/42/reactivate", "42"},
	{httpsec.OperationAdminUsersDelete, http.MethodDelete, "/admin/users/42", "42"},
	{httpsec.OperationAdminRolesList, http.MethodGet, "/admin/roles", ""},
	{httpsec.OperationAdminRolesCreate, http.MethodPost, "/admin/roles", ""},
	{httpsec.OperationAdminRolesGet, http.MethodGet, "/admin/roles/ops", "ops"},
	{httpsec.OperationAdminRolesUpdate, http.MethodPatch, "/admin/roles/ops", "ops"},
	{httpsec.OperationAdminRolesDelete, http.MethodDelete, "/admin/roles/ops", "ops"},
	{httpsec.OperationAdminAssignmentsList, http.MethodGet, "/admin/users/42/roles", "42"},
	{httpsec.OperationAdminAssignmentsAdd, http.MethodPost, "/admin/users/42/roles", "42"},
	{httpsec.OperationAdminAssignmentsRemove, http.MethodDelete, "/admin/users/42/roles/g-1", "42"},
	{httpsec.OperationAdminAssignmentsPrimary, http.MethodPost, "/admin/users/42/roles/g-1/primary", "42"},
}

// adminRouteFor is the route of operation op.
func adminRouteFor(t *testing.T, op string) adminRoute {
	t.Helper()

	i := slices.IndexFunc(adminRoutes, func(r adminRoute) bool { return r.op == op })
	require.GreaterOrEqual(t, i, 0, "no route for %s", op)

	return adminRoutes[i]
}

// adminCSRFToken is the CSRF token the sessions of adminSessionOf hold, and
// that adminRequest presents.
const adminCSRFToken = "csrf-admin-0123456789" //nolint:gosec // G101: a fixed CSRF token of a test session, guarding nothing real

// adminRequest is method on path, from the address adminGet uses, presenting
// adminCSRFToken in the default CSRF header, as a page of the application
// does on its state-changing requests.
func adminRequest(ctx context.Context, method, path string) *http.Request {
	req := httptest.NewRequestWithContext(ctx, method, path, nil)
	req.RemoteAddr = "203.0.113.7:51000"
	req.Header.Set(httpsec.DefaultCSRFTokenHeader, adminCSRFToken)

	return req
}

// adminServed records the operations a chain's checks let through to the
// handler (httpsec.ServeAdminWithForTest), which answers each with 204.
type adminServed struct {
	mu  sync.Mutex
	ops []string
}

// option is the chain option that puts the recorder in place of every
// operation's handler.
func (s *adminServed) option() httpsec.Option {
	return httpsec.ServeAdminWithForTest(func(ex *httpsec.Exchange, op string, _ []string) error {
		s.mu.Lock()
		s.ops = append(s.ops, op)
		s.mu.Unlock()

		ex.Writer.WriteHeader(http.StatusNoContent)

		return nil
	})
}

// all is every operation served so far, in order.
func (s *adminServed) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Clone(s.ops)
}

// adminOutcome is one administration request's answer: the operations the
// checks let through, the error the chain refused it with, the status that
// error or the handler answered, and the response headers.
type adminOutcome struct {
	served []string
	err    error
	status int
	header http.Header
}

// adminSend runs req through c and reads what served recorded.
func adminSend(t *testing.T, c *httpsec.Chain, served *adminServed, req *http.Request) adminOutcome {
	t.Helper()

	out := serve(t, c, req)

	status := out.rec.Code
	if out.err != nil {
		status = httpsec.StatusForError(out.err)
	}

	return adminOutcome{served: served.all(), err: out.err, status: status, header: out.rec.Header()}
}

// adminServedOp asserts the request reached op's handler.
func adminServedOp(op string) func(t *testing.T, out adminOutcome) {
	return func(t *testing.T, out adminOutcome) {
		t.Helper()

		require.NoError(t, out.err)
		assert.Equal(t, []string{op}, out.served)
		assert.Equal(t, http.StatusNoContent, out.status)
	}
}

// adminUnauthenticated asserts a 401 refusal before any handler.
func adminUnauthenticated(t *testing.T, out adminOutcome) {
	t.Helper()

	require.ErrorIs(t, out.err, httpsec.ErrAuthenticationRequired)
	assert.Equal(t, http.StatusUnauthorized, out.status)
	assert.Empty(t, out.served, "no administration handler ran")
}

// adminSessionCarrier publishes a session and its principal at the bearer
// slot, as a consumer's cookie authenticator does, without a store, so a test
// sets the session's authentication time: it checks the request's CSRF token
// against the session first (httpsec.CheckCSRFToken), refusing with its
// error, and hands on the session it checked. It marks the chain a cookie
// chain.
type adminSessionCarrier struct {
	adminCookieMarker

	s         *session.Session
	principal *identity.Principal
}

// Intercept publishes a copy of the session with the principal.
func (c adminSessionCarrier) Intercept(ex *httpsec.Exchange, next httpsec.Next) error {
	s := adminCopySession(c.s)

	if err := httpsec.CheckCSRFToken(ex, s); err != nil {
		return err
	}

	adminPublish(ex, s, c.principal)

	return next(ex)
}

// adminSessionOf is a session of principal's, signed in with a password at
// signedIn, holding adminCSRFToken.
func adminSessionOf(principal *identity.Principal, signedIn time.Time) *session.Session {
	return &session.Session{
		ID:                "s-admin-0123456789",
		UserID:            principal.ID,
		CreatedAt:         signedIn,
		LastAccessedAt:    signedIn,
		AuthenticatedAt:   signedIn,
		IdleExpiresAt:     signedIn.Add(time.Hour),
		AbsoluteExpiresAt: signedIn.Add(12 * time.Hour),
		FirstFactor:       factor.Password,
		CSRFToken:         adminCSRFToken,
	}
}

// adminCookieWorld is a cookie chain carrying the administration endpoints,
// whose caller is a session of principal's signed in at signedIn, judged on
// the world's clock.
type adminCookieWorld struct {
	chain  *httpsec.Chain
	served *adminServed
	events *eventRecorder
	logs   *capturingHandler
}

// adminCookieSetup is what a cookie world is built with: the caller (none
// when principal is nil), how long ago it signed in, the endpoints' options
// and further chain options.
type adminCookieSetup struct {
	principal *identity.Principal
	signedIn  time.Duration
	admin     []httpsec.AdminOption
	chain     []httpsec.Option
}

func newAdminCookieWorld(t *testing.T, setup adminCookieSetup) *adminCookieWorld {
	t.Helper()

	clk := clockwork.NewFakeClockAt(adminSignedIn)
	w := &adminCookieWorld{
		served: &adminServed{},
		events: &eventRecorder{},
		logs:   &capturingHandler{},
	}

	opts := []httpsec.Option{
		httpsec.WithClock(clk),
		httpsec.WithLogger(slog.New(w.logs)),
		httpsec.EnableSecurityEvents(w.events.sink),
	}

	if setup.principal != nil {
		s := adminSessionOf(setup.principal, clk.Now().Add(-setup.signedIn))
		opts = append(opts, httpsec.RegisterInterceptor(adminSessionCarrier{s: s, principal: setup.principal}, httpsec.OrderBearerToken))
	}

	opts = append(opts, adminCookieChain()...)
	opts = append(opts, setup.chain...)
	opts = append(opts, httpsec.EnableAdminEndpoints(adminDeps(t), setup.admin...), w.served.option())

	c, err := httpsec.New(opts...)
	require.NoError(t, err)

	w.chain = c

	return w
}

// send runs method path through the world's chain.
func (w *adminCookieWorld) send(t *testing.T, method, path string) adminOutcome {
	t.Helper()

	return adminSend(t, w.chain, w.served, adminRequest(t.Context(), method, path))
}
