package httpsec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate"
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

// adminCarrier publishes s for principal at the bearer slot, as a cookie
// authenticator would, and marks the chain a cookie chain.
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

	ex.Authentication = &authenticate.Authentication{Principal: c.principal, Time: time.Now()}
	ex.Session = loaded
	ex.SetContext(httpsec.WithSession(httpsec.WithCaller(ex.Context(), ex.Authentication), loaded))

	return next(ex)
}

// adminGet is a GET of path.
func adminGet(ctx context.Context, path string) *http.Request {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	req.RemoteAddr = "203.0.113.7:51000"

	return req
}
