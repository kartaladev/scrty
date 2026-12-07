package httpsec_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
)

// exampleAdminStore stands in for an identity store built with its write
// guards on (the shipped stores take WithWriteGuards): it reports them on and
// leaves every other port nil, since these examples serve no request that
// reaches the store. A real store implements the ports of admin.UserStore,
// admin.RoleStore, admin.AssignmentStore and admin.TargetChecker.
type exampleAdminStore struct {
	admin.UserStore
	admin.RoleStore
	admin.AssignmentStore
	admin.TargetChecker
}

func (exampleAdminStore) WriteGuards() admin.GuardReport { return admin.GuardReport{Enabled: true} }

// exampleAdminDeps builds the three services the endpoints need over one
// guarded store. Users must revoke sessions, so a deactivated user's sign-ins
// end.
func exampleAdminDeps(sessions *session.Sessions) httpsec.AdminDeps {
	store := exampleAdminStore{}

	users, err := admin.NewUsers(struct {
		admin.UserStore
		admin.GuardReporter
		admin.TargetChecker
	}{store, store, store}, admin.WithSessionRevocation(sessions))
	if err != nil {
		panic(err)
	}

	roles, err := admin.NewRoles(struct {
		admin.RoleStore
		admin.GuardReporter
		admin.TargetChecker
	}{store, store, store})
	if err != nil {
		panic(err)
	}

	assignments, err := admin.NewAssignments(struct {
		admin.AssignmentStore
		admin.GuardReporter
		admin.TargetChecker
	}{store, store, store})
	if err != nil {
		panic(err)
	}

	return httpsec.AdminDeps{Users: users, Roles: roles, Assignments: assignments}
}

// exampleAdminProbe sends an anonymous GET to path and prints the answer,
// which every administration route gives a caller with no credential.
func exampleAdminProbe(h http.Handler, label, target string) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil))

	fmt.Println(label, rec.Code, rec.Header().Get("Cache-Control"))
}

// ExampleEnableAdminEndpoints serves user, role and assignment administration
// from the application's own chain, which is the default: the same cookie
// session, CSRF protection and security headers as the rest of the
// application. The cookie chain must have CSRF protection and security headers
// that forbid framing, or New refuses it. Only a super administrator is served;
// an anonymous caller, shown here, gets 401, and every answer is no-store.
func ExampleEnableAdminEndpoints() {
	sessions, err := session.New()
	if err != nil {
		panic(err)
	}

	chain, err := httpsec.New(
		httpsec.EnableCSRFProtection(),
		httpsec.EnableSessionCookie(httpsec.SessionBearerDeps{Sessions: sessions, Users: exampleUserLoader{
			details: &identity.Details{ID: "u-1", Username: "grace@example.com", Active: true},
		}}),
		httpsec.EnableSecurityHeaders(),
		httpsec.EnableAdminEndpoints(exampleAdminDeps(sessions)),
	)
	if err != nil {
		panic(err)
	}

	app := http.NewServeMux()
	app.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "application") })

	handler := chain.Middleware()(app)

	exampleAdminProbe(handler, "users:", "https://app.example.com/admin/users")
	exampleAdminProbe(handler, "roles:", "https://app.example.com/admin/roles")

	// Output:
	// users: 401 no-store
	// roles: 401 no-store
}

// ExampleEnableAdminEndpoints_isolated serves the administration routes from a
// second chain the application mounts on an internal listener. The chain
// serves TLS (the __Host- cookie is Secure and never travels over plain HTTP),
// signs administrators in under a cookie name of its own (ports do not
// separate cookies on one host), forbids framing, and builds its limiters from
// a factory of its own. Authorization runs on this chain as on any other:
// network location is no credential.
func ExampleEnableAdminEndpoints_isolated() {
	sessions, err := session.New()
	if err != nil {
		panic(err)
	}

	chain, err := httpsec.New(
		httpsec.WithHTTPSDeployment(), // this listener terminates TLS
		httpsec.EnableCSRFProtection(),
		httpsec.EnableSessionCookie(httpsec.SessionBearerDeps{Sessions: sessions, Users: exampleUserLoader{
			details: &identity.Details{ID: "u-1", Username: "grace@example.com", Active: true},
		}}, httpsec.WithSessionCookieName("__Host-admin-session")),
		httpsec.EnableSecurityHeaders(),
		// Its own limiter factory, never the main chain's: a factory over
		// shared storage (PostgreSQL, Redis) keys counters by namespace alone,
		// so sharing one would merge the two chains' per-source counters. The
		// in-memory factory gives each chain its own.
		httpsec.WithRateLimiterFactory(ratelimit.MemoryLimiterFactory()),
		httpsec.EnableAdminEndpoints(exampleAdminDeps(sessions)),
	)
	if err != nil {
		panic(err)
	}

	handler := chain.Middleware()(http.NotFoundHandler())

	// A browser holding the main application's cookie is no administrator
	// here: the cookie has another name.
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
		"https://admin.internal.example.com/admin/users", nil)
	req.AddCookie(&http.Cookie{Name: httpsec.DefaultSessionCookieName, Value: "main-session"}) //nolint:gosec // G124: a request cookie
	handler.ServeHTTP(rec, req)

	fmt.Println("main application's cookie:", rec.Code, rec.Header().Get("Cache-Control"))

	// Output:
	// main application's cookie: 401 no-store
}

// ExampleWithAdminSessionView lets super administrators list another user's
// sign-ins. The view is off by default: without the option the path is no
// administration route. It reads only; it does not end a sign-in, and
// deactivating the user does. The same session manager that signs users in is
// handed to the option and to the user service.
func ExampleWithAdminSessionView() {
	sessions, err := session.New()
	if err != nil {
		panic(err)
	}

	chain, err := httpsec.New(
		httpsec.EnableCSRFProtection(),
		httpsec.EnableSessionCookie(httpsec.SessionBearerDeps{Sessions: sessions, Users: exampleUserLoader{
			details: &identity.Details{ID: "u-1", Username: "grace@example.com", Active: true},
		}}),
		httpsec.EnableSecurityHeaders(),
		httpsec.EnableAdminEndpoints(exampleAdminDeps(sessions), httpsec.WithAdminSessionView(sessions)),
	)
	if err != nil {
		panic(err)
	}

	for _, e := range chain.Endpoints() {
		if e.OperationID == httpsec.OperationAdminSessionsList {
			fmt.Println(e.OperationID, e.Methods, e.Path)
		}
	}

	// Output:
	// scrty.admin.sessions.list [GET] /admin/users/{id}/sessions
}
