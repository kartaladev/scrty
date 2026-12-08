package httpsec

import (
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/ratelimit"
)

//go:generate mockgen -destination=adminports_mock_test.go -package=httpsec_test -typed -mock_names=UserStore=MockAdminUserStore,RoleStore=MockAdminRoleStore,AssignmentStore=MockAdminAssignmentStore,GuardReporter=MockAdminGuardReporter,TargetChecker=MockAdminTargetChecker,GrantRevoker=MockAdminGrantRevoker,AuditInTx=MockAdminAuditInTx,AuditTxOpener=MockAdminAuditTxOpener github.com/kartaladev/scrty/admin UserStore,RoleStore,AssignmentStore,GuardReporter,TargetChecker,GrantRevoker,AuditInTx,AuditTxOpener

// optionAdmin names EnableAdminEndpoints in configuration errors and as the
// endpoints' feature.
const optionAdmin = "EnableAdminEndpoints"

// OrderAdminEndpoints is the administration endpoints (EnableAdminEndpoints).
// They sit at the session-management slot: inside the bearers and every gate,
// so a session that still owes a second factor, a password change, an
// enrolment or a recovery is refused by that gate first, and outside the
// authorization stage, which never judges them.
const OrderAdminEndpoints = OrderSessionRenewal - 1

// OrderAdminEndpointsNoStore is where EnableAdminEndpoints marks every response
// under its prefix Cache-Control: no-store: just inside the security headers,
// outside every layer that could refuse such a request first.
const OrderAdminEndpointsNoStore = OrderSecurityHeaders + 2

// AdminDeps are the administration services the endpoints call. All three are
// required.
type AdminDeps struct {
	// Users serves the user routes. It must revoke sessions
	// (admin.WithSessionRevocation), and grants beside EnableOIDCProvider
	// (admin.WithGrantRevocation), over a store with the write guards on.
	Users *admin.Users

	// Roles serves the role routes, over a store with the write guards on.
	Roles *admin.Roles

	// Assignments serves the assignment routes, over a store with the write
	// guards on.
	Assignments *admin.Assignments
}

// EnableAdminEndpoints serves the administration of users, roles and role
// assignments over HTTP, from deps, under DefaultAdminPrefix ("/admin") unless
// WithAdminPrefix replaces it, at OrderAdminEndpoints. It is off until called:
// scrty serves no administration endpoint without it.
//
// Only super administrators are served. Installations are run by one
// governance team, and a caller whose active role is not a super role would be
// refused by the identity store's write guard anyway, so no option admits one:
// WithAdminOperation can narrow who is served, never widen it. A later change,
// admin-delegation, will add other administrators, with privileges per
// operation. The routes share the application's chain, frontend and sign-in
// by default.
//
//	GET    /admin/users                              list users            (OperationAdminUsersList)
//	POST   /admin/users                              create a user         (OperationAdminUsersCreate)
//	GET    /admin/users/{id}                         read a user           (OperationAdminUsersGet)
//	PATCH  /admin/users/{id}                         update a user         (OperationAdminUsersUpdate)
//	POST   /admin/users/{id}/deactivate              deactivate a user     (OperationAdminUsersDeactivate)
//	POST   /admin/users/{id}/reactivate              reactivate a user     (OperationAdminUsersReactivate)
//	DELETE /admin/users/{id}                         delete a user         (OperationAdminUsersDelete)
//	GET    /admin/roles                              list roles            (OperationAdminRolesList)
//	POST   /admin/roles                              create a role         (OperationAdminRolesCreate)
//	GET    /admin/roles/{name}                       read a role           (OperationAdminRolesGet)
//	PATCH  /admin/roles/{name}                       update a role         (OperationAdminRolesUpdate)
//	DELETE /admin/roles/{name}                       delete a role         (OperationAdminRolesDelete)
//	GET    /admin/users/{id}/roles                   list a user's roles   (OperationAdminAssignmentsList)
//	POST   /admin/users/{id}/roles                   assign a role         (OperationAdminAssignmentsAdd)
//	DELETE /admin/users/{id}/roles/{grantID}         remove an assignment  (OperationAdminAssignmentsRemove)
//	POST   /admin/users/{id}/roles/{grantID}/primary mark it primary       (OperationAdminAssignmentsPrimary)
//
// With WithAdminSessionView, and only then, a user's sign-ins are listed too:
//
//	GET    /admin/users/{id}/sessions                list a user's sign-ins (OperationAdminSessionsList)
//
// With WithAdminPasswordReset, one more route is served:
//
//	POST   /admin/users/{id}/password-reset          trigger a reset       (OperationAdminUsersPasswordReset)
//
// Every route is listed by Chain.Endpoints, answers every method it does not
// serve with 405 and an Allow header, and never reaches the application.
// Every response to a request under the prefix carries Cache-Control:
// no-store, whatever answers it, refusals included: administration responses
// carry personal data. A consumer route of its own under the prefix is marked
// too.
//
// After the chain's own layers, the endpoints judge a request in this order:
// the method (405), the caller and, for a token, its scope, the super role,
// the added requirements, recency on a write, the list budget on a list route,
// the query, the body, If-Match, and then the store's rules, existence and
// version, and last-holder protection. The first refusal is the answer.
//
// Only these callers are served, each refused otherwise before anything of
// the request is read:
//   - a cookie session, on a chain that authenticates by a cookie: the
//     session the built-in cookie session (EnableSessionCookie) published,
//     or the one a consumer's CookieAuthenticator passed to CheckCSRFToken
//     and that call accepted, while it is still the request's session. A
//     session any other interceptor published, a header authenticator's
//     among them, is no cookie session, and is refused with 401;
//   - an access token a resource server accepted from a FromProvider source,
//     carrying the administration scope (WithAdminTokenScope), else 403 with
//     an insufficient_scope challenge. Its active role is the user's primary
//     grant: the token path cannot use a switched role. Who may obtain the
//     scope is the provider's client registration: register it on
//     first-party administration clients only. A token of a FromIssuer or
//     FromIntrospection source is refused with 401, whatever principal its
//     claims map to;
//   - a session reference or signed session bearer, only with
//     WithAdminSessionBearer, and never on a chain that confines session
//     references (WithSessionBearerRequests);
//
// and anything else, an API key, HTTP Basic or no credential, gets 401. The
// caller's active role must then be a super role whose name is not blank,
// else 403 with admin.EscalationError{Rule: admin.RuleSuperActor} and an
// event.AdminAccessDenied; a consumer's added requirements are judged next
// (WithAdminOperation). A write needs a sign-in, or a token auth_time, within
// the recency window (WithAdminRecency): a stale session gets
// *ReauthenticationRequiredError (403), a stale token or one without auth_time
// *InsufficientUserAuthenticationError (401, with max_age).
//
// The routes run inside every gate the chain enables, so a session that owes a
// second factor, a password change, an enrolment or a recovery gets that
// gate's refusal, and before the authorization stage: the consumer's
// authorization rules never judge them.
//
// Construction fails with an error matching ErrConfig when:
//   - a service of deps is missing, or reports a store without the write
//     guards on (Guards().Enabled);
//   - Users revokes no session, or, on a chain with EnableOIDCProvider, no
//     provider grant;
//   - the chain authenticates by a cookie and has opted out of CSRF protection
//     (WithoutCSRFProtection) or of the security headers
//     (WithoutSecurityHeaders);
//   - a CSRF exemption (WithCSRFExemption) covers an administration
//     operation under any spelling: its method matches, and its path, each
//     segment percent-decoded once, meets the operation's path, so
//     "/admin/%75sers" is refused like "/admin/users". The exemption matches
//     the path as sent, the fixed routes match the decoded path, and the
//     router a consumer puts behind the chain may decode as well;
//   - the chain offers no credential the endpoints admit: a cookie session, an
//     access token of a FromProvider source whose resource server covers every
//     administration path, or a session bearer admitted by
//     WithAdminSessionBearer;
//   - an option is given a value it refuses, as its godoc states;
//   - an administration route collides with another endpoint of the chain;
//   - the option is given twice.
//
// Origins the consumer trusts for CSRF (WithCSRFTrustedOrigins, or the CORS
// origins trusted for CSRF by default) are trusted for administration writes
// too. A narrower administration surface is the isolation pattern: serve it
// from a second chain that trusts fewer origins.
//
// # The token path
//
// An access token reaches the routes only where a resource server with a
// FromProvider source covers the whole administration prefix; elsewhere the
// token is refused as it is for any route, and without such coverage the
// token path is simply unavailable. A FromProvider source is key-bound
// (FromProvider refuses WithUnboundTokens), and construction pins that. The
// token path has no switched role: the active role is the user's primary
// grant. The administration scope (WithAdminTokenScope, "scrty:admin" by
// default) is obtained by a client whose registration at the provider lists
// it, which scrty does not check at construction: register it on first-party
// administration clients only, because a super administrator's consent to
// any other client that holds it grants that client the routes.
//
// # Composed chains
//
// The marks that identify a cookie caller and a session-bearer caller are one
// per request. When one chain is composed inside another, the inner chain
// admits the session the outer chain's built-in bearer authenticated (see
// WithAdminSessionBearer), and one the outer chain's cookie authenticator
// marked after an outer WithoutCSRFProtection: the inner chain's own CSRF
// layer still judges Fetch Metadata and Origin on an unsafe request, but no
// token. Whoever composes the chains has opted in to both.
//
// # The isolation pattern
//
// The routes can instead run on a second chain the application mounts on an
// internal listener, which scrty does not provide as an API. That chain
// serves TLS, because the __Host- cookie is Secure and is never sent over
// plain HTTP; signs administrators in under its own cookie name
// (WithSessionCookieName), because ports do not separate cookies on one host;
// sets framing-forbidding security headers; and builds its limiters from a
// factory of its own. A factory over shared storage (PostgreSQL, Redis) keys
// its counters by namespace alone, so two chains built from one such factory
// merge their per-source counters; the in-memory default gives each chain its
// own. Authorization runs on either chain: network location is no
// credential, and there is no trusted-network bypass. See
// ExampleEnableAdminEndpoints_isolated.
//
// The user and role listings, and the sign-in listing of WithAdminSessionView,
// are charged to a per-administrator budget, which by default counts in this
// process only (WithAdminListLimiter).
func EnableAdminEndpoints(deps AdminDeps, opts ...AdminOption) Option {
	return func(c *config) error {
		a := &adminFeature{deps: deps, cfg: newAdminConfig()}

		for _, opt := range opts {
			if opt == nil {
				continue
			}

			if err := opt(&a.cfg); err != nil {
				return err
			}
		}

		if err := eachInterceptor(c, func(*adminFeature) error {
			return newConfigError("%s was given twice; one chain has one set of administration endpoints", optionAdmin)
		}); err != nil {
			return err
		}

		c.enable(optionAdmin, func() error {
			if err := a.check(c); err != nil {
				return err
			}

			return a.settleGate(c)
		})
		c.register(a, OrderAdminEndpoints)
		c.register(adminNoStore{a: a}, OrderAdminEndpointsNoStore)
		c.wire(func(ch *Chain) {
			a.gate.chain = ch

			// The client-resolution and path refusals run no interceptor, so
			// the no-store step is applied to them here as well.
			ch.refusalSteps = append(ch.refusalSteps, a.markNoStore)
		})

		return nil
	}
}

// adminFeature answers the administration endpoints and passes every other
// request through.
//
// A request on an administration path is judged in the check order. The
// chain has already judged the steps that are not the feature's own: path
// canonicalisation (the chain's entry), authentication (the bearers), the
// gates and CSRF (their slots). Intercept then judges, in order:
//
//  1. the method (405), here;
//  2. the caller gate: a cookie session, a covering provider token with the
//     scope, or an admitted session bearer, else 401 or 403 insufficient_scope;
//  3. the super-role check (403, admin.RuleSuperActor);
//  4. the consumer's added requirements (WithAdminOperation), with the
//     chain's authorizer published first;
//  5. recency on writes;
//  6. the list budget on list routes;
//
// and only then hands the request to the operation's handler, which reads the
// body and If-Match and calls the service. Steps 2 to 5 are judge's
// (admin_gate.go); step 6 is the listing handlers' own.
type adminFeature struct {
	deps AdminDeps
	cfg  adminConfig

	// paths are the administration paths, resolved under the base path, each
	// with the operations it serves. They are built by resolvePaths and never
	// written after.
	paths []adminPath

	// handlers holds the handler of every operation, by identifier. It is
	// built by check, which refuses an operation with none.
	handlers map[string]adminHandler

	// list is the listing budget, settled by check: the consumer's charger,
	// the default in-memory limiter, or nil when WithoutAdminListLimit turned
	// it off.
	list ratelimit.Charger

	// gate is what judge reads of the chain, settled once the construction
	// checks pass (settleGate) and wired with the chain.
	gate adminGate
}

// adminOperation is one administration operation: its identifier, the method
// it answers, its path's segments under the prefix (a literal or a {name}
// parameter each), and the path its methods declare they share.
type adminOperation struct {
	id       string
	method   string
	segments []string
	shares   string

	// write marks an operation that changes state: it needs a recent
	// sign-in, and, on an existing record, If-Match.
	write bool

	// listing marks an operation charged to the listing budget.
	listing bool

	// optIn names the AdminOption that serves an operation outside the
	// inventory (adminOptInOperations); it is empty for the inventory's.
	optIn string
}

// The paths the administration operations declare they share, one per path
// served by more than one method.
const (
	adminSharedUsers       = "scrty.admin.users"
	adminSharedUser        = "scrty.admin.user"
	adminSharedRoles       = "scrty.admin.roles"
	adminSharedRole        = "scrty.admin.role"
	adminSharedAssignments = "scrty.admin.assignments"
)

// adminOperations is every administration operation, in the order of the
// operation inventory: users, then roles, then assignments.
var adminOperations = [...]adminOperation{
	{
		id:       OperationAdminUsersList,
		method:   http.MethodGet,
		segments: []string{"users"},
		shares:   adminSharedUsers,
		listing:  true,
	},
	{
		id:       OperationAdminUsersCreate,
		method:   http.MethodPost,
		segments: []string{"users"},
		shares:   adminSharedUsers,
		write:    true,
	},
	{
		id:       OperationAdminUsersGet,
		method:   http.MethodGet,
		segments: []string{"users", "{id}"},
		shares:   adminSharedUser,
	},
	{
		id:       OperationAdminUsersUpdate,
		method:   http.MethodPatch,
		segments: []string{"users", "{id}"},
		shares:   adminSharedUser,
		write:    true,
	},
	{
		id:       OperationAdminUsersDeactivate,
		method:   http.MethodPost,
		segments: []string{"users", "{id}", "deactivate"},
		write:    true,
	},
	{
		id:       OperationAdminUsersReactivate,
		method:   http.MethodPost,
		segments: []string{"users", "{id}", "reactivate"},
		write:    true,
	},
	{
		id:       OperationAdminUsersDelete,
		method:   http.MethodDelete,
		segments: []string{"users", "{id}"},
		shares:   adminSharedUser,
		write:    true,
	},
	{
		id:       OperationAdminRolesList,
		method:   http.MethodGet,
		segments: []string{"roles"},
		shares:   adminSharedRoles,
		listing:  true,
	},
	{
		id:       OperationAdminRolesCreate,
		method:   http.MethodPost,
		segments: []string{"roles"},
		shares:   adminSharedRoles,
		write:    true,
	},
	{
		id:       OperationAdminRolesGet,
		method:   http.MethodGet,
		segments: []string{"roles", "{name}"},
		shares:   adminSharedRole,
	},
	{
		id:       OperationAdminRolesUpdate,
		method:   http.MethodPatch,
		segments: []string{"roles", "{name}"},
		shares:   adminSharedRole,
		write:    true,
	},
	{
		id:       OperationAdminRolesDelete,
		method:   http.MethodDelete,
		segments: []string{"roles", "{name}"},
		shares:   adminSharedRole,
		write:    true,
	},
	{
		id:       OperationAdminAssignmentsList,
		method:   http.MethodGet,
		segments: []string{"users", "{id}", "roles"},
		shares:   adminSharedAssignments,
	},
	{
		id:       OperationAdminAssignmentsAdd,
		method:   http.MethodPost,
		segments: []string{"users", "{id}", "roles"},
		shares:   adminSharedAssignments,
		write:    true,
	},
	{
		id:       OperationAdminAssignmentsRemove,
		method:   http.MethodDelete,
		segments: []string{"users", "{id}", "roles", "{grantID}"},
		write:    true,
	},
	{
		id:       OperationAdminAssignmentsPrimary,
		method:   http.MethodPost,
		segments: []string{"users", "{id}", "roles", "{grantID}", "primary"},
		write:    true,
	},
}

// adminPasswordResetOperation is the reset trigger, served only with
// WithAdminPasswordReset. It is a write, for its recency, though it writes no
// versioned record: its handler reads no If-Match.
var adminPasswordResetOperation = adminOperation{
	id:       OperationAdminUsersPasswordReset,
	method:   http.MethodPost,
	segments: []string{"users", "{id}", "password-reset"},
	write:    true,
	optIn:    "WithAdminPasswordReset",
}

// adminOptInOperations is every operation outside the inventory, each served
// only when its option (adminOperation.optIn) is given. It is named whether or
// not the option was, since options apply in order; construction refuses a
// requirement on one the endpoints do not serve (checkRequirements).
var adminOptInOperations = [...]*adminOperation{&adminSessionsOperation, &adminPasswordResetOperation}

// match is how the operation's path is matched: exactly when it reads no
// parameter, as a template otherwise.
func (op *adminOperation) match() PathMatch {
	for _, seg := range op.segments {
		if isTemplateParam(seg) {
			return MatchTemplate
		}
	}

	return MatchExact
}

// adminPath is one administration path and the operations served there.
type adminPath struct {
	// path is resolved under the base path; for a template it holds its
	// {name} parameters.
	path  string
	match PathMatch
	ops   []*adminOperation
}

// operation is the operation p serves in method, and nil for none.
func (p *adminPath) operation(method string) *adminOperation {
	for _, op := range p.ops {
		if op.method == method {
			return op
		}
	}

	return nil
}

// allow is the methods p serves, for an Allow header.
func (p *adminPath) allow() string {
	methods := make([]string, len(p.ops))
	for i, op := range p.ops {
		methods[i] = op.method
	}

	return strings.Join(methods, ", ")
}

// adminCall is what a handler is handed: the operation the request names and
// the values of its path parameters, in path order ({id}, then {grantID}).
type adminCall struct {
	op     *adminOperation
	params []string
}

// adminHandler answers one administration operation once every check before
// it has passed (see adminFeature). It reads the body and If-Match itself,
// writes the answer and returns nil, or returns the refusal.
type adminHandler func(ex *Exchange, call adminCall) error

// operationHandlers is the handler of every operation, by operation id: the
// user, role and assignment handlers together, and the session view's and the
// reset trigger's when they are served. The inventory is pinned by
// admin_handlers_cover_internal_test.go; the opt-in handlers by the
// construction-time refusal and TestChainEndpoints_EveryEntryIsAnswered. An
// operation without a handler is a programming error, not a runtime case, and
// construction refuses it.
func (a *adminFeature) operationHandlers() map[string]adminHandler {
	handlers := make(map[string]adminHandler, len(adminOperations)+len(adminOptInOperations))

	maps.Copy(handlers, a.userHandlers())
	maps.Copy(handlers, a.roleHandlers())
	maps.Copy(handlers, a.assignmentHandlers())
	maps.Copy(handlers, a.sessionHandlers())
	maps.Copy(handlers, a.passwordResetHandlers())

	return handlers
}

// operations is every operation the endpoints serve: the inventory
// (adminOperations), then the opt-in ones the options turned on, in that
// order. Construction, routing and the declaration all read it, so an opt-in
// operation is served, declared and judged exactly as the inventory's are.
func (a *adminFeature) operations() []*adminOperation {
	ops := make([]*adminOperation, 0, len(adminOperations)+len(adminOptInOperations))

	for i := range adminOperations {
		ops = append(ops, &adminOperations[i])
	}

	if a.cfg.sessions != nil {
		ops = append(ops, &adminSessionsOperation)
	}

	if a.cfg.resets != nil {
		ops = append(ops, &adminPasswordResetOperation)
	}

	return ops
}

// resolvePaths places the endpoints under base and builds the paths they
// match, grouping the operations that share one.
func (a *adminFeature) resolvePaths(base string) {
	a.cfg.prefix.resolve(base)
	a.paths = a.paths[:0]

	for _, op := range a.operations() {
		path := withTemplate(a.cfg.prefix.at(), op.segments...)

		j := slices.IndexFunc(a.paths, func(p adminPath) bool { return p.path == path })
		if j < 0 {
			a.paths = append(a.paths, adminPath{path: path, match: op.match(), ops: []*adminOperation{op}})

			continue
		}

		a.paths[j].ops = append(a.paths[j].ops, op)
	}
}

// declaredPaths reports the prefix the consumer set.
func (a *adminFeature) declaredPaths() []declaredPath { return declarations(a.cfg.prefix) }

// endpoints declares every administration operation served (operations).
func (a *adminFeature) endpoints() []Endpoint {
	ops := a.operations()
	eps := make([]Endpoint, 0, len(ops))

	for _, op := range ops {
		e := declare(optionAdmin, "WithAdminPrefix", op.id, withTemplate(a.cfg.prefix.at(), op.segments...),
			op.match(), OtherMethodsRefused, RequiresSessionOrBearer, op.method)
		e.SharesPath = op.shares

		eps = append(eps, e)
	}

	return eps
}

// under reports whether path is the prefix or below it.
func (a *adminFeature) under(path string) bool {
	return underPrefix(path, a.cfg.prefix.at())
}

// markNoStore sets Cache-Control: no-store on a response to a request under
// the prefix.
func (a *adminFeature) markNoStore(ex *Exchange) {
	if a.under(ex.Request.Path()) {
		ex.Writer.SetHeader("Cache-Control", "no-store")
	}
}

// adminNoStore marks every response under the prefix Cache-Control: no-store,
// from an outer slot, so a refusal no administration route wrote is not cached
// either.
type adminNoStore struct {
	a *adminFeature
}

// Intercept marks a request under the prefix and passes every request on.
func (n adminNoStore) Intercept(ex *Exchange, next Next) error {
	n.a.markNoStore(ex)

	return next(ex)
}

// route reports the administration path the request names, with its
// parameter values, and nil when it names none. An exact path is compared
// with the decoded path, a template with the path as sent (templateMatch), as
// the inventory declares. A template value the chain's entry would have
// refused is refused here too, with ErrMalformedRequest.
func (a *adminFeature) route(r Request) (*adminPath, []string, error) {
	if !a.under(r.Path()) {
		return nil, nil, nil
	}

	for i := range a.paths {
		p := &a.paths[i]

		if p.match == MatchExact {
			if r.Path() == p.path {
				return p, nil, nil
			}

			continue
		}

		values, ok, err := templateMatch(p.path, r.EscapedPath())

		switch {
		case err != nil:
			return nil, nil, err
		case ok:
			return p, values, nil
		}
	}

	return nil, nil, nil
}

// Intercept answers the administration endpoints and passes everything else
// through.
func (a *adminFeature) Intercept(ex *Exchange, next Next) error {
	p, params, err := a.route(ex.Request)

	switch {
	case err != nil:
		return err
	case p == nil:
		return next(ex)
	}

	// Set first, so every answer, a refusal included, is never cached.
	ex.Writer.SetHeader("Cache-Control", "no-store")

	op := p.operation(ex.Request.Method())
	if op == nil {
		ex.Writer.SetHeader("Allow", p.allow())
		ex.Writer.WriteHeader(http.StatusMethodNotAllowed)

		return nil
	}

	return a.serve(ex, adminCall{op: op, params: params})
}

// serve judges the request in the check order (judge: the caller and its scope,
// the super role, the added requirements, recency on writes) and only then
// hands it to the operation's handler. Nothing of the request's body has been
// read by then.
func (a *adminFeature) serve(ex *Exchange, call adminCall) error {
	if err := a.judge(ex, call); err != nil {
		return err
	}

	return a.handlers[call.op.id](ex, call)
}
