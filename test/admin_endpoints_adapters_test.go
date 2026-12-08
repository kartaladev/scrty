package test_test

// TestAdminEndpointsAdapters is a stateful script, not a table of independent
// rows: each step changes the database the next one reads, and the same script
// runs once per adapter, each over a database of its own. The reference run is
// net/http's; gin and fiber are compared with it step by step.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v3"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
	"github.com/kartaladev/scrty/httpsec/ginsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/store/migrate"
	"github.com/kartaladev/scrty/store/sqlstore"
	"github.com/kartaladev/scrty/test"
	httpsecconformance "github.com/kartaladev/scrty/test/httpsecconformance"
	"github.com/kartaladev/scrty/token/onetime"
)

const (
	// adminAdaptersOrigin is where every request comes from: the cookie
	// session of a chain is a same-origin one.
	adminAdaptersOrigin = "https://app.example.com"

	adminAdaptersPeer = "203.0.113.7"

	// adminAdaptersListBudget is how many listings one administrator may make
	// before the list budget answers 429.
	adminAdaptersListBudget = 3

	// adminAdaptersListWindow is the window of the list budget: a spent budget
	// answers Retry-After for exactly this long.
	adminAdaptersListWindow = time.Hour
)

// The callers of the script are users, named by username. root holds the
// super role ops, boss the super role sec, alice and carl the role help; the
// gate users hold nothing until a step gives them a role.
const (
	callerSuper  = "root"
	callerMember = "alice"
	callerBoss   = "boss"
)

var (
	adminAdaptersEpoch = time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

	// adminAdaptersGates are the callers of the last-super rows, one each: a
	// gate user is made a holder of ops just before its row and stops being
	// one between the HTTP check and the write.
	adminAdaptersGates = []string{"gate1", "gate2", "gate3", "gate4", "gate5"}

	// adminAdaptersWrites are the operations whose requirement is the hook of
	// a step (see adminAdaptersWorld.hook).
	adminAdaptersWrites = []string{
		httpsec.OperationAdminUsersCreate, httpsec.OperationAdminUsersUpdate, httpsec.OperationAdminUsersDeactivate,
		httpsec.OperationAdminUsersReactivate, httpsec.OperationAdminUsersDelete,
		httpsec.OperationAdminRolesCreate, httpsec.OperationAdminRolesUpdate, httpsec.OperationAdminRolesDelete,
		httpsec.OperationAdminAssignmentsAdd, httpsec.OperationAdminAssignmentsRemove, httpsec.OperationAdminAssignmentsPrimary,
		httpsec.OperationAdminUsersPasswordReset,
	}
)

// adminAdaptersResetUser is the one seeded user with a verified email, whose
// password reset the reset trigger queues. The trigger budget allows one
// trigger per user within adminAdaptersListWindow, so a second answers 429
// with the same Retry-After as the list budget.
const adminAdaptersResetUser = "dora"

// adminAdaptersWorld is one adapter's deployment: a migrated database, the
// database/sql identity store with write guards as the store of the three
// administration services, and a cookie chain serving the administration
// endpoints. The chain loads the signed-in user through a second handle on
// the same database, so closing the services' handle is an outage of the
// administration store alone.
type adminAdaptersWorld struct {
	svcDB *sql.DB
	clk   *clockwork.FakeClock

	// sender receives the reset trigger's messages.
	sender *prSender
	ctx    context.Context //nolint:containedctx // the seeding actor's context, held for the script's life

	users       *admin.Users
	roles       *admin.Roles
	assignments *admin.Assignments

	chain *httpsec.Chain

	// ids maps a username to the stored user's identifier.
	ids map[string]identity.UserID

	// signIns maps a username to the session the user signed in with.
	signIns map[string]*session.Session

	// hookMu guards hook, the one action the next administration write runs
	// after the HTTP checks and before the service is called.
	hookMu sync.Mutex
	hook   func(ctx context.Context) error

	// refusalMu guards refusals, the errors the net/http chain answered since
	// the last takeRefusals (see refuse).
	refusalMu sync.Mutex
	refusals  []error

	// down says the administration store's handle was closed.
	down bool
}

// refuse is the net/http chain's error handler. It answers what the default
// does, the status StatusForError gives and no body, and records the error, so
// the reference run can say which rule a refusal came from: the default answer
// is a bare status. gin and fiber ignore the option and answer as their
// adapters do, so the comparison still holds the default against them.
func (w *adminAdaptersWorld) refuse(rw http.ResponseWriter, _ *http.Request, err error) {
	w.refusalMu.Lock()
	w.refusals = append(w.refusals, err)
	w.refusalMu.Unlock()

	rw.WriteHeader(httpsec.StatusForError(err))
}

// takeRefusals returns the errors recorded since the last call.
func (w *adminAdaptersWorld) takeRefusals() []error {
	w.refusalMu.Lock()
	defer w.refusalMu.Unlock()

	errs := w.refusals
	w.refusals = nil

	return errs
}

// hookPending says an armed hook has not run yet.
func (w *adminAdaptersWorld) hookPending() bool {
	w.hookMu.Lock()
	defer w.hookMu.Unlock()

	return w.hook != nil
}

// runHook is the requirement WithAdminOperation gives every write. It is
// judged after the super-role check and before the service writes, so what
// the armed hook changes in the store lands between the HTTP check and the
// write. Unarmed, it passes.
//
// The hook models a demotion or a grant removal between the HTTP check and
// the service call, run sequentially. A race inside the store's own
// transaction is the store tests' (admin-write-guards), not this script's.
func (w *adminAdaptersWorld) runHook(context.Context) error {
	w.hookMu.Lock()
	h := w.hook
	w.hook = nil
	w.hookMu.Unlock()

	if h == nil {
		return nil
	}

	// The hook acts as the world's seeding actor, never as the request's caller,
	// so it runs on the world's context rather than the one the service passed.
	return h(w.ctx) //nolint:contextcheck // runs as the seeding actor, not the caller
}

func (w *adminAdaptersWorld) arm(h func(ctx context.Context) error) {
	w.hookMu.Lock()
	defer w.hookMu.Unlock()

	w.hook = h
}

func newAdminAdaptersWorld(t *testing.T) *adminAdaptersWorld {
	t.Helper()

	ss, is := migrate.SecurityState(), migrate.Identity()
	conn := test.RunTestPostgres(t,
		test.WithTestPostgresMigrations(ss.FS(), ss.Dir, ss.VersionTable),
		test.WithTestPostgresMigrations(is.FS(), is.Dir, is.VersionTable),
	)

	svcDB, err := sql.Open("pgx", conn.DSN)
	require.NoError(t, err)
	t.Cleanup(func() { _ = svcDB.Close() })

	clk := clockwork.NewFakeClockAt(adminAdaptersEpoch)
	quiet := sqlstore.WithLogger(slog.New(slog.DiscardHandler))

	guarded, err := sqlstore.NewIdentityStore(svcDB, sqlstore.WithClock(clk), sqlstore.WithWriteGuards(), quiet)
	require.NoError(t, err)

	loader, err := sqlstore.NewIdentityStore(conn.DB, sqlstore.WithClock(clk), quiet)
	require.NoError(t, err)

	sessions, err := session.New(session.WithClock(clk),
		session.WithStore(must.Must(session.NewMemoryStore(session.WithMemoryStoreClock(clk)))))
	require.NoError(t, err)

	w := &adminAdaptersWorld{
		svcDB: svcDB, clk: clk, ctx: admin.WithSystemActor(t.Context(), "adapters-seed"),
		ids: map[string]identity.UserID{}, signIns: map[string]*session.Session{},
	}

	w.sender = &prSender{}

	policy, err := password.NewPolicy(password.WithClock(clk))
	require.NoError(t, err)

	triggerBudget, err := ratelimit.NewMemoryLimiter(1, adminAdaptersListWindow, ratelimit.WithMemoryLimiterClock(clk))
	require.NoError(t, err)

	resets, err := passwordreset.New(passwordreset.Deps{
		Users:      guarded,
		Policy:     policy,
		Tokens:     must.Must(onetime.NewMemoryStore(onetime.WithMemoryStoreClock(clk))),
		Sender:     w.sender,
		LinkOrigin: adminAdaptersOrigin,
		Sessions:   sessions,
	},
		passwordreset.WithClock(clk),
		passwordreset.WithoutGrantRevocation(),
		passwordreset.WithLogger(slog.New(slog.DiscardHandler)),
		passwordreset.WithTriggerTargetLimit(triggerBudget, adminAdaptersListWindow),
	)
	require.NoError(t, err)

	w.users, err = admin.NewUsers(guarded, admin.WithSessionRevocation(sessions),
		admin.WithEmailChangeNotice(resets.EmailChangeNotifier()))
	require.NoError(t, err)

	w.roles, err = admin.NewRoles(guarded)
	require.NoError(t, err)

	w.assignments, err = admin.NewAssignments(guarded)
	require.NoError(t, err)

	w.seed(t)

	for name, id := range w.ids {
		w.signIns[name], err = sessions.Create(t.Context(), id,
			session.WithFirstFactor(factor.Password), session.WithCSRFToken())
		require.NoError(t, err)
	}

	budget, err := ratelimit.NewMemoryLimiter(adminAdaptersListBudget, adminAdaptersListWindow, ratelimit.WithMemoryLimiterClock(clk))
	require.NoError(t, err)

	// The sign-in view reads the chain's own session manager: the sessions the
	// users signed in with above.
	adminOpts := []httpsec.AdminOption{
		httpsec.WithAdminListLimiter(budget, adminAdaptersListWindow),
		httpsec.WithAdminSessionView(sessions),
		httpsec.WithAdminPasswordReset(resets),
	}
	for _, op := range adminAdaptersWrites {
		adminOpts = append(adminOpts, httpsec.WithAdminOperation(op, w.runHook))
	}

	w.chain, err = httpsec.New(
		httpsec.WithClock(clk),
		httpsec.WithLogger(slog.New(slog.DiscardHandler)),
		httpsec.WithErrorHandler(w.refuse),
		httpsec.EnableCSRFProtection(),
		httpsec.EnableSessionCookie(httpsec.SessionBearerDeps{Sessions: sessions, Users: loader}),
		httpsec.EnableSecurityHeaders(),
		httpsec.EnableAdminEndpoints(
			httpsec.AdminDeps{Users: w.users, Roles: w.roles, Assignments: w.assignments}, adminOpts...),
	)
	require.NoError(t, err)

	return w
}

// seed stores the roles and users the script acts on. The clock moves a
// second between records, so their times differ and every world orders them
// alike.
//
//   - roles ops and sec (super), help and spare (not super);
//   - root holds ops, boss holds sec, alice and carl hold help, each as the
//     primary grant; the gate users hold no role;
//   - dora holds no role and has a verified email, for the reset trigger.
func (w *adminAdaptersWorld) seed(t *testing.T) {
	t.Helper()

	for _, r := range []admin.Role{
		{Name: "ops", DisplayName: "Operations", SuperRole: true},
		{Name: "sec", DisplayName: "Security", SuperRole: true},
		{Name: "help", DisplayName: "Help desk"},
		{Name: "spare", DisplayName: "Spare"},
	} {
		w.clk.Advance(time.Second)

		_, err := w.roles.Create(w.ctx, r)
		require.NoError(t, err)
	}

	holders := []struct{ name, role string }{{"root", "ops"}, {"boss", "sec"}, {"alice", "help"}, {"carl", "help"}}
	for _, g := range adminAdaptersGates {
		holders = append(holders, struct{ name, role string }{g, ""})
	}

	holders = append(holders, struct{ name, role string }{adminAdaptersResetUser, ""})

	for _, u := range holders {
		w.clk.Advance(time.Second)

		nu := admin.NewUser{Username: u.name, Name: strings.ToUpper(u.name[:1]) + u.name[1:]}
		if u.name == adminAdaptersResetUser {
			nu.Email, nu.EmailVerifiedAt = adminAdaptersResetUser+"@example.com", w.clk.Now()
		}

		created, err := w.users.Create(w.ctx, nu)
		require.NoError(t, err)

		w.ids[u.name] = created.ID

		if u.role == "" {
			continue
		}

		_, err = w.assignments.Add(w.ctx, created.ID, created.Version, admin.Assignment{Role: u.role, Primary: true})
		require.NoError(t, err)
	}
}

// setSuper makes the role super or not, as a system actor.
func (w *adminAdaptersWorld) setSuper(ctx context.Context, role string, super bool) error {
	r, err := w.roles.Get(ctx, role)
	if err != nil {
		return err
	}

	if r.SuperRole == super {
		return nil
	}

	_, err = w.roles.Update(ctx, role, r.Version, admin.RoleChange{SuperRole: &super})

	return err
}

// give makes user hold role, as the primary grant.
func (w *adminAdaptersWorld) give(ctx context.Context, user, role string) error {
	u, err := w.users.Get(ctx, w.ids[user])
	if err != nil {
		return err
	}

	_, err = w.assignments.Add(ctx, u.ID, u.Version, admin.Assignment{Role: role, Primary: true})

	return err
}

// take removes the grant of role from user.
func (w *adminAdaptersWorld) take(ctx context.Context, user, role string) error {
	u, err := w.users.Get(ctx, w.ids[user])
	if err != nil {
		return err
	}

	for _, g := range u.Roles {
		if g.Name == role {
			_, err = w.assignments.Remove(ctx, u.ID, u.Version, g.ID)

			return err
		}
	}

	return fmt.Errorf("%s holds no %s", user, role)
}

// user returns the stored user named name, looked up through the service so a
// user the script created is found too.
func (w *adminAdaptersWorld) user(t *testing.T, name string) admin.User {
	t.Helper()

	if id, ok := w.ids[name]; ok {
		u, err := w.users.Get(w.ctx, id)
		require.NoError(t, err)

		return u
	}

	page, err := w.users.List(w.ctx, admin.UserFilter{Search: name})
	require.NoError(t, err)

	for _, u := range page.Users {
		if u.Username == name {
			w.ids[name] = u.ID

			return u
		}
	}

	require.FailNow(t, "no such user", name)

	return admin.User{}
}

// idOf is the identifier of the user named name, from what the world already
// knows when it can, so a path can be built for a store that is down.
func (w *adminAdaptersWorld) idOf(t *testing.T, name string) identity.UserID {
	t.Helper()

	if id, ok := w.ids[name]; ok {
		return id
	}

	return w.user(t, name).ID
}

// grant returns the identifier of the grant of role the user holds.
func (w *adminAdaptersWorld) grant(t *testing.T, user, role string) string {
	t.Helper()

	for _, g := range w.user(t, user).Roles {
		if g.Name == role {
			return g.ID
		}
	}

	require.FailNow(t, "no such grant", "%s holds no %s", user, role)

	return ""
}

func (w *adminAdaptersWorld) userTag(t *testing.T, name string) string {
	t.Helper()

	return fmt.Sprintf(`"%d"`, w.user(t, name).Version)
}

func (w *adminAdaptersWorld) roleTag(t *testing.T, name string) string {
	t.Helper()

	r, err := w.roles.Get(w.ctx, name)
	require.NoError(t, err)

	return fmt.Sprintf(`"%d"`, r.Version)
}

// adminAdaptersStep is one request of the script. Every func is called when
// the step runs, so it sees the state the steps before it left.
type adminAdaptersStep struct {
	name   string
	caller string
	method string
	path   func(t *testing.T, w *adminAdaptersWorld) string

	// body is the JSON body, "" for none.
	body func(t *testing.T, w *adminAdaptersWorld) string

	// ifMatch is the If-Match header, "" for none.
	ifMatch func(t *testing.T, w *adminAdaptersWorld) string

	// noCSRF sends the request without the CSRF token.
	noCSRF bool

	// before arranges state before the request is made.
	before func(t *testing.T, w *adminAdaptersWorld)

	// during arms a change of the store that happens after the HTTP checks of
	// the request and before the service writes (see adminAdaptersWorld.hook).
	during func(ctx context.Context, w *adminAdaptersWorld) error

	// want is the status the reference run must answer, so a step that does
	// not provoke what its name says fails the script, not just a comparison.
	want int

	// wantCause is the error the reference run's refusal must match, so two
	// rows that answer alike (the 403s, the 409s) are told apart by what
	// refused them. nil is a step the chain does not refuse, or an outage,
	// whose error must match none of the library's own sentinels.
	wantCause error

	// wantRule is the rule of the admin.EscalationError the refusal carries,
	// for a wantCause of admin.ErrEscalation.
	wantRule admin.EscalationRule
}

func lit(s string) func(*testing.T, *adminAdaptersWorld) string {
	return func(*testing.T, *adminAdaptersWorld) string { return s }
}

func userPath(user, suffix string) func(*testing.T, *adminAdaptersWorld) string {
	return func(t *testing.T, w *adminAdaptersWorld) string {
		t.Helper()

		return "/admin/users/" + string(w.idOf(t, user)) + suffix
	}
}

// grantPath is the path of the grant of role the user holds, plus suffix.
func grantPath(user, role, suffix string) func(*testing.T, *adminAdaptersWorld) string {
	return func(t *testing.T, w *adminAdaptersWorld) string {
		t.Helper()

		return "/admin/users/" + string(w.user(t, user).ID) + "/roles/" + w.grant(t, user, role) + suffix
	}
}

func userTag(user string) func(*testing.T, *adminAdaptersWorld) string {
	return func(t *testing.T, w *adminAdaptersWorld) string { return w.userTag(t, user) }
}

func roleTag(role string) func(*testing.T, *adminAdaptersWorld) string {
	return func(t *testing.T, w *adminAdaptersWorld) string { return w.roleTag(t, role) }
}

// firstTag is the version every record has the first time it is read in a
// store that is down and can no longer be asked.
var firstTag = lit(`"1"`)

// adminAdaptersStepsOf is the script. Its phases, in order, are the
// successes, the list budget, and the refusals: a non-super caller, a missing
// CSRF token, the caller's own record, a role demoted after the HTTP check, the
// last super-role holder and a store outage. A phase leaves the state the next
// one needs; the comments say which.
func adminAdaptersSteps() []adminAdaptersStep {
	const (
		get    = http.MethodGet
		post   = http.MethodPost
		patch  = http.MethodPatch
		del    = http.MethodDelete
		member = callerMember
		super  = callerSuper
	)

	steps := []adminAdaptersStep{
		// Phase 1: every route's success, as the super administrator root.
		{name: "success users list", caller: super, method: get, path: lit("/admin/users"), want: 200},
		{name: "success roles list", caller: super, method: get, path: lit("/admin/roles"), want: 200},
		{name: "success sessions list", caller: super, method: get, path: userPath("carl", "/sessions"), want: 200},
		{
			name: "success users create", caller: super, method: post, path: lit("/admin/users"),
			body: lit(`{"username":"newbie","name":"New Bie","email":"newbie@example.com"}`), want: 201,
		},
		{name: "success users get", caller: super, method: get, path: userPath("newbie", ""), want: 200},
		{
			name: "success users update", caller: super, method: patch, path: userPath("newbie", ""),
			body: lit(`{"name":"Newbie Renamed"}`), ifMatch: userTag("newbie"), want: 200,
		},
		{
			name: "success users deactivate", caller: super, method: post, path: userPath("newbie", "/deactivate"),
			ifMatch: userTag("newbie"), want: 200,
		},
		{
			name: "success users reactivate", caller: super, method: post, path: userPath("newbie", "/reactivate"),
			ifMatch: userTag("newbie"), want: 200,
		},
		{
			name: "success roles create", caller: super, method: post, path: lit("/admin/roles"),
			body: lit(`{"name":"auditors","display_name":"Auditors","labels":["finance"]}`), want: 201,
		},
		{name: "success roles get", caller: super, method: get, path: lit("/admin/roles/auditors"), want: 200},
		{
			name: "success roles update", caller: super, method: patch, path: lit("/admin/roles/auditors"),
			body: lit(`{"description":"reads the books"}`), ifMatch: roleTag("auditors"), want: 200,
		},
		{
			name: "success assignments add", caller: super, method: post, path: userPath("newbie", "/roles"),
			body: lit(`{"role":"help"}`), ifMatch: userTag("newbie"), want: 201,
		},
		{
			name: "success assignments add a second", caller: super, method: post, path: userPath("newbie", "/roles"),
			body: lit(`{"role":"spare"}`), ifMatch: userTag("newbie"), want: 201,
		},
		{name: "success assignments list", caller: super, method: get, path: userPath("newbie", "/roles"), want: 200},
		{
			name: "success assignments primary", caller: super, method: post, path: grantPath("newbie", "spare", "/primary"),
			ifMatch: userTag("newbie"), want: 204,
		},
		{
			name: "success assignments remove", caller: super, method: del, path: grantPath("newbie", "help", ""),
			ifMatch: userTag("newbie"), want: 204,
		},
		{
			name: "success roles delete", caller: super, method: del, path: lit("/admin/roles/auditors"),
			ifMatch: roleTag("auditors"), want: 204,
		},
		{
			name: "success users delete", caller: super, method: del, path: userPath("newbie", ""),
			ifMatch: userTag("newbie"), want: 204,
		},
		{
			name: "success users password-reset", caller: super, method: post,
			path: userPath(adminAdaptersResetUser, "/password-reset"), want: 202,
		},

		// The routes' own answers that are not refusals of who may administer.
		{
			name: "refused users update at a stale version", caller: super, method: patch, path: userPath("carl", ""),
			body: lit(`{"name":"Carl Two"}`), ifMatch: lit(`"99"`), want: 412, wantCause: admin.ErrStaleUpdate,
		},
		{
			name: "refused users update without If-Match", caller: super, method: patch, path: userPath("carl", ""),
			body: lit(`{"name":"Carl Two"}`), want: 428, wantCause: httpsec.ErrAdminPreconditionRequired,
		},
		{
			name: "refused users create with a taken username", caller: super, method: post, path: lit("/admin/users"),
			body: lit(`{"username":"carl"}`), want: 409, wantCause: admin.ErrAlreadyExists,
		},
		{
			name: "refused users create with a body that is no object", caller: super, method: post, path: lit("/admin/users"),
			body: lit(`["carl"]`), want: 400, wantCause: httpsec.ErrAdminMalformed,
		},
		{
			name: "refused users password-reset over the user's budget", caller: super, method: post,
			path: userPath(adminAdaptersResetUser, "/password-reset"), want: 429, wantCause: passwordreset.ErrTriggerLimited,
		},
		{
			name: "refused users password-reset without a verified email", caller: super, method: post,
			path: userPath("carl", "/password-reset"), want: 409, wantCause: passwordreset.ErrTriggerNotAllowed,
		},
		{
			name: "refused users password-reset with a body", caller: super, method: post,
			path: userPath("carl", "/password-reset"), body: lit(`{}`), want: 422, wantCause: httpsec.ErrAdminFieldRefused,
		},
		{
			name: "refused users password-reset of an unknown user", caller: super, method: post,
			path: lit("/admin/users/0192f1e2-3c4d-7e5f-8a9b-0c1d2e3f4a5b/password-reset"), want: 404, wantCause: admin.ErrNotFound,
		},

		// Phase 2: the list budget, spent by the three listings above (the
		// sign-in view is charged to the same budget).
		{name: "list budget users", caller: super, method: get, path: lit("/admin/users"), want: 429, wantCause: httpsec.ErrAdminListThrottled},
		{name: "list budget roles", caller: super, method: get, path: lit("/admin/roles"), want: 429, wantCause: httpsec.ErrAdminListThrottled},
		{name: "list budget sessions", caller: super, method: get, path: userPath("carl", "/sessions"), want: 429, wantCause: httpsec.ErrAdminListThrottled},
	}

	// Phase 3: a caller who is not a super administrator, on every route.
	for _, r := range []struct {
		route   string
		method  string
		path    func(*testing.T, *adminAdaptersWorld) string
		body    string
		ifMatch func(*testing.T, *adminAdaptersWorld) string
	}{
		{"users list", get, lit("/admin/users"), "", nil},
		{"users create", post, lit("/admin/users"), `{"username":"mallory"}`, nil},
		{"users get", get, userPath("carl", ""), "", nil},
		{"users update", patch, userPath("carl", ""), `{"name":"Carl Two"}`, userTag("carl")},
		{"users deactivate", post, userPath("carl", "/deactivate"), "", userTag("carl")},
		{"users reactivate", post, userPath("carl", "/reactivate"), "", userTag("carl")},
		{"users delete", del, userPath("carl", ""), "", userTag("carl")},
		{"roles list", get, lit("/admin/roles"), "", nil},
		{"roles create", post, lit("/admin/roles"), `{"name":"mallory-role"}`, nil},
		{"roles get", get, lit("/admin/roles/spare"), "", nil},
		{"roles update", patch, lit("/admin/roles/spare"), `{"description":"x"}`, roleTag("spare")},
		{"roles delete", del, lit("/admin/roles/spare"), "", roleTag("spare")},
		{"assignments list", get, userPath("carl", "/roles"), "", nil},
		{"sessions list", get, userPath("carl", "/sessions"), "", nil},
		{"assignments add", post, userPath("carl", "/roles"), `{"role":"spare"}`, userTag("carl")},
		{"assignments remove", del, grantPath("carl", "help", ""), "", userTag("carl")},
		{"assignments primary", post, grantPath("carl", "help", "/primary"), "", userTag("carl")},
		{"users password-reset", post, userPath("carl", "/password-reset"), "", nil},
	} {
		s := adminAdaptersStep{
			name: "non-super " + r.route, caller: member, method: r.method, path: r.path, ifMatch: r.ifMatch, want: 403,
			wantCause: admin.ErrEscalation, wantRule: admin.RuleSuperActor,
		}
		if r.body != "" {
			s.body = lit(r.body)
		}

		steps = append(steps, s)
	}

	// Phase 4: the CSRF token missing, on every write, as the super
	// administrator. The caller is judged after the token.
	for _, r := range adminAdaptersWriteRoutes("mallory", "mallory-role") {
		s := adminAdaptersStep{
			name: "csrf missing " + r.route, caller: super, method: r.method, path: r.path, ifMatch: r.ifMatch,
			noCSRF: true, want: 403, wantCause: httpsec.ErrCrossSiteRequest,
		}
		if r.body != "" {
			s.body = lit(r.body)
		}

		steps = append(steps, s)
	}

	// Phase 5: root on his own record, on every route that names a user.
	rootTag := userTag("root")

	steps = append(steps,
		adminAdaptersStep{
			name: "self users update", caller: super, method: patch, path: userPath("root", ""),
			body: lit(`{"name":"Root Two"}`), ifMatch: rootTag, want: 403, wantCause: admin.ErrEscalation, wantRule: admin.RuleSelf,
		},
		adminAdaptersStep{name: "self users deactivate", caller: super, method: post, path: userPath("root", "/deactivate"), ifMatch: rootTag, want: 403, wantCause: admin.ErrEscalation, wantRule: admin.RuleSelf},
		adminAdaptersStep{name: "self users reactivate", caller: super, method: post, path: userPath("root", "/reactivate"), ifMatch: rootTag, want: 403, wantCause: admin.ErrEscalation, wantRule: admin.RuleSelf},
		adminAdaptersStep{name: "self users delete", caller: super, method: del, path: userPath("root", ""), ifMatch: rootTag, want: 403, wantCause: admin.ErrEscalation, wantRule: admin.RuleSelf},
		adminAdaptersStep{
			name: "self assignments add", caller: super, method: post, path: userPath("root", "/roles"),
			body: lit(`{"role":"spare"}`), ifMatch: rootTag, want: 403, wantCause: admin.ErrEscalation, wantRule: admin.RuleSelf,
		},
		adminAdaptersStep{name: "self assignments remove", caller: super, method: del, path: grantPath("root", "ops", ""), ifMatch: rootTag, want: 403, wantCause: admin.ErrEscalation, wantRule: admin.RuleSelf},
		adminAdaptersStep{name: "self assignments primary", caller: super, method: post, path: grantPath("root", "ops", "/primary"), ifMatch: rootTag, want: 403, wantCause: admin.ErrEscalation, wantRule: admin.RuleSelf},
		adminAdaptersStep{name: "self users password-reset", caller: super, method: post, path: userPath("root", "/password-reset"), want: 403, wantCause: admin.ErrEscalation, wantRule: admin.RuleSelf},
	)

	// Phase 6: a role demoted between the HTTP check and the write. Root's
	// session says his active role ops is a super role, and the HTTP check
	// passes. Before the service writes, the hook demotes ops in the store, as
	// another administrator would; boss still holds the super role sec, so the
	// demotion is allowed. Only the store's own judgement of the actor, against
	// the role's stored flag, stops the write. Each row makes ops a super role
	// again first.
	demote := func(ctx context.Context, w *adminAdaptersWorld) error { return w.setSuper(ctx, "ops", false) }

	for _, r := range adminAdaptersWriteRoutes("stale-user", "stale-role") {
		s := adminAdaptersStep{
			name: "demoted " + r.route, caller: super, method: r.method, path: r.path, ifMatch: r.ifMatch,
			want: 403, wantCause: admin.ErrEscalation, wantRule: admin.RuleSuperActor, during: demote,
			before: func(t *testing.T, w *adminAdaptersWorld) {
				t.Helper()
				require.NoError(t, w.setSuper(w.ctx, "ops", true))
			},
		}
		if r.body != "" {
			s.body = lit(r.body)
		}

		steps = append(steps, s)
	}

	// Phase 7: the last super-role holder. boss, who holds sec, is made the
	// only holder: root stops being one before the first row. Each row's
	// administrator is a gate user who holds ops when the request is made (so
	// the HTTP check passes) and holds nothing when the service writes (the
	// hook takes the grant), so the write is not the self rule's and not a
	// removal of the last holder by the one who is it: the store sees one
	// holder, boss, and a write that would remove him.
	lastSuper := []struct {
		route   string
		method  string
		path    func(*testing.T, *adminAdaptersWorld) string
		body    string
		ifMatch func(*testing.T, *adminAdaptersWorld) string
	}{
		{"users deactivate", post, userPath("boss", "/deactivate"), "", userTag("boss")},
		{"users delete", del, userPath("boss", ""), "", userTag("boss")},
		{"assignments remove", del, grantPath("boss", "sec", ""), "", userTag("boss")},
		{"roles update", patch, lit("/admin/roles/sec"), `{"super_role":false}`, roleTag("sec")},
		{"roles delete forced", del, lit("/admin/roles/sec?force=true"), "", roleTag("sec")},
	}

	for i, r := range lastSuper {
		gate := adminAdaptersGates[i]

		s := adminAdaptersStep{
			name: "last super " + r.route, caller: gate, method: r.method, path: r.path, ifMatch: r.ifMatch, want: 409,
			wantCause: admin.ErrLastHolder,
			before: func(t *testing.T, w *adminAdaptersWorld) {
				t.Helper()

				require.NoError(t, w.setSuper(w.ctx, "ops", true))

				if i == 0 {
					require.NoError(t, w.take(w.ctx, "root", "ops"))
				}

				require.NoError(t, w.give(w.ctx, gate, "ops"))
			},
			during: func(ctx context.Context, w *adminAdaptersWorld) error { return w.take(ctx, gate, "ops") },
		}
		if r.body != "" {
			s.body = lit(r.body)
		}

		steps = append(steps, s)
	}

	// Phase 8: the administration store is down: the services' database handle
	// is closed before the first request, so every call of a service fails the
	// way an outage does, while the chain still signs the caller in through its
	// own handle. The caller is boss, the one super-role holder left.
	closeDB := func(t *testing.T, w *adminAdaptersWorld) {
		t.Helper()

		require.NoError(t, w.svcDB.Close())

		w.down = true
	}

	const (
		someUser  = "/admin/users/0192f1e2-3c4d-7e5f-8a9b-0c1d2e3f4a5b"
		someGrant = "/roles/0192f1e2-3c4d-7e5f-8a9b-0c1d2e3f4a5c"
	)

	for i, r := range []struct {
		route   string
		method  string
		path    func(*testing.T, *adminAdaptersWorld) string
		body    string
		ifMatch func(*testing.T, *adminAdaptersWorld) string
	}{
		{"users list", get, lit("/admin/users"), "", nil},
		{"users create", post, lit("/admin/users"), `{"username":"down-user"}`, nil},
		{"users get", get, userPath("carl", ""), "", nil},
		{"users update", patch, userPath("carl", ""), `{"name":"Carl Two"}`, firstTag},
		{"users deactivate", post, userPath("carl", "/deactivate"), "", firstTag},
		{"users reactivate", post, userPath("carl", "/reactivate"), "", firstTag},
		{"users delete", del, userPath("carl", ""), "", firstTag},
		{"roles list", get, lit("/admin/roles"), "", nil},
		{"roles create", post, lit("/admin/roles"), `{"name":"down-role"}`, nil},
		{"roles get", get, lit("/admin/roles/spare"), "", nil},
		{"roles update", patch, lit("/admin/roles/spare"), `{"description":"x"}`, firstTag},
		{"roles delete", del, lit("/admin/roles/spare"), "", firstTag},
		{"assignments list", get, userPath("carl", "/roles"), "", nil},
		{"sessions list", get, userPath("carl", "/sessions"), "", nil},
		{"assignments add", post, userPath("carl", "/roles"), `{"role":"spare"}`, firstTag},
		{"assignments remove", del, lit(someUser + someGrant), "", firstTag},
		{"assignments primary", post, lit(someUser + someGrant + "/primary"), "", firstTag},
		{"users password-reset", post, userPath("carl", "/password-reset"), "", nil},
	} {
		s := adminAdaptersStep{
			name: "outage " + r.route, caller: callerBoss, method: r.method, path: r.path, ifMatch: r.ifMatch, want: 500,
		}
		if r.body != "" {
			s.body = lit(r.body)
		}

		if i == 0 {
			s.before = closeDB
		}

		steps = append(steps, s)
	}

	return steps
}

// adminAdaptersWriteRoute is a write route as the refusal phases send it.
type adminAdaptersWriteRoute struct {
	route   string
	method  string
	path    func(*testing.T, *adminAdaptersWorld) string
	body    string
	ifMatch func(*testing.T, *adminAdaptersWorld) string
}

// adminAdaptersWriteRoutes is every write route, aimed at carl and the role
// spare, with newUser and newRole as the names a create asks for.
func adminAdaptersWriteRoutes(newUser, newRole string) []adminAdaptersWriteRoute {
	return []adminAdaptersWriteRoute{
		{"users create", http.MethodPost, lit("/admin/users"), `{"username":"` + newUser + `"}`, nil},
		{"users update", http.MethodPatch, userPath("carl", ""), `{"name":"Carl Two"}`, userTag("carl")},
		{"users deactivate", http.MethodPost, userPath("carl", "/deactivate"), "", userTag("carl")},
		{"users reactivate", http.MethodPost, userPath("carl", "/reactivate"), "", userTag("carl")},
		{"users delete", http.MethodDelete, userPath("carl", ""), "", userTag("carl")},
		{"roles create", http.MethodPost, lit("/admin/roles"), `{"name":"` + newRole + `"}`, nil},
		{"roles update", http.MethodPatch, lit("/admin/roles/spare"), `{"description":"x"}`, roleTag("spare")},
		{"roles delete", http.MethodDelete, lit("/admin/roles/spare"), "", roleTag("spare")},
		{"assignments add", http.MethodPost, userPath("carl", "/roles"), `{"role":"spare"}`, userTag("carl")},
		{"assignments remove", http.MethodDelete, grantPath("carl", "help", ""), "", userTag("carl")},
		{"assignments primary", http.MethodPost, grantPath("carl", "help", "/primary"), "", userTag("carl")},
		{"users password-reset", http.MethodPost, userPath("carl", "/password-reset"), "", nil},
	}
}

// adminAdaptersAnswer is a response as the comparison reads it.
type adminAdaptersAnswer struct {
	status int
	header http.Header
	body   string
}

// adminAdaptersRecorded reads a recorder's answer as it went on the wire:
// Result's headers are the snapshot taken when the status was written, as the
// fiber path reads them, not the map a handler could still change.
func adminAdaptersRecorded(rec *httptest.ResponseRecorder) adminAdaptersAnswer {
	res := rec.Result()
	_ = res.Body.Close()

	return adminAdaptersAnswer{res.StatusCode, res.Header, rec.Body.String()}
}

// adminAdaptersServer answers one request through one adapter.
type adminAdaptersServer func(t *testing.T, req httpsecconformance.RequestSpec) adminAdaptersAnswer

func adminAdaptersNetHTTP(chain *httpsec.Chain) adminAdaptersServer {
	handler := chain.Middleware()(http.NotFoundHandler())

	return func(t *testing.T, req httpsecconformance.RequestSpec) adminAdaptersAnswer {
		t.Helper()

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, nethttpRequest(t, req))

		return adminAdaptersRecorded(rec)
	}
}

// adminAdaptersGin mounts the chain as the gin conformance adapter does:
// gin's own error channel, no error handling configured.
func adminAdaptersGin(chain *httpsec.Chain) adminAdaptersServer {
	engine := gin.New()
	engine.Use(ginsec.Middleware(chain))

	return func(t *testing.T, req httpsecconformance.RequestSpec) adminAdaptersAnswer {
		t.Helper()

		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, nethttpRequest(t, req))

		return adminAdaptersRecorded(rec)
	}
}

// adminAdaptersFiber mounts the chain as the fiber conformance adapter does:
// fibersec's own error handler.
func adminAdaptersFiber(chain *httpsec.Chain) adminAdaptersServer {
	app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
	app.Use(fibersec.Middleware(chain))

	return func(t *testing.T, req httpsecconformance.RequestSpec) adminAdaptersAnswer {
		t.Helper()

		status, header, body := adminAdaptersFiberServeTLS(t, app, nethttpRequest(t, req))

		return adminAdaptersAnswer{status, header, body}
	}
}

// adminAdaptersTLSConn is the connection a fiber request is served on: a peer
// address, and the methods fasthttp reads as "this connection is TLS". The
// requests of the script are https ones, so what net/http answers on them
// (Strict-Transport-Security, for one) fiber answers on a TLS connection only.
type adminAdaptersTLSConn struct {
	net.Conn

	remote net.Addr
}

func (c adminAdaptersTLSConn) RemoteAddr() net.Addr { return c.remote }
func (adminAdaptersTLSConn) LocalAddr() net.Addr    { return &net.TCPAddr{} }
func (adminAdaptersTLSConn) Handshake() error       { return nil }
func (adminAdaptersTLSConn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{HandshakeComplete: true}
}

// adminAdaptersFiberServeTLS is fiberServeFrom on a TLS connection: req is
// handed to app's fasthttp handler as if it arrived from the script's peer.
func adminAdaptersFiberServeTLS(t *testing.T, app *fiber.App, req *http.Request) (int, http.Header, string) {
	t.Helper()

	addr, err := netip.ParseAddrPort(net.JoinHostPort(adminAdaptersPeer, "54321"))
	require.NoError(t, err)

	req.RequestURI = ""
	if req.ContentLength > 0 && req.Header.Get("Content-Length") == "" {
		req.Header.Set("Content-Length", strconv.FormatInt(req.ContentLength, 10))
	}

	dump, err := httputil.DumpRequest(req, true)
	require.NoError(t, err)

	var ctx fasthttp.RequestCtx

	ctx.Init2(adminAdaptersTLSConn{remote: net.TCPAddrFromAddrPort(addr)}, nil, false)

	br := bufio.NewReader(bytes.NewReader(dump))
	require.NoError(t, ctx.Request.Header.Read(br))
	require.NoError(t, ctx.Request.ContinueReadBody(br, 0, false))

	app.Handler()(&ctx)

	// The headers as fasthttp writes them to the connection: its All reports
	// a default Content-Type that is never sent on a response with no body.
	wire, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(ctx.Response.Header.Header())), nil)
	require.NoError(t, err)
	require.NoError(t, wire.Body.Close())

	return ctx.Response.StatusCode(), wire.Header, string(ctx.Response.Body())
}

var adminAdaptersNonce = regexp.MustCompile(`'nonce-[^']+'`)

var adminAdaptersUUID = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

// adminAdaptersNames replaces every identifier a world generated with a name
// numbered in the order the script first met it, so two worlds that differ
// only in the identifiers they drew read alike.
type adminAdaptersNames map[string]string

// known names every user and grant the world holds after what they are, so a
// list that comes back in another order on an adapter reads differently from
// the reference's, instead of being numbered into agreement. What the script
// creates is named once it exists (the world is read again after each step).
func (n adminAdaptersNames) known(t *testing.T, w *adminAdaptersWorld) {
	t.Helper()

	page, err := w.users.List(w.ctx, admin.UserFilter{PageSize: 100})
	require.NoError(t, err)
	require.Empty(t, page.Next, "the script's users fit one page")

	for _, listed := range page.Users {
		u, err := w.users.Get(w.ctx, listed.ID)
		require.NoError(t, err)

		w.ids[u.Username] = u.ID
		n[strings.ToLower(string(u.ID))] = "<user:" + u.Username + ">"

		for _, g := range u.Roles {
			n[strings.ToLower(g.ID)] = "<grant:" + u.Username + "/" + g.Name + ">"
		}
	}
}

func (n adminAdaptersNames) of(s string) string {
	// A CSP nonce is drawn afresh for every response: what must agree is that
	// both carry one.
	s = adminAdaptersNonce.ReplaceAllString(s, "'nonce-<nonce>'")

	return adminAdaptersUUID.ReplaceAllStringFunc(s, func(id string) string {
		id = strings.ToLower(id)
		if name, ok := n[id]; ok {
			return name
		}

		n[id] = fmt.Sprintf("<id-%d>", len(n)+1)

		return n[id]
	})
}

// adminAdaptersIgnored are the headers a transport adds to a response after
// the chain is done with it, so they say nothing of the chain.
var adminAdaptersIgnored = map[string]bool{"Date": true, "Content-Length": true}

// adminAdaptersStepResult is what one step answered, identifiers named.
type adminAdaptersStepResult struct {
	status int
	header map[string][]string
	body   string
}

// adminAdaptersLeaks are the words a driver's text carries that an answer to a
// caller must not.
var adminAdaptersLeaks = []string{"sql:", "closed", "pgx", "database"}

// runAdminAdaptersScript runs the script as the adapter serve builds, over a
// world of its own, and returns each step's answer.
func runAdminAdaptersScript(
	t *testing.T,
	steps []adminAdaptersStep,
	build func(*httpsec.Chain) adminAdaptersServer,
	reference bool,
) []adminAdaptersStepResult {
	t.Helper()

	w := newAdminAdaptersWorld(t)
	serve := build(w.chain)
	names := adminAdaptersNames{}
	names.known(t, w)

	results := make([]adminAdaptersStepResult, 0, len(steps))

	for _, step := range steps {
		if step.before != nil {
			step.before(t, w)
		}

		if !w.down {
			names.known(t, w)
		}

		w.arm(nil)

		if step.during != nil {
			w.arm(func(ctx context.Context) error { return step.during(ctx, w) })
		}

		signIn := w.signIns[step.caller]
		require.NotNil(t, signIn, "step %q names no caller", step.name)

		spec := httpsecconformance.RequestSpec{
			Method: step.method, Path: adminAdaptersOrigin + step.path(t, w), ClientAddress: adminAdaptersPeer,
			Header: map[string]string{
				"Cookie":         httpsec.DefaultSessionCookieName + "=" + signIn.ID,
				"Sec-Fetch-Site": "same-origin",
			},
		}

		if !step.noCSRF {
			spec.Header[httpsec.DefaultCSRFTokenHeader] = signIn.CSRFToken
		}

		if step.body != nil {
			spec.Body = step.body(t, w)
			spec.Header["Content-Type"] = "application/json"
		}

		if step.ifMatch != nil {
			spec.Header["If-Match"] = step.ifMatch(t, w)
		}

		got := serve(t, spec)

		// What the step created is named before the answer is read.
		if !w.down {
			names.known(t, w)
		}

		header := map[string][]string{}

		for _, name := range slices.Sorted(maps.Keys(got.header)) {
			if adminAdaptersIgnored[http.CanonicalHeaderKey(name)] {
				continue
			}

			values := got.header[name]
			named := make([]string, len(values))

			for i, v := range values {
				named[i] = names.of(v)
			}

			header[http.CanonicalHeaderKey(name)] = named
		}

		if reference {
			require.Equal(t, step.want, got.status, "reference step %q answered %q", step.name, got.body)
			assertAdminAdaptersCause(t, w, step, got)
		}

		results = append(results, adminAdaptersStepResult{status: got.status, header: header, body: names.of(got.body)})
	}

	return results
}

// assertAdminAdaptersCause pins, on the reference run, what refused (or did
// not refuse) the step: the error the chain answered matches the step's cause
// and rule, a step the chain does not refuse recorded none, a step that armed
// the hook ran it (so it is the store that refused, not the HTTP check), and a
// 500 says nothing of the driver.
func assertAdminAdaptersCause(t *testing.T, w *adminAdaptersWorld, step adminAdaptersStep, got adminAdaptersAnswer) {
	t.Helper()

	errs := w.takeRefusals()

	if step.during != nil {
		assert.False(t, w.hookPending(), "reference step %q: the change between the check and the write ran", step.name)
	}

	switch {
	case step.want < http.StatusBadRequest:
		assert.Empty(t, errs, "reference step %q refused nothing", step.name)
	case step.wantCause == nil:
		// An outage: the one error is none of the library's own refusals.
		require.Len(t, errs, 1, "reference step %q", step.name)

		_, recognised := httpsec.LookupStatus(errs[0])
		assert.False(t, recognised, "reference step %q: an outage is no refusal the library names (%v)", step.name, errs[0])
	default:
		require.Len(t, errs, 1, "reference step %q", step.name)
		require.ErrorIs(t, errs[0], step.wantCause, "reference step %q", step.name)

		if step.wantRule != "" {
			var esc admin.EscalationError

			require.ErrorAs(t, errs[0], &esc, "reference step %q", step.name)
			assert.Equal(t, step.wantRule, esc.Rule, "reference step %q", step.name)
		}
	}

	if got.status == http.StatusInternalServerError {
		for _, word := range adminAdaptersLeaks {
			assert.NotContains(t, strings.ToLower(got.body), word, "reference step %q: the 500 carries driver text", step.name)
			assert.NotContains(t, strings.ToLower(fmt.Sprint(got.header)), word, "reference step %q: a header carries driver text", step.name)
		}
	}
}

// assertAdminAdaptersQueued pins the reset trigger's 202 body: an invitation
// (dora has no password) and its expiry, the default invitation lifetime
// after the script's clock, and nothing else: never the link.
func assertAdminAdaptersQueued(t *testing.T, body string) {
	t.Helper()

	var doc map[string]string
	require.NoError(t, json.Unmarshal([]byte(body), &doc), "body: %s", body)
	assert.Len(t, doc, 2, "the body names what was queued and when it expires, nothing else")
	assert.Equal(t, "invitation", doc["queued"])

	expires, err := time.Parse(time.RFC3339, doc["expires_at"])
	require.NoError(t, err, "expires_at is RFC 3339")
	assert.WithinDuration(t, adminAdaptersEpoch.Add(72*time.Hour), expires, time.Minute)
	assert.NotContains(t, body, "token")
}

// TestAdminEndpointsAdapters runs every administration route's success and its
// main refusals against the database/sql identity store with write guards,
// through net/http, gin and fiber, and compares each answer of gin and fiber
// with net/http's: its status, its headers (Cache-Control: no-store, ETag,
// Retry-After, Content-Type, and the rest) and its body.
func TestAdminEndpointsAdapters(t *testing.T) {
	steps := adminAdaptersSteps()

	reference := runAdminAdaptersScript(t, steps, adminAdaptersNetHTTP, true)

	// Every success carries what an administration answer must, so a
	// comparison of two equal answers cannot be two equally wrong ones.
	for i, step := range steps {
		res := reference[i]

		assert.Equal(t, []string{"no-store"}, res.header["Cache-Control"], "reference step %q is stored by no cache", step.name)

		if res.status >= 200 && res.status < 300 && strings.HasPrefix(step.name, "success") && step.method != http.MethodDelete &&
			!strings.Contains(step.name, "list") && !strings.Contains(step.name, "primary") &&
			!strings.Contains(step.name, "password-reset") {
			assert.NotEmpty(t, res.header["Etag"], "reference step %q carries a version", step.name)
		}

		if step.name == "success sessions list" {
			assert.Contains(t, res.body, `"sessions":[{`, "reference step %q lists carl's sign-in", step.name)
			assert.NotContains(t, res.body, `"current"`, "reference step %q names no current session", step.name)
		}

		if step.name == "success users password-reset" {
			assertAdminAdaptersQueued(t, res.body)
		}

		if res.status == http.StatusTooManyRequests {
			assert.Equal(t, []string{strconv.Itoa(int(adminAdaptersListWindow.Seconds()))}, res.header["Retry-After"],
				"reference step %q says when to come back: the budget's window", step.name)
		}
	}

	adapters := []struct {
		name  string
		build func(*httpsec.Chain) adminAdaptersServer
	}{
		{"gin", adminAdaptersGin},
		{"fiber", adminAdaptersFiber},
	}

	for _, adapter := range adapters {
		got := runAdminAdaptersScript(t, steps, adapter.build, false)

		require.Len(t, got, len(reference))

		for i, step := range steps {
			want, have := reference[i], got[i]

			t.Run(adapter.name+"/"+step.name, func(t *testing.T) {
				assert.Equal(t, want.status, have.status, "status")
				assert.Equal(t, want.header, have.header, "headers")
				assert.Equal(t, want.body, have.body, "body")
			})
		}
	}

	assert.True(t, slices.ContainsFunc(steps, func(s adminAdaptersStep) bool { return s.want == http.StatusTooManyRequests }))
}
