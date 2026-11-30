package httpsectest

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token"
	"github.com/kartaladev/scrty/token/signingkey"
)

// childEnv marks a process runChild started. A child test calls childOnly
// first, so the ordinary run of the package skips it.
const childEnv = "HTTPSECTEST_CHILD"

// childOnly skips the calling test unless a parent started this process
// through runChild.
func childOnly(t *testing.T) {
	t.Helper()

	if os.Getenv(childEnv) == "" {
		t.Skip("child test: runChild starts it in a process of its own")
	}
}

// runChild re-executes the test binary to run one test, or one subtest when
// testName holds slashes, and reports its combined output and whether it
// failed. A real FailNow stops the goroutine it is called on, which a fake
// testing.TB cannot show, so a failure that ends the consumer's test is
// observed in a process of its own.
func runChild(t *testing.T, testName string) (output string, failed bool) {
	t.Helper()

	parts := strings.Split(testName, "/")
	for i, p := range parts {
		parts[i] = "^" + regexp.QuoteMeta(p) + "$"
	}

	cmd := exec.CommandContext(t.Context(), os.Args[0], //nolint:gosec // re-executes this very test binary
		"-test.run="+strings.Join(parts, "/"), "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"=1")

	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("starting the child test %q: %v", testName, err)
		}

		return string(out), true
	}

	return string(out), false
}

// recordingTB is a testing.TB whose Fatalf and Errorf record the message and
// return, as a fake that embeds the test's own does. It shows what code does
// when a failure report does not stop the goroutine.
type recordingTB struct {
	testing.TB
	failures []string
}

func (r *recordingTB) Helper() {}

func (r *recordingTB) Fatalf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

func (r *recordingTB) Errorf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

// The guarded test router's routes.
const (
	// vesselsPath requires READ on master/vessels.
	vesselsPath = "/vessels"
	// mePath requires any authenticated caller.
	mePath = "/me"
)

// routeProbe records what the guarded router's routes saw and the last error
// the chain surfaced. It is safe for concurrent use, so one router may serve
// requests from many goroutines.
type routeProbe struct {
	mu        sync.Mutex
	runs      int
	principal *identity.Principal
	auth      *authenticate.Authentication
	session   *session.Session
	headers   http.Header
	err       error
}

// callerHeader is the response header a route answers with the identifier of
// the caller it saw, empty when it saw none. Parallel requests on one router
// read their own caller from it, where the probe keeps only the last one.
const callerHeader = "X-Route-Caller"

// route records one invocation of a route, with the caller and the request
// headers it saw, and answers the caller's identifier in callerHeader.
func (p *routeProbe) route(w http.ResponseWriter, r *http.Request) {
	principal, _ := identity.PrincipalFromContext(r.Context())
	auth, _ := authenticate.AuthenticationFromContext(r.Context())
	sess, _ := httpsec.SessionFromContext(r.Context())

	p.mu.Lock()
	p.runs++
	p.principal = principal
	p.auth = auth
	p.session = sess
	p.headers = r.Header.Clone()
	p.mu.Unlock()

	if principal != nil {
		w.Header().Set(callerHeader, string(principal.ID))
	}

	w.WriteHeader(http.StatusOK)
}

// refuse is the chain's and the guards' error handler: it records the refusal and answers the
// status the library maps it to, as the default handler does.
func (p *routeProbe) refuse(w http.ResponseWriter, _ *http.Request, err error) {
	p.mu.Lock()
	p.err = err
	p.mu.Unlock()

	w.WriteHeader(httpsec.StatusForError(err))
}

// ran reports how many times a route ran.
func (p *routeProbe) ran() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.runs
}

// caller returns the principal and authentication the last route run saw.
func (p *routeProbe) caller() (*identity.Principal, *authenticate.Authentication) {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.principal, p.auth
}

// seenSession returns the session the last route run read from its request,
// nil when it read none or no route ran.
func (p *routeProbe) seenSession() *session.Session {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.session
}

// seenHeaders returns the request headers the last route run saw, nil when no
// route ran.
func (p *routeProbe) seenHeaders() http.Header {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.headers
}

// surfaced returns the last error the chain surfaced, nil when none.
func (p *routeProbe) surfaced() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.err
}

// newGuardedRouter wires a consumer-shaped net/http router: a chain carrying
// realm.Option(), an authorizer judging privileges through the realm, and two
// routes behind the real guards (see vesselsPath and mePath). opts are added
// to the chain after the realm's option.
func newGuardedRouter(t *testing.T, realm *Realm, opts ...httpsec.Option) (http.Handler, *routeProbe) {
	t.Helper()

	return newGuardedRouterOver(t, realm, realm, opts...)
}

// newGuardedRouterOver is newGuardedRouter with the authorizer loading roles
// from roles instead of the realm, as a consumer keeping its own role source
// does.
func newGuardedRouterOver(t *testing.T, realm *Realm, roles identity.RoleLoader, opts ...httpsec.Option) (http.Handler, *routeProbe) {
	t.Helper()

	probe := &routeProbe{}

	az, err := authorize.NewPrivilegeAuthorizer(roles)
	require.NoError(t, err)

	chain, err := httpsec.New(append([]httpsec.Option{
		realm.Option(),
		httpsec.EnableAuthorization(az),
		httpsec.WithErrorHandler(probe.refuse),
	}, opts...)...)
	require.NoError(t, err)

	guards, err := httpsec.NewGuards(az, httpsec.WithGuardErrorHandler(probe.refuse))
	require.NoError(t, err)

	mux := http.NewServeMux()
	mux.Handle(vesselsPath, guards.ResourcePrivileges("master", "vessels").RequireOne("read")(http.HandlerFunc(probe.route)))
	mux.Handle(mePath, guards.RequireAuthenticated()(http.HandlerFunc(probe.route)))

	return chain.Middleware()(mux), probe
}

// bearerFor wires bearer-token authentication with a real token generator and
// verifier, and returns the option with a valid token for caller. Only the
// exported API of the packages involved is used, as a consumer's test would.
func bearerFor(t *testing.T, caller *identity.Principal) (httpsec.Option, string) {
	t.Helper()

	ctx := t.Context()

	sessions, err := session.New()
	require.NoError(t, err)

	keys, err := signingkey.New(ctx, signingkey.WithKeyStore(signingkey.NewMemoryKeyStore()))
	require.NoError(t, err)

	gen, err := token.NewGenerator(keys, token.WithoutIssuer(), token.WithoutAudience())
	require.NoError(t, err)

	sess, err := sessions.Create(ctx, caller.ID)
	require.NoError(t, err)

	tok, err := gen.Generate(ctx, sess.ID, caller)
	require.NoError(t, err)

	users := NewMockUserLoader(gomock.NewController(t))
	users.EXPECT().LoadByUserID(gomock.Any(), caller.ID).
		Return(&identity.Details{ID: caller.ID, Username: caller.Username, Active: true}, nil).AnyTimes()

	return httpsec.EnableBearerToken(httpsec.BearerTokenDeps{Verifier: gen, Sessions: sessions, Users: users}), tok
}

// interceptorFunc adapts a function to httpsec.Interceptor.
type interceptorFunc func(ex *httpsec.Exchange, next httpsec.Next) error

func (f interceptorFunc) Intercept(ex *httpsec.Exchange, next httpsec.Next) error { return f(ex, next) }

// The session router's routes, besides mePath.
const (
	// recentPath requires an authenticated caller who signed in recently.
	recentPath = "/recent"
	// sensitivePath requires an authenticated caller; a test marks it for the
	// recovery cool-down.
	sensitivePath = "/sensitive"
)

// newSessionManager returns a session manager over the default in-memory
// store, which reads the same clock as the manager.
func newSessionManager(t *testing.T, clk clock.Timed) *session.Sessions {
	t.Helper()

	sessions, err := session.New(session.WithClock(clk))
	require.NoError(t, err)

	return sessions
}

// sessionGateOptions enables the second-factor gate, over a TOTP method whose
// enrolment store is in memory and a real token generator, and the
// password-change gate over sessions.
func sessionGateOptions(t *testing.T, sessions *session.Sessions) []httpsec.Option {
	t.Helper()

	totp, err := mfa.NewTOTP(mfa.NewMemoryEnrolmentStore(), "Example")
	require.NoError(t, err)

	keys, err := signingkey.New(t.Context(), signingkey.WithKeyStore(signingkey.NewMemoryKeyStore()))
	require.NoError(t, err)

	tokens, err := token.NewGenerator(keys, token.WithoutIssuer(), token.WithoutAudience())
	require.NoError(t, err)

	return []httpsec.Option{
		httpsec.EnableMFA([]mfa.Method{totp}, httpsec.WithMFATokens(tokens)),
		httpsec.EnablePasswordChangeGate(sessions),
	}
}

// newSessionRouter wires a consumer-shaped router for session tests. The chain
// is built from chainOpts, which carry realm.Option() wherever the test puts
// it, plus authorization over the realm and the probe's error handler. The
// routes are mePath, recentPath and sensitivePath, behind guards built with
// guardOpts.
func newSessionRouter(t *testing.T, realm *Realm, chainOpts []httpsec.Option, guardOpts ...httpsec.GuardOption) (http.Handler, *routeProbe) {
	t.Helper()

	probe := &routeProbe{}

	az, err := authorize.NewPrivilegeAuthorizer(realm)
	require.NoError(t, err)

	chain, err := httpsec.New(append(slices.Clone(chainOpts),
		httpsec.EnableAuthorization(az),
		httpsec.WithErrorHandler(probe.refuse),
	)...)
	require.NoError(t, err)

	guards, err := httpsec.NewGuards(az, append([]httpsec.GuardOption{httpsec.WithGuardErrorHandler(probe.refuse)}, guardOpts...)...)
	require.NoError(t, err)

	route := http.HandlerFunc(probe.route)

	mux := http.NewServeMux()
	mux.Handle(mePath, guards.RequireAuthenticated()(route))
	mux.Handle(recentPath, guards.RequireAuthenticated()(guards.RequireRecentAuthentication()(route)))
	mux.Handle(sensitivePath, guards.RequireAuthenticated()(route))

	return chain.Middleware()(mux), probe
}
