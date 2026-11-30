package httpsec_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/session"
)

// The errors a guard's collaborators fail with, each distinct so a test can say
// which one the refusal came from and whether it arrived unchanged.
var (
	errNoRecordID      = errors.New("guards_test: the path names no record")
	errAuthorizerRoles = errors.New("guards_test: the role store is unreachable")
)

// capturing records what a guard refused with, so a test names the refusal
// rather than reading it back out of a status code.
func capturing(run *guardRun) httpsec.GuardOption {
	return httpsec.WithGuardErrorHandler(func(_ http.ResponseWriter, _ *http.Request, err error) {
		run.refusal = err
	})
}

// permittingAuthorizer judges every attempt allowed.
func permittingAuthorizer(t *testing.T) *MockAuthorizer {
	t.Helper()

	az := NewMockAuthorizer(gomock.NewController(t))
	az.EXPECT().Authorize(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

	return az
}

// recordOwner is the ownership check a test guards a record with. It never
// runs in the fail-closed rows, which is part of what they assert.
func recordOwner(owned bool, err error) httpsec.OwnershipChecker[string] {
	return func(context.Context, *identity.Principal, string) (bool, error) {
		return owned, err
	}
}

// recordID extracts the identifier an ownership guard judges, or fails.
func recordID(err error) func(httpsec.Request) (string, error) {
	return func(r httpsec.Request) (string, error) {
		if err != nil {
			return "", err
		}

		return r.Path(), nil
	}
}

// mustGuards builds guards a test needs to exist, failing the test when the
// wiring it was handed is refused.
func mustGuards(t *testing.T, az authorize.Authorizer, opts ...httpsec.GuardOption) *httpsec.Guards {
	t.Helper()

	g, err := httpsec.NewGuards(az, opts...)
	require.NoError(t, err)

	return g
}

// throughChain puts one request from a principal through a chain that enables
// authorization with chainAz and a rule permitting everything, onto mw, so the
// guard runs behind what the chain published.
func throughChain(t *testing.T, chainAz authorize.Authorizer, mw func(http.Handler) http.Handler) guardRun {
	t.Helper()

	permitAll := authorize.Rule[httpsec.Request]{
		Match:   func(httpsec.Request) bool { return true },
		Require: authorize.PermitAll(),
	}

	chain, err := httpsec.New(httpsec.EnableAuthorization(chainAz, permitAll))
	require.NoError(t, err)

	out := guardRun{rec: httptest.NewRecorder()}
	route := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { out.routeRan = true })

	ctx := identity.WithPrincipal(t.Context(), testPrincipal())
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/records/r-1", nil)

	runChain := chain.Assemble(func(ex *httpsec.Exchange) error {
		mw(route).ServeHTTP(out.rec, req.WithContext(ex.Context()))

		return nil
	})

	require.NoError(t, runChain(httpsec.NewExchange(ctx,
		httpsec.NewHTTPRequest(req), httpsec.NewHTTPResponseWriter(out.rec))))

	return out
}

// TestNewGuards pins what guards are built from and what they refuse to be
// built from.
//
// Guards are told where their judge comes from: an authorizer at
// construction, a declared reliance on the chain's, or both. Guards given
// neither are a wiring mistake refused before traffic, and a typed nil beside
// the declaration is no judge at all rather than a nil-method panic. The
// recency options are refused the same way when what they were given could
// only make every recency guard refuse, or panic, at run time: a window of
// zero or less, no clock, or no authentication-time source.
func TestNewGuards(t *testing.T) {
	t.Parallel()

	var (
		typedNil      *MockAuthorizer
		typedNilClock *clockwork.FakeClock
	)

	// refusedNaming is a row refused as a configuration error whose message
	// names the option the consumer got wrong.
	refusedNaming := func(option string) func(*testing.T, *httpsec.Guards, error, *guardRun) {
		return func(t *testing.T, g *httpsec.Guards, err error, _ *guardRun) {
			t.Helper()
			require.ErrorIs(t, err, httpsec.ErrConfig)
			assert.ErrorContains(t, err, option)
			assert.Nil(t, g)
		}
	}

	type testCase struct {
		name   string
		az     func(t *testing.T) authorize.Authorizer
		opts   []httpsec.GuardOption
		assert func(t *testing.T, g *httpsec.Guards, err error, run *guardRun)
	}

	cases := []testCase{
		{
			name: "defaults",
			az:   func(t *testing.T) authorize.Authorizer { return permittingAuthorizer(t) },
			assert: func(t *testing.T, g *httpsec.Guards, err error, _ *guardRun) {
				require.NoError(t, err)
				assert.NotNil(t, g)
			},
		},
		{
			name:   "zero recency window",
			az:     func(t *testing.T) authorize.Authorizer { return permittingAuthorizer(t) },
			opts:   []httpsec.GuardOption{httpsec.WithRecentAuthenticationWindow(0)},
			assert: refusedNaming("WithRecentAuthenticationWindow"),
		},
		{
			name:   "negative recency window",
			az:     func(t *testing.T) authorize.Authorizer { return permittingAuthorizer(t) },
			opts:   []httpsec.GuardOption{httpsec.WithRecentAuthenticationWindow(-time.Second)},
			assert: refusedNaming("WithRecentAuthenticationWindow"),
		},
		{
			name:   "nil guard clock",
			az:     func(t *testing.T) authorize.Authorizer { return permittingAuthorizer(t) },
			opts:   []httpsec.GuardOption{httpsec.WithGuardClock(nil)},
			assert: refusedNaming("WithGuardClock"),
		},
		{
			name:   "typed-nil guard clock",
			az:     func(t *testing.T) authorize.Authorizer { return permittingAuthorizer(t) },
			opts:   []httpsec.GuardOption{httpsec.WithGuardClock(typedNilClock)},
			assert: refusedNaming("WithGuardClock"),
		},
		{
			name:   "nil authentication-time source",
			az:     func(t *testing.T) authorize.Authorizer { return permittingAuthorizer(t) },
			opts:   []httpsec.GuardOption{httpsec.WithAuthenticationTime(nil)},
			assert: refusedNaming("WithAuthenticationTime"),
		},
		{
			name: "nil authorizer",
			az:   func(*testing.T) authorize.Authorizer { return nil },
			assert: func(t *testing.T, g *httpsec.Guards, err error, _ *guardRun) {
				require.ErrorIs(t, err, httpsec.ErrConfig)
				assert.Nil(t, g)
			},
		},
		{
			// The recency options are validated before the authorizer
			// fallback, as gin and fiber validate theirs, so one wiring
			// mistake gives one error on every adapter.
			name:   "a window error is reported before a missing authorizer",
			az:     func(*testing.T) authorize.Authorizer { return nil },
			opts:   []httpsec.GuardOption{httpsec.WithRecentAuthenticationWindow(0)},
			assert: refusedNaming("WithRecentAuthenticationWindow"),
		},
		{
			name: "typed-nil authorizer",
			az:   func(*testing.T) authorize.Authorizer { return typedNil },
			assert: func(t *testing.T, g *httpsec.Guards, err error, _ *guardRun) {
				require.ErrorIs(t, err, httpsec.ErrConfig,
					"an interface holding a nil value is no authorizer")
				assert.Nil(t, g)
			},
		},
		{
			name: "chain authorizer declared",
			az:   func(*testing.T) authorize.Authorizer { return nil },
			opts: []httpsec.GuardOption{httpsec.WithChainAuthorizer()},
			assert: func(t *testing.T, g *httpsec.Guards, err error, run *guardRun) {
				require.NoError(t, err)

				chainAz := NewMockAuthorizer(gomock.NewController(t))
				chainAz.EXPECT().Authorize(gomock.Any(), gomock.Any()).Return(nil).Times(1)

				out := throughChain(t, chainAz, g.ResourcePrivileges("admin", "user").RequireOne("read"))

				require.NoError(t, run.refusal)
				assert.True(t, out.routeRan, "the guard judged with the chain's authorizer")
				assert.Equal(t, http.StatusOK, out.rec.Code)
			},
		},
		{
			name: "typed nil beside declared reliance",
			az:   func(*testing.T) authorize.Authorizer { return typedNil },
			opts: []httpsec.GuardOption{httpsec.WithChainAuthorizer()},
			assert: func(t *testing.T, g *httpsec.Guards, err error, run *guardRun) {
				require.NoError(t, err)

				mw := g.ResourcePrivileges("admin", "user").RequireOne("read")
				require.NotPanics(t, func() {
					out := runGuard(t, mw, guardRequest(t, testPrincipal(), nil))
					run.routeRan = out.routeRan
				}, "a typed nil is no fallback, so no method is called on it")

				require.ErrorIs(t, run.refusal, authorize.ErrAccessDenied)
				assert.False(t, run.routeRan)
			},
		},
		{
			name: "declared reliance, no chain authorizer",
			az:   func(*testing.T) authorize.Authorizer { return nil },
			opts: []httpsec.GuardOption{httpsec.WithChainAuthorizer()},
			assert: func(t *testing.T, g *httpsec.Guards, err error, run *guardRun) {
				require.NoError(t, err)

				out := runGuard(t, g.ResourcePrivileges("admin", "user").RequireOne("read"),
					guardRequest(t, testPrincipal(), nil))

				require.ErrorIs(t, run.refusal, authorize.ErrAccessDenied)
				assert.False(t, out.routeRan)
			},
		},
		{
			name: "both given",
			az: func(t *testing.T) authorize.Authorizer {
				return refusingAuthorizer(t, errAuthorizerRoles)
			},
			opts: []httpsec.GuardOption{httpsec.WithChainAuthorizer()},
			assert: func(t *testing.T, g *httpsec.Guards, err error, run *guardRun) {
				require.NoError(t, err)

				mw := g.ResourcePrivileges("admin", "user").RequireOne("read")

				preferred := runGuard(t, mw, guardRequest(t, testPrincipal(), permittingAuthorizer(t)))
				assert.True(t, preferred.routeRan,
					"the request's authorizer is preferred over the one built in")

				fallback := runGuard(t, mw, guardRequest(t, testPrincipal(), nil))
				assert.False(t, fallback.routeRan,
					"the one built in is the fallback when the request carries none")
				require.ErrorIs(t, run.refusal, errAuthorizerRoles)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Every row's refusal is captured, so a row names what it was
			// refused with rather than reading it back out of a status code.
			var run guardRun

			opts := append([]httpsec.GuardOption{capturing(&run)}, tc.opts...)

			g, err := httpsec.NewGuards(tc.az(t), opts...)
			tc.assert(t, g, err, &run)
		})
	}
}

// TestGuardsFailClosed pins the four refusals a guard answers without reaching
// the route, and that a guard which found everything it needs does reach it.
func TestGuardsFailClosed(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		build  func(t *testing.T, run *guardRun) (func(http.Handler) http.Handler, *http.Request)
		assert func(t *testing.T, run guardRun)
	}

	cases := []testCase{
		{
			name: "no principal",
			build: func(t *testing.T, run *guardRun) (func(http.Handler) http.Handler, *http.Request) {
				g := mustGuards(t, permittingAuthorizer(t), capturing(run))

				return g.RequireAuthenticated(), guardRequest(t, nil, nil)
			},
			assert: func(t *testing.T, run guardRun) {
				require.ErrorIs(t, run.refusal, httpsec.ErrAuthenticationRequired)
				assert.False(t, run.routeRan)
			},
		},
		{
			name: "no authorizer in the context and none at construction",
			build: func(t *testing.T, run *guardRun) (func(http.Handler) http.Handler, *http.Request) {
				g := mustGuards(t, nil, capturing(run), httpsec.WithChainAuthorizer())

				return g.ResourcePrivileges("admin", "user").RequireOne("read"),
					guardRequest(t, testPrincipal(), nil)
			},
			assert: func(t *testing.T, run guardRun) {
				require.ErrorIs(t, run.refusal, authorize.ErrAccessDenied,
					"a guard that found no judge has not been told the request is allowed")
				assert.False(t, run.routeRan)
			},
		},
		{
			name: "the identifier extractor fails",
			build: func(t *testing.T, run *guardRun) (func(http.Handler) http.Handler, *http.Request) {
				g := mustGuards(t, permittingAuthorizer(t), capturing(run))
				owned := httpsec.ResourceOwnerships(g, "admin", "user",
					recordOwner(true, nil))

				return owned.ForResource(recordID(errNoRecordID)),
					guardRequest(t, testPrincipal(), nil)
			},
			assert: func(t *testing.T, run guardRun) {
				require.ErrorIs(t, run.refusal, errNoRecordID)
				assert.Equal(t, errNoRecordID, run.refusal,
					"the extractor's own error is the refusal, unchanged")
				assert.False(t, run.routeRan)
			},
		},
		{
			name: "the authorizer refuses",
			build: func(t *testing.T, run *guardRun) (func(http.Handler) http.Handler, *http.Request) {
				g := mustGuards(t, refusingAuthorizer(t, errAuthorizerRoles), capturing(run))

				return g.ResourcePrivileges("admin", "user").RequireOne("read"),
					guardRequest(t, testPrincipal(), nil)
			},
			assert: func(t *testing.T, run guardRun) {
				require.ErrorIs(t, run.refusal, errAuthorizerRoles)
				assert.Equal(t, errAuthorizerRoles, run.refusal,
					"the authorizer's error is the refusal, unchanged")
				assert.False(t, run.routeRan)
			},
		},
		{
			name: "the ownership check refuses",
			build: func(t *testing.T, run *guardRun) (func(http.Handler) http.Handler, *http.Request) {
				g := mustGuards(t, authorize.NewOwnershipAuthorizer(), capturing(run))
				owned := httpsec.ResourceOwnerships(g, "admin", "user",
					recordOwner(false, nil))

				return owned.ForResource(recordID(nil)), guardRequest(t, testPrincipal(), nil)
			},
			assert: func(t *testing.T, run guardRun) {
				require.ErrorIs(t, run.refusal, authorize.ErrAccessDenied)
				assert.False(t, run.routeRan)
			},
		},
		{
			name: "everything the guard needed is there",
			build: func(t *testing.T, run *guardRun) (func(http.Handler) http.Handler, *http.Request) {
				g := mustGuards(t, permittingAuthorizer(t), capturing(run))

				return g.ResourcePrivileges("admin", "user").RequireOne("read"),
					guardRequest(t, testPrincipal(), nil)
			},
			assert: func(t *testing.T, run guardRun) {
				require.NoError(t, run.refusal)
				assert.True(t, run.routeRan)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var run guardRun

			mw, req := tc.build(t, &run)

			out := runGuard(t, mw, req)
			run.rec, run.routeRan = out.rec, out.routeRan

			tc.assert(t, run)
		})
	}
}

// TestGuardsAuthorizerSource pins where a guard finds its judge: the chain's
// authorizer first, the one it was built with as the fallback.
func TestGuardsAuthorizerSource(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		built  func(t *testing.T) authorize.Authorizer // nil means none at construction
		inCtx  func(t *testing.T) authorize.Authorizer // nil means the chain published none
		assert func(t *testing.T, run guardRun)
	}

	cases := []testCase{
		{
			name:  "the context's authorizer is preferred over the construction one",
			built: func(t *testing.T) authorize.Authorizer { return refusingAuthorizer(t, errAuthorizerRoles) },
			inCtx: func(t *testing.T) authorize.Authorizer { return permittingAuthorizer(t) },
			assert: func(t *testing.T, run guardRun) {
				require.NoError(t, run.refusal,
					"one chain publishes one authorizer, and a guard must not keep judging by a stale one")
				assert.True(t, run.routeRan)
			},
		},
		{
			name:  "the construction authorizer is the fallback when the chain published none",
			built: func(t *testing.T) authorize.Authorizer { return permittingAuthorizer(t) },
			inCtx: nil,
			assert: func(t *testing.T, run guardRun) {
				require.NoError(t, run.refusal)
				assert.True(t, run.routeRan)
			},
		},
		{
			name:  "the context's authorizer decides even when it refuses",
			built: func(t *testing.T) authorize.Authorizer { return permittingAuthorizer(t) },
			inCtx: func(t *testing.T) authorize.Authorizer { return refusingAuthorizer(t, errAuthorizerRoles) },
			assert: func(t *testing.T, run guardRun) {
				require.ErrorIs(t, run.refusal, errAuthorizerRoles)
				assert.False(t, run.routeRan)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var run guardRun

			var built, published authorize.Authorizer
			if tc.built != nil {
				built = tc.built(t)
			}
			if tc.inCtx != nil {
				published = tc.inCtx(t)
			}

			g := mustGuards(t, built, capturing(&run))
			mw := g.ResourcePrivileges("admin", "user").RequireOne("read")

			out := runGuard(t, mw, guardRequest(t, testPrincipal(), published))
			run.rec, run.routeRan = out.rec, out.routeRan

			tc.assert(t, run)
		})
	}
}

// TestGuardsAttributes pins what each guard builder asks the authorizer, so a
// route guarded by "all of" cannot quietly be judged as "any of".
func TestGuardsAttributes(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		build  func(g *httpsec.Guards) func(http.Handler) http.Handler
		assert func(t *testing.T, attrs authorize.Attributes)
	}

	cases := []testCase{
		{
			name: "one privilege",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("admin", "user").RequireOne("read")
			},
			assert: func(t *testing.T, attrs authorize.Attributes) {
				p, ok := attrs.(authorize.PrivilegeAttributes)
				require.True(t, ok, "got %T", attrs)
				assert.Equal(t, "admin", p.Group)
				assert.Equal(t, "user", p.Resource)
				assert.Equal(t, []string{"read"}, p.Required)
			},
		},
		{
			name: "all of several privileges",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("admin", "user").RequireAll("read", "write")
			},
			assert: func(t *testing.T, attrs authorize.Attributes) {
				p, ok := attrs.(authorize.PrivilegeAttributes)
				require.True(t, ok, "got %T", attrs)
				assert.Equal(t, []string{"read", "write"}, p.Required)
				assert.Equal(t, authorize.MatchAllOf, p.Mode)
			},
		},
		{
			name: "any of several privileges",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				return g.ResourcePrivileges("admin", "user").RequireAny("read", "write")
			},
			assert: func(t *testing.T, attrs authorize.Attributes) {
				p, ok := attrs.(authorize.PrivilegeAttributes)
				require.True(t, ok, "got %T", attrs)
				assert.Equal(t, []string{"read", "write"}, p.Required)
				assert.Equal(t, authorize.MatchAnyOf, p.Mode)
			},
		},
		{
			name: "ownership of the extracted record",
			build: func(g *httpsec.Guards) func(http.Handler) http.Handler {
				owned := httpsec.ResourceOwnerships(g, "admin", "user", recordOwner(true, nil))

				return owned.ForResource(recordID(nil))
			},
			assert: func(t *testing.T, attrs authorize.Attributes) {
				o, ok := attrs.(authorize.OwnershipAttributes)
				require.True(t, ok, "got %T", attrs)
				assert.Equal(t, "admin", o.Group)
				assert.Equal(t, "user", o.Resource)
				require.NotNil(t, o.ResolveID)
				require.NotNil(t, o.OwnedBy)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var seen authorize.Attributes

			az := NewMockAuthorizer(gomock.NewController(t))
			az.EXPECT().Authorize(gomock.Any(), gomock.Any()).
				DoAndReturn(func(_ context.Context, attrs authorize.Attributes) error {
					seen = attrs

					return nil
				})

			run := runGuard(t, tc.build(mustGuards(t, az)),
				guardRequest(t, testPrincipal(), nil))
			require.True(t, run.routeRan)

			tc.assert(t, seen)
		})
	}
}

// TestGuardOwnershipCheck pins that the consumer's own check is asked about the
// record the extractor named and the caller the request carries.
//
// It stands on its own rather than joining the tables above because its setup
// is the consumer's two functions rather than one authorizer's answer.
func TestGuardOwnershipCheck(t *testing.T) {
	t.Parallel()

	var (
		gotID      string
		gotSubject *identity.Principal
	)

	g := mustGuards(t, authorize.NewOwnershipAuthorizer())
	owned := httpsec.ResourceOwnerships(g, "admin", "user",
		func(_ context.Context, subject *identity.Principal, id string) (bool, error) {
			gotID, gotSubject = id, subject

			return true, nil
		})

	p := testPrincipal()
	run := runGuard(t, owned.ForResource(recordID(nil)), guardRequest(t, p, nil))

	require.True(t, run.routeRan)
	assert.Equal(t, "/records/r-1", gotID, "the identifier arrives as the extractor produced it")
	assert.Same(t, p, gotSubject)
}

// TestGuardOnTopOfPermissiveRule pins that a guard is enforced in addition to
// the centralized rules: the rule set permits the request and the guard still
// refuses it.
//
// It stands on its own rather than joining TestGuardsFailClosed because its
// setup is a whole chain in front of the guard rather than a guard alone.
func TestGuardOnTopOfPermissiveRule(t *testing.T) {
	t.Parallel()

	permitAll := authorize.Rule[httpsec.Request]{
		Match:   func(httpsec.Request) bool { return true },
		Require: authorize.PermitAll(),
	}

	var run guardRun

	// The chain judges by an authorizer that refuses, so the guard behind it
	// refuses too although the rule set permitted the request centrally.
	az := refusingAuthorizer(t, errAuthorizerRoles)

	chain, err := httpsec.New(httpsec.EnableAuthorization(az, permitAll))
	require.NoError(t, err)

	guards := mustGuards(t, nil, capturing(&run), httpsec.WithChainAuthorizer())
	mw := guards.ResourcePrivileges("admin", "user").RequireOne("read")

	route := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { run.routeRan = true })

	run.rec = httptest.NewRecorder()
	ctx := identity.WithPrincipal(t.Context(), testPrincipal())
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/records/r-1", nil)

	// The terminal stands in for the framework's own routing: the chain resolved
	// the request, and the guarded route runs behind it with what it published.
	handlerRan := false
	runChain := chain.Assemble(func(ex *httpsec.Exchange) error {
		handlerRan = true
		mw(route).ServeHTTP(run.rec, req.WithContext(ex.Context()))

		return nil
	})

	chainErr := runChain(httpsec.NewExchange(ctx,
		httpsec.NewHTTPRequest(req), httpsec.NewHTTPResponseWriter(run.rec)))

	require.NoError(t, chainErr, "the centralized rule permitted the request")
	require.True(t, handlerRan)
	require.ErrorIs(t, run.refusal, errAuthorizerRoles)
	assert.False(t, run.routeRan, "the route behind the guard is not called")
}

// answering records what a guard refused with and still writes the status the
// public table gives, so a row names both the refusal and what a client would
// have been answered with.
func answering(run *guardRun) httpsec.GuardOption {
	return httpsec.WithGuardErrorHandler(func(w http.ResponseWriter, _ *http.Request, err error) {
		run.refusal = err

		w.WriteHeader(httpsec.StatusForError(err))
	})
}

// TestGuardBehindAuthentication pins that a guard behind a chain which has
// already authenticated the caller lets them through, whichever first factor
// did the authenticating.
//
// A guard asks who the caller is, so a first factor that publishes only its
// authentication result leaves every guard refusing a caller the chain itself
// accepted — and that refusal is indistinguishable from a missing credential.
// The last row is the other half of the contract: the fix must not open the
// guard to a request nothing authenticated.
func TestGuardBehindAuthentication(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		build   func(t *testing.T, h *authHarness, published *context.Context) *httpsec.Chain
		request func(ctx context.Context) *http.Request
		assert  func(t *testing.T, run guardRun)
	}

	letThrough := func(t *testing.T, run guardRun) {
		require.NoError(t, run.refusal,
			"the chain authenticated this caller, so its own guard must not refuse them")
		assert.True(t, run.routeRan, "the guarded route runs for an authenticated caller")
		assert.Equal(t, http.StatusOK, run.rec.Code)
	}

	cases := []testCase{
		{
			name: "behind form login",
			build: func(t *testing.T, h *authHarness, published *context.Context) *httpsec.Chain {
				h.expectAuthenticated(testPrincipal())
				h.attempts.EXPECT().Reset(gomock.Any(), identKey("ada")).Return(nil)
				h.expectSessionOpened("tok-1")

				chain, err := httpsec.New(
					httpsec.WithLogger(h.logger()),
					httpsec.EnableFormLogin(h.formLoginDeps(),
						httpsec.WithLoginResponder(
							func(ex *httpsec.Exchange, _ httpsec.LoginResult) error {
								// Form login answers its own endpoint, so what
								// it published is read here rather than at a
								// handler behind the chain.
								*published = ex.Context()

								return nil
							})),
				)
				require.NoError(t, err)

				return chain
			},
			request: func(ctx context.Context) *http.Request {
				return formRequest(ctx, httpsec.DefaultLoginPath, "username=ada&password=s3cret")
			},
			assert: letThrough,
		},
		{
			name: "behind Basic authentication",
			build: func(t *testing.T, h *authHarness, _ *context.Context) *httpsec.Chain {
				h.expectAuthenticated(testPrincipal())
				h.attempts.EXPECT().Reset(gomock.Any(), identKey("ada")).Return(nil)

				chain, err := httpsec.New(
					httpsec.WithLogger(h.logger()),
					httpsec.EnableBasicAuth(h.basicAuthDeps()))
				require.NoError(t, err)

				return chain
			},
			request: func(ctx context.Context) *http.Request {
				return basicRequest(ctx, "ada", "s3cret")
			},
			assert: letThrough,
		},
		{
			name: "behind bearer authentication",
			build: func(t *testing.T, h *authHarness, _ *context.Context) *httpsec.Chain {
				h.expectVerified()
				h.expectLiveSessionAndUser(liveSession())

				chain, err := httpsec.New(
					httpsec.WithLogger(h.logger()),
					httpsec.EnableBearerToken(h.bearerTokenDeps()))
				require.NoError(t, err)

				return chain
			},
			request: func(ctx context.Context) *http.Request {
				return bearerRequest(ctx, "Bearer abc.def.ghi")
			},
			assert: letThrough,
		},
		{
			name: "the same guard still refuses a caller nothing authenticated",
			build: func(t *testing.T, h *authHarness, _ *context.Context) *httpsec.Chain {
				chain, err := httpsec.New(
					httpsec.WithLogger(h.logger()),
					httpsec.EnableBasicAuth(h.basicAuthDeps()))
				require.NoError(t, err)

				return chain
			},
			request: func(ctx context.Context) *http.Request { return rawBasicRequest(ctx, "") },
			assert: func(t *testing.T, run guardRun) {
				require.ErrorIs(t, run.refusal, httpsec.ErrAuthenticationRequired)
				assert.False(t, run.routeRan)
				assert.Equal(t, http.StatusUnauthorized, run.rec.Code)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newAuthHarness(t)

			var published context.Context

			chain := tc.build(t, h, &published)

			s := serve(t, chain, tc.request(t.Context()))
			require.NoError(t, s.err, "the chain accepted this request")

			if published == nil {
				require.NotNil(t, s.handled, "the request reached what runs behind the chain")
				published = s.handled.Context()
			}

			var run guardRun

			g := mustGuards(t, permittingAuthorizer(t), answering(&run))
			out := runGuard(t, g.RequireAuthenticated(),
				httptest.NewRequestWithContext(published, http.MethodGet, "/records/r-1", nil))
			run.rec, run.routeRan = out.rec, out.routeRan

			tc.assert(t, run)
		})
	}
}

// TestConsumerFirstFactorPublishesCaller pins that an interceptor a consumer
// registers can publish its caller exactly as a built-in first factor does.
//
// The obvious exported API is authenticate.WithAuthentication, which publishes
// only the event. A guard asks who the caller is, so a consumer's first factor
// that publishes the event alone leaves every guard behind it refusing 401 — a
// refusal indistinguishable from a missing credential. The second row is the
// other half of the contract: the helper must not open the guard to a request
// nothing authenticated.
func TestConsumerFirstFactorPublishesCaller(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// publish is the consumer's own first factor, given the exchange it is
		// judging. A row that publishes nothing stands for a request that
		// authenticated nothing.
		publish func(ex *httpsec.Exchange)

		assert func(t *testing.T, run guardRun, caller *identity.Principal, known bool)
	}

	cases := []testCase{
		{
			name: "a consumer interceptor using the exported helper",
			publish: func(ex *httpsec.Exchange) {
				ex.SetContext(httpsec.WithCaller(ex.Context(), &authenticate.Authentication{
					Principal: testPrincipal(),
					Time:      time.Now(),
				}))
			},
			assert: func(t *testing.T, run guardRun, caller *identity.Principal, known bool) {
				require.NoError(t, run.refusal,
					"the consumer's first factor authenticated this caller, "+
						"so a guard behind it must not refuse them")
				assert.True(t, run.routeRan, "the guarded route runs for an authenticated caller")
				assert.Equal(t, http.StatusOK, run.rec.Code)

				require.True(t, known, "the handler reads the principal the chain resolved")
				assert.Equal(t, testPrincipal().ID, caller.ID)
			},
		},
		{
			name:    "the same guard still refuses a caller nothing authenticated",
			publish: func(*httpsec.Exchange) {},
			assert: func(t *testing.T, run guardRun, _ *identity.Principal, known bool) {
				require.ErrorIs(t, run.refusal, httpsec.ErrAuthenticationRequired)
				assert.False(t, run.routeRan, "the route behind the guard is not called")
				assert.Equal(t, http.StatusUnauthorized, run.rec.Code)
				assert.False(t, known, "nothing authenticated this request")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			first := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
				tc.publish(ex)

				return next(ex)
			})

			chain, err := httpsec.New(
				httpsec.RegisterInterceptor(first, httpsec.After(httpsec.OrderBearerToken)))
			require.NoError(t, err)

			s := serve(t, chain, httptest.NewRequestWithContext(
				t.Context(), http.MethodGet, "/records/r-1", nil))
			require.NoError(t, s.err, "the chain accepted this request")
			require.NotNil(t, s.handled, "the request reached what runs behind the chain")

			published := s.handled.Context()
			caller, known := identity.PrincipalFromContext(published)

			var run guardRun

			g := mustGuards(t, permittingAuthorizer(t), answering(&run))
			out := runGuard(t, g.RequireAuthenticated(),
				httptest.NewRequestWithContext(published, http.MethodGet, "/records/r-1", nil))
			run.rec, run.routeRan = out.rec, out.routeRan

			tc.assert(t, run, caller, known)
		})
	}
}

// TestGuardsWiringPanics pins that a guard with no question to ask, no way to
// find the record, or a recency window no session could meet fails when the
// consumer wires it, before any traffic, rather than refusing every request it
// ever sees.
func TestGuardsWiringPanics(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		wire   func(g *httpsec.Guards)
		assert func(t *testing.T, wire func())
	}

	panics := func(msg string) func(t *testing.T, wire func()) {
		return func(t *testing.T, wire func()) {
			t.Helper()
			assert.PanicsWithValue(t, msg, wire)
		}
	}

	panicsNaming := func(word string) func(t *testing.T, wire func()) {
		return func(t *testing.T, wire func()) {
			t.Helper()

			var got any

			func() {
				defer func() { got = recover() }()
				wire()
			}()

			require.NotNil(t, got, "wiring must panic")
			assert.Contains(t, fmt.Sprint(got), word)
		}
	}

	cases := []testCase{
		{
			name: "ResourceOwnerships on a nil Guards",
			wire: func(*httpsec.Guards) {
				httpsec.ResourceOwnerships(nil, "admin", "user", recordOwner(true, nil))
			},
			assert: panics("httpsec: ResourceOwnerships needs non-nil Guards"),
		},
		{
			name: "ResourcePrivileges on a nil Guards",
			wire: func(*httpsec.Guards) {
				var g *httpsec.Guards
				g.ResourcePrivileges("admin", "user")
			},
			assert: panics("httpsec: ResourcePrivileges needs non-nil Guards"),
		},
		{
			name: "RequireAuthenticated on a nil Guards",
			wire: func(*httpsec.Guards) {
				var g *httpsec.Guards
				g.RequireAuthenticated()
			},
			assert: panics("httpsec: RequireAuthenticated needs non-nil Guards"),
		},
		{
			name: "RequireRecentAuthentication on a nil Guards",
			wire: func(*httpsec.Guards) {
				var g *httpsec.Guards
				g.RequireRecentAuthentication()
			},
			assert: panics("httpsec: RequireRecentAuthentication needs non-nil Guards"),
		},
		{
			name: "RequireAuthenticationWithin on a nil Guards",
			wire: func(*httpsec.Guards) {
				var g *httpsec.Guards
				g.RequireAuthenticationWithin(time.Minute)
			},
			assert: panics("httpsec: RequireAuthenticationWithin needs non-nil Guards"),
		},
		{
			name:   "a per-route window of zero",
			wire:   func(g *httpsec.Guards) { g.RequireAuthenticationWithin(0) },
			assert: panicsNaming("window"),
		},
		{
			name:   "a negative per-route window",
			wire:   func(g *httpsec.Guards) { g.RequireAuthenticationWithin(-time.Second) },
			assert: panicsNaming("window"),
		},
		{
			name: "recency guards wire without a panic",
			wire: func(g *httpsec.Guards) {
				g.RequireRecentAuthentication()
				g.RequireAuthenticationWithin(time.Minute)
			},
			assert: func(t *testing.T, wire func()) {
				t.Helper()
				assert.NotPanics(t, wire)
			},
		},
		{
			name: "a nil checker",
			wire: func(g *httpsec.Guards) {
				httpsec.ResourceOwnerships[string](g, "admin", "user", nil)
			},
			assert: panics("httpsec: ResourceOwnerships needs a non-nil checker"),
		},
		{
			name: "a nil extractor",
			wire: func(g *httpsec.Guards) {
				httpsec.ResourceOwnerships(g, "admin", "user", recordOwner(true, nil)).ForResource(nil)
			},
			assert: panics("httpsec: ForResource needs a non-nil extractor"),
		},
		{
			name: "a checker and an extractor wire without a panic",
			wire: func(g *httpsec.Guards) {
				httpsec.ResourceOwnerships(g, "admin", "user", recordOwner(true, nil)).ForResource(recordID(nil))
			},
			assert: func(t *testing.T, wire func()) {
				t.Helper()
				assert.NotPanics(t, wire)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			g := mustGuards(t, authorize.NewOwnershipAuthorizer())
			tc.assert(t, func() { tc.wire(g) })
		})
	}
}

// TestRecencyGuard pins when a recency guard lets a session through: only when
// it authenticated no longer ago than the route's window, by the guards' own
// clock, with nothing but an authentication moving that time.
//
// Every row runs its calls in order against one set of guards over a
// controlled clock starting at 09:00, advancing the clock to each call's time
// first, and asserts on what the calls produced. A row with no calls makes one
// at the clock's current time.
func TestRecencyGuard(t *testing.T) {
	t.Parallel()

	clockAt := func(hour, minute int) time.Time {
		return time.Date(2026, 10, 23, hour, minute, 0, 0, time.UTC)
	}

	// authenticatedAt is a session whose last proof of identity was at authAt
	// and which was itself issued at issuedAt: a renewal or a re-authentication
	// issues a new session, and only the second moves authAt.
	authenticatedAt := func(authAt, issuedAt time.Time) *session.Session {
		return &session.Session{
			ID:                "s-1",
			UserID:            "u-1",
			CreatedAt:         issuedAt,
			LastAccessedAt:    issuedAt,
			AuthenticatedAt:   authAt,
			IdleExpiresAt:     issuedAt.Add(30 * time.Minute),
			AbsoluteExpiresAt: issuedAt.Add(12 * time.Hour),
		}
	}

	nineOClock := authenticatedAt(clockAt(9, 0), clockAt(9, 0))

	type testCase struct {
		name string

		// opts are the guards' options beyond the clock and the error handler.
		opts []httpsec.GuardOption

		// systemClock builds the guards without WithGuardClock, and
		// defaultResponse without an error handler.
		systemClock     bool
		defaultResponse bool

		// az is the guards' authorizer, nil meaning one that permits
		// everything; noAuthorizer builds them relying on a chain that
		// publishes none.
		az           func(t *testing.T) authorize.Authorizer
		noAuthorizer bool

		// mw is the guard under test, nil meaning RequireRecentAuthentication.
		mw func(g *httpsec.Guards) func(http.Handler) http.Handler

		noPrincipal bool
		session     *session.Session
		calls       []time.Time

		assert func(t *testing.T, runs []guardRun)
	}

	last := func(runs []guardRun) guardRun { return runs[len(runs)-1] }

	letThrough := func(t *testing.T, runs []guardRun) {
		t.Helper()

		run := last(runs)
		require.NoError(t, run.refusal)
		assert.True(t, run.routeRan, "the route runs for a recent authentication")
		assert.Equal(t, http.StatusOK, run.rec.Code)
	}

	refusedWithin := func(window time.Duration) func(*testing.T, []guardRun) {
		return func(t *testing.T, runs []guardRun) {
			t.Helper()

			run := last(runs)
			require.ErrorIs(t, run.refusal, httpsec.ErrReauthenticationRequired)

			var refusal *httpsec.ReauthenticationRequiredError
			require.ErrorAs(t, run.refusal, &refusal)
			assert.Equal(t, window, refusal.Window, "the refusal names the window the route needed")

			assert.False(t, run.routeRan, "the route is not called")
			assert.Equal(t, http.StatusForbidden, run.rec.Code)
		}
	}

	within := func(window time.Duration) func(g *httpsec.Guards) func(http.Handler) http.Handler {
		return func(g *httpsec.Guards) func(http.Handler) http.Handler {
			return g.RequireAuthenticationWithin(window)
		}
	}

	// privilegedThenRecent stacks the recency guard inside a privilege guard,
	// as the godoc says to.
	privilegedThenRecent := func(g *httpsec.Guards) func(http.Handler) http.Handler {
		privileged := g.ResourcePrivileges("projects", "project").RequireAny("delete")
		recent := g.RequireRecentAuthentication()

		return func(route http.Handler) http.Handler { return privileged(recent(route)) }
	}

	cases := []testCase{
		{
			name:    "fresh session",
			session: nineOClock,
			calls:   []time.Time{clockAt(9, 10)},
			assert:  letThrough,
		},
		{
			name:    "stale session",
			session: nineOClock,
			calls:   []time.Time{clockAt(9, 16)},
			assert:  refusedWithin(httpsec.DefaultRecentAuthenticationWindow),
		},
		{
			name:    "at the window's end",
			session: nineOClock,
			calls:   []time.Time{clockAt(9, 15)},
			assert:  letThrough,
		},
		{
			name:    "a renewal does not make a session fresh",
			session: authenticatedAt(clockAt(9, 0), clockAt(9, 10)),
			calls:   []time.Time{clockAt(9, 20)},
			assert:  refusedWithin(httpsec.DefaultRecentAuthenticationWindow),
		},
		{
			name:        "no principal",
			noPrincipal: true,
			session:     nineOClock,
			calls:       []time.Time{clockAt(9, 10)},
			assert: func(t *testing.T, runs []guardRun) {
				run := last(runs)
				require.ErrorIs(t, run.refusal, httpsec.ErrAuthenticationRequired)
				assert.NotErrorIs(t, run.refusal, httpsec.ErrReauthenticationRequired)
				assert.False(t, run.routeRan)
				assert.Equal(t, http.StatusUnauthorized, run.rec.Code)
			},
		},
		{
			name:         "no authorizer",
			noAuthorizer: true,
			session:      nineOClock,
			calls:        []time.Time{clockAt(9, 10)},
			assert: func(t *testing.T, runs []guardRun) {
				run := last(runs)
				require.ErrorIs(t, run.refusal, authorize.ErrAccessDenied)
				assert.NotErrorIs(t, run.refusal, httpsec.ErrReauthenticationRequired)
				assert.False(t, run.routeRan)
			},
		},
		{
			name: "behind a privilege guard the caller lacks",
			az: func(t *testing.T) authorize.Authorizer {
				return refusingAuthorizer(t, fmt.Errorf("%w: no delete on projects/project",
					authorize.ErrAccessDenied))
			},
			mw:      privilegedThenRecent,
			session: nineOClock,
			calls:   []time.Time{clockAt(9, 16)},
			assert: func(t *testing.T, runs []guardRun) {
				run := last(runs)
				require.ErrorIs(t, run.refusal, authorize.ErrAccessDenied,
					"an unprivileged caller is told access denied, not to re-authenticate")
				assert.NotErrorIs(t, run.refusal, httpsec.ErrReauthenticationRequired)
				assert.False(t, run.routeRan)
			},
		},
		{
			name:    "behind a privilege guard the caller holds",
			mw:      privilegedThenRecent,
			session: nineOClock,
			calls:   []time.Time{clockAt(9, 16)},
			assert:  refusedWithin(httpsec.DefaultRecentAuthenticationWindow),
		},
		{
			name:    "zero authentication time",
			mw:      within(24 * time.Hour),
			session: authenticatedAt(time.Time{}, clockAt(9, 0)),
			calls:   []time.Time{clockAt(9, 1)},
			assert:  refusedWithin(24 * time.Hour),
		},
		{
			name:    "repeated use does not slide the window",
			session: nineOClock,
			calls:   []time.Time{clockAt(9, 5), clockAt(9, 10), clockAt(9, 14), clockAt(9, 16)},
			assert: func(t *testing.T, runs []guardRun) {
				for _, run := range runs[:3] {
					assert.True(t, run.routeRan, "each call inside the window runs")
				}

				refusedWithin(httpsec.DefaultRecentAuthenticationWindow)(t, runs)
			},
		},
		{
			name:    "a re-authentication makes it fresh",
			session: authenticatedAt(clockAt(9, 30), clockAt(9, 30)),
			calls:   []time.Time{clockAt(9, 40)},
			assert:  letThrough,
		},
		{
			name:    "consumer guards-wide window",
			opts:    []httpsec.GuardOption{httpsec.WithRecentAuthenticationWindow(2 * time.Hour)},
			session: nineOClock,
			calls:   []time.Time{clockAt(10, 30)},
			assert:  letThrough,
		},
		{
			name:    "consumer guards-wide window on the refusal",
			opts:    []httpsec.GuardOption{httpsec.WithRecentAuthenticationWindow(2 * time.Hour)},
			session: nineOClock,
			calls:   []time.Time{clockAt(11, 1)},
			assert:  refusedWithin(2 * time.Hour),
		},
		{
			name:    "a route's own window wins",
			mw:      within(5 * time.Minute),
			session: nineOClock,
			calls:   []time.Time{clockAt(9, 6)},
			assert:  refusedWithin(5 * time.Minute),
		},
		{
			name:        "system clock by default",
			systemClock: true,
			session:     authenticatedAt(time.Now().Add(-time.Minute), time.Now().Add(-time.Minute)),
			assert:      letThrough,
		},
		{
			name:        "system clock by default, stale",
			systemClock: true,
			session: authenticatedAt(time.Now().Add(-16*time.Minute),
				time.Now().Add(-16*time.Minute)),
			assert: refusedWithin(httpsec.DefaultRecentAuthenticationWindow),
		},
		{
			name:    "consumer time source",
			session: nineOClock,
			calls:   []time.Time{clockAt(9, 0), clockAt(9, 16)},
			assert: func(t *testing.T, runs []guardRun) {
				assert.True(t, runs[0].routeRan, "the first call, at the source's 09:00, runs")
				refusedWithin(httpsec.DefaultRecentAuthenticationWindow)(t, runs)
			},
		},
		{
			// A principal and no session, as an API key, HTTP Basic or a
			// consumer's own first factor publishes.
			name:   "API key caller",
			calls:  []time.Time{clockAt(9, 10)},
			assert: refusedWithin(httpsec.DefaultRecentAuthenticationWindow),
		},
		{
			name: "consumer authentication time",
			opts: []httpsec.GuardOption{httpsec.WithAuthenticationTime(
				func(ctx context.Context) (time.Time, bool) {
					if _, ok := identity.PrincipalFromContext(ctx); !ok {
						return time.Time{}, false
					}

					return clockAt(9, 0), true
				})},
			calls:  []time.Time{clockAt(9, 10)},
			assert: letThrough,
		},
		{
			name: "consumer source reports none",
			opts: []httpsec.GuardOption{httpsec.WithAuthenticationTime(
				func(context.Context) (time.Time, bool) { return time.Time{}, false })},
			// A fresh session is on the request, and still the consumer's
			// source is the only one asked.
			session: nineOClock,
			calls:   []time.Time{clockAt(9, 10)},
			assert:  refusedWithin(httpsec.DefaultRecentAuthenticationWindow),
		},
		{
			// A source that reports a time but a zero one is absent all the
			// same, even against the largest window a guard can be given.
			name: "consumer source reports a zero time",
			opts: []httpsec.GuardOption{
				httpsec.WithRecentAuthenticationWindow(time.Duration(math.MaxInt64)),
				httpsec.WithAuthenticationTime(
					func(context.Context) (time.Time, bool) { return time.Time{}, true }),
			},
			calls:  []time.Time{clockAt(9, 10)},
			assert: refusedWithin(time.Duration(math.MaxInt64)),
		},
		{
			// Pinned deliberately: replicas' clocks disagree by seconds, and a
			// session that just signed in must not be refused for it.
			name:    "an authentication time ahead of the clock",
			session: authenticatedAt(clockAt(12, 0), clockAt(12, 0)),
			calls:   []time.Time{clockAt(9, 0)},
			assert:  letThrough,
		},
		{
			name:            "default response",
			defaultResponse: true,
			session:         nineOClock,
			calls:           []time.Time{clockAt(9, 16)},
			assert: func(t *testing.T, runs []guardRun) {
				run := last(runs)
				assert.False(t, run.routeRan)
				assert.Equal(t, http.StatusForbidden, run.rec.Code)
				assert.Empty(t, run.rec.Body.String(), "the default response carries no body")
			},
		},
		{
			name:    "consumer error handler",
			mw:      within(5 * time.Minute),
			session: nineOClock,
			calls:   []time.Time{clockAt(9, 6)},
			assert: func(t *testing.T, runs []guardRun) {
				run := last(runs)
				require.Error(t, run.refusal, "the handler received the refusal")

				var refusal *httpsec.ReauthenticationRequiredError
				require.ErrorAs(t, run.refusal, &refusal)
				assert.Equal(t, 5*time.Minute, refusal.Window)
				assert.False(t, run.routeRan)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			clk := clockwork.NewFakeClockAt(clockAt(9, 0))

			// refusal is what the consumer's error handler last received; it
			// is reset before every call.
			var refusal error

			opts := append([]httpsec.GuardOption(nil), tc.opts...)
			if !tc.systemClock {
				opts = append(opts, httpsec.WithGuardClock(clk))
			}
			if !tc.defaultResponse {
				opts = append(opts, httpsec.WithGuardErrorHandler(
					func(w http.ResponseWriter, _ *http.Request, err error) {
						refusal = err

						w.WriteHeader(httpsec.StatusForError(err))
					}))
			}

			var az authorize.Authorizer
			switch {
			case tc.noAuthorizer:
				opts = append(opts, httpsec.WithChainAuthorizer())
			case tc.az != nil:
				az = tc.az(t)
			default:
				az = permittingAuthorizer(t)
			}

			g := mustGuards(t, az, opts...)

			mw := g.RequireRecentAuthentication()
			if tc.mw != nil {
				mw = tc.mw(g)
			}

			ctx := t.Context()
			if !tc.noPrincipal {
				ctx = identity.WithPrincipal(ctx, testPrincipal())
			}
			if tc.session != nil {
				ctx = httpsec.WithSession(ctx, tc.session)
			}

			calls := tc.calls
			if len(calls) == 0 {
				calls = []time.Time{clk.Now()}
			}

			runs := make([]guardRun, 0, len(calls))
			for _, at := range calls {
				clk.Advance(at.Sub(clk.Now()))
				refusal = nil

				run := runGuard(t, mw,
					httptest.NewRequestWithContext(ctx, http.MethodGet, "/projects/p-1", nil))
				run.refusal = refusal
				runs = append(runs, run)
			}

			tc.assert(t, runs)
		})
	}
}

// TestGuards_DPoPChallenge pins that a guard behind a chain with a built-in
// bearer refuses a caller nothing authenticated with the challenge the chain's
// own refusal carries: DPoP's with DPoP on, and Bearer without it.
//
// It stands on its own: a whole chain, run as net/http middleware, in front
// of the guard.
func TestGuards_DPoPChallenge(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		d      *httpsec.DPoP
		opts   func(seen *http.Header) []httpsec.GuardOption
		assert func(t *testing.T, rec *httptest.ResponseRecorder, seen http.Header)
	}

	challenged := func(challenges ...string) func(*testing.T, *httptest.ResponseRecorder, http.Header) {
		return func(t *testing.T, rec *httptest.ResponseRecorder, _ http.Header) {
			t.Helper()

			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.Equal(t, challenges, rec.Header().Values("WWW-Authenticate"))
		}
	}

	cases := []testCase{
		{
			name:   "DPoP optional: the DPoP and Bearer challenges",
			d:      &httpsec.DPoP{PublicURL: dpopPublicURL},
			assert: challenged(`DPoP algs="ES256"`, "Bearer"),
		},
		{
			name:   "DPoP required: the DPoP challenge alone",
			d:      &httpsec.DPoP{PublicURL: dpopPublicURL, Require: true},
			assert: challenged(`DPoP algs="ES256"`),
		},
		{
			name:   "DPoP off: the Bearer challenge, as the bearer chain's own 401s carry",
			assert: challenged("Bearer"),
		},
		{
			name: "a consumer's error handler finds the challenge set, as the chain's does",
			d:    &httpsec.DPoP{PublicURL: dpopPublicURL},
			opts: func(seen *http.Header) []httpsec.GuardOption {
				return []httpsec.GuardOption{httpsec.WithGuardErrorHandler(
					func(w http.ResponseWriter, _ *http.Request, err error) {
						*seen = w.Header().Clone()

						w.WriteHeader(httpsec.StatusForError(err))
					})}
			},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, seen http.Header) {
				challenged(`DPoP algs="ES256"`, "Bearer")(t, rec, seen)
				assert.Equal(t, []string{`DPoP algs="ES256"`, "Bearer"}, seen.Values("WWW-Authenticate"))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := newDPoPBearerWorld(t)
			chain := w.chain(signedBearer, tc.d)

			var seen http.Header

			var opts []httpsec.GuardOption
			if tc.opts != nil {
				opts = tc.opts(&seen)
			}

			g := mustGuards(t, NewMockAuthorizer(gomock.NewController(t)), opts...)
			h := chain.Middleware()(g.RequireAuthenticated()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("the route must not run")
			})))

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com/api/orders", nil))

			tc.assert(t, rec, seen)
		})
	}
}

// countingRoles is a role loader that grants privileges by role and counts its
// calls, so a test can say how many times a request went to the store.
type countingRoles struct {
	calls atomic.Int64
	grant []*identity.ResourcePrivileges
	err   error
}

func (c *countingRoles) LoadPrivileges(context.Context, string) ([]*identity.ResourcePrivileges, error) {
	c.calls.Add(1)

	return c.grant, c.err
}

// readOn grants "read" on group/resource.
func readOn(group, resource string) *identity.ResourcePrivileges {
	return &identity.ResourcePrivileges{
		Group: group, Resource: resource,
		Privileges: []identity.Privilege{{Name: "read", Granted: true, Scope: identity.ScopeAll}},
	}
}

// TestGuards_Require pins the guard for any requirement: it refuses with the
// requirement's own error, tells an outage from a denial, and an absent
// requirement fails when the guard is built.
func TestGuards_Require(t *testing.T) {
	t.Parallel()

	errRoleStore := errors.New("guards_test: the role store is unreachable")

	allOfLeadAndDeal := func() authorize.Requirement {
		return authorize.AllOf(
			authorize.HasPrivilege("crm", "lead", "read"),
			authorize.HasPrivilege("crm", "deal", "read"),
		)
	}

	type testCase struct {
		name      string
		req       authorize.Requirement
		roles     *countingRoles
		principal *identity.Principal
		assert    func(t *testing.T, build error, run guardRun)
	}

	withRole := func() *identity.Principal {
		p := testPrincipal()
		p.ActiveRole = &identity.AssignedRole{Name: "sales", Primary: true}

		return p
	}

	cases := []testCase{
		{
			name:      "all of: both resources granted",
			req:       allOfLeadAndDeal(),
			roles:     &countingRoles{grant: []*identity.ResourcePrivileges{readOn("crm", "lead"), readOn("crm", "deal")}},
			principal: withRole(),
			assert: func(t *testing.T, build error, run guardRun) {
				require.NoError(t, build)
				require.NoError(t, run.refusal)
				assert.True(t, run.routeRan)
			},
		},
		{
			name:      "all of: one resource missing is a denial and the route does not run",
			req:       allOfLeadAndDeal(),
			roles:     &countingRoles{grant: []*identity.ResourcePrivileges{readOn("crm", "lead")}},
			principal: withRole(),
			assert: func(t *testing.T, build error, run guardRun) {
				require.NoError(t, build)
				require.ErrorIs(t, run.refusal, authorize.ErrAccessDenied)
				assert.Equal(t, http.StatusForbidden, httpsec.StatusForError(run.refusal))
				assert.False(t, run.routeRan)
			},
		},
		{
			name:      "anonymous caller is told to authenticate",
			req:       allOfLeadAndDeal(),
			roles:     &countingRoles{},
			principal: nil,
			assert: func(t *testing.T, build error, run guardRun) {
				require.NoError(t, build)
				require.ErrorIs(t, run.refusal, httpsec.ErrAuthenticationRequired)
				assert.False(t, run.routeRan)
			},
		},
		{
			name:      "an outage is a dependency failure and not a denial",
			req:       allOfLeadAndDeal(),
			roles:     &countingRoles{err: errRoleStore},
			principal: withRole(),
			assert: func(t *testing.T, build error, run guardRun) {
				require.NoError(t, build)
				require.ErrorIs(t, run.refusal, errRoleStore)
				assert.NotErrorIs(t, run.refusal, authorize.ErrAccessDenied)
				assert.False(t, run.routeRan)
			},
		},
		{
			name:  "an absent requirement fails when the guard is built",
			req:   nil,
			roles: &countingRoles{},
			assert: func(t *testing.T, build error, _ guardRun) {
				require.ErrorIs(t, build, httpsec.ErrConfig)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var run guardRun

			az, err := authorize.NewPrivilegeAuthorizer(tc.roles)
			require.NoError(t, err)

			g := mustGuards(t, az, capturing(&run))

			mw, build := g.Require(tc.req)
			if build != nil {
				assert.Nil(t, mw)
				tc.assert(t, build, run)

				return
			}

			out := runGuard(t, mw, guardRequest(t, tc.principal, nil))
			run.rec, run.routeRan = out.rec, out.routeRan

			tc.assert(t, build, run)
		})
	}
}
