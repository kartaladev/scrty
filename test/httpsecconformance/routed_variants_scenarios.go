package httpsecconformance

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
)

// routedVariantsName prefixes every row of the DenyRuleCoversRoutedVariants case,
// so one focused run selects them all.
const routedVariantsName = "DenyRuleCoversRoutedVariants - "

// adminUsersPath is the route every row of the case protects.
const adminUsersPath = "/admin/users"

// routedVariantScenarios is the DenyRuleCoversRoutedVariants case: a deny rule for a
// route selects every spelling the framework's own router sends to that route.
//
// The rows are written against what the router does, not against a framework: where a
// router sends a spelling to the protected handler, the rule must have refused it
// first; where it does not (net/http and gin match exactly), the handler is not
// reached either. So the one table runs on every adapter, and a framework that changes
// how it folds fails the row that compares the rule with its real router.
func routedVariantScenarios() []Scenario {
	return []Scenario{
		routedDenied("fiber defaults, prefix rule, upper-case path",
			httpsec.RequestWithPathPrefix("/admin"), "/ADMIN/users", adminUsersPath, nil),
		routedDenied("fiber defaults, exact rule, trailing slash",
			httpsec.RequestWithPath(adminUsersPath), "/admin/users/", adminUsersPath, nil),
		routedDenied("fiber defaults, HTTPS deployment, upper-case path",
			httpsec.RequestWithPathPrefix("/admin"), "/ADMIN/users", adminUsersPath,
			func(s *ChainSpec) { s.Options = append(s.Options, httpsec.WithHTTPSDeployment()) }),
		routedDenied("fiber sub-app with CaseSensitive mounted under a default parent",
			httpsec.RequestWithPathPrefix("/v1/admin"), "/V1/ADMIN/users", "/v1"+adminUsersPath,
			func(s *ChainSpec) { s.FiberSubApp = "/v1" }),
		routedExactRouting(),
		routedHeaderProfile(),
	}
}

// routedRules is the rule set every deny row uses: a caller must hold the role admin
// where deny matches, and any authenticated caller is permitted elsewhere. The caller
// the rows authenticate holds no role.
func routedRules(deny httpsec.RequestMatcher) []authorize.Rule[httpsec.Request] {
	return []authorize.Rule[httpsec.Request]{
		{Match: deny, Require: authorize.HasAnyRole("admin")},
		{Match: func(httpsec.Request) bool { return true }, Require: authorize.Authenticated()},
	}
}

// routedDenied is one row that sends variant to a route registered at route, behind a
// deny rule, and requires that the route did not run.
func routedDenied(row string, deny httpsec.RequestMatcher, variant, route string, tweak func(*ChainSpec)) Scenario {
	return Scenario{
		Name:    routedVariantsName + row,
		Request: authenticatedRequest(http.MethodGet, variant),
		Build: func(t *testing.T) ChainSpec {
			effects := newEffects(t)
			liveSession(t, effects)

			spec := ChainSpec{
				Options: append(bearerOptions(effects),
					httpsec.EnableAuthorization(fixtureAuthorizer{}, routedRules(deny)...)),
				Effects: effects,
				Routes:  []Route{{Method: http.MethodGet, Path: route, Status: http.StatusOK, Body: RouteBody}},
			}
			if tweak != nil {
				tweak(&spec)
			}

			return spec
		},
		Assert: func(t *testing.T, res Result) {
			assert.False(t, res.RouteRan, "the handler behind the deny rule did not run")
			assertRefusedOrUnrouted(t, res)
		},
	}
}

// assertRefusedOrUnrouted checks the answer was the rule's refusal where the router
// sends the request to the route, or the router's own answer where it does not: a 404,
// or gin's redirect to the canonical path. A framework may report its 404 through its
// error channel, so the refusal is not asserted on an unrouted answer.
func assertRefusedOrUnrouted(t *testing.T, res Result) {
	t.Helper()

	switch res.Status {
	case http.StatusForbidden:
		require.ErrorIs(t, res.Refusal, authorize.ErrAccessDenied)
	case http.StatusNotFound, http.StatusMovedPermanently, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		assert.Failf(t, "unexpected status", "want 403, 404 or a redirect, got %d", res.Status)
	}
}

// routedExactRouting is the row where the consumer chose exact routing on fiber: the
// rule does not match, and fiber answers 404 because no route matches.
func routedExactRouting() Scenario {
	sc := routedDenied("fiber with CaseSensitive and StrictRouting, upper-case path",
		httpsec.RequestWithPathPrefix("/admin"), "/ADMIN/users", adminUsersPath,
		func(s *ChainSpec) { s.FiberCaseSensitive, s.FiberStrictRouting = true, true })

	// The rule must not have matched, so exact routing is unchanged: a 404 that is
	// never the rule's refusal.
	assertNotRun := sc.Assert
	sc.Assert = func(t *testing.T, res Result) {
		assertNotRun(t, res)
		assert.Equal(t, http.StatusNotFound, res.Status)
		assert.NotErrorIs(t, res.Refusal, authorize.ErrAccessDenied)
	}

	return sc
}

// routedHeaderProfile is the row where a header profile selected by a path prefix
// applies to the spelling fiber routes to the profile's route.
func routedHeaderProfile() Scenario {
	const apiCSP = "default-src 'none'; frame-ancestors 'none'"

	return Scenario{
		Name:    routedVariantsName + "fiber defaults, header profile on a prefix, upper-case path",
		Request: sending(RequestSpec{Method: http.MethodGet, Path: "/API/x", ClientAddress: ClientAddress}),
		Build: func(*testing.T) ChainSpec {
			return ChainSpec{
				Options: []httpsec.Option{httpsec.EnableSecurityHeaders(
					httpsec.WithHeaderProfile(httpsec.APIHeaders(), httpsec.RequestWithPathPrefix("/api")))},
				Routes: []Route{{Method: http.MethodGet, Path: "/api/x", Status: http.StatusOK, Body: RouteBody}},
			}
		},
		Assert: func(t *testing.T, res Result) {
			// Where the router sends /API/x to the /api/x route, the profile selected
			// for /api must apply to it. A router that matches exactly never reaches
			// the route, and answers with the default document set, which is not
			// this row's subject.
			if !res.RouteRan {
				assert.Equal(t, http.StatusNotFound, res.Status)

				return
			}

			assert.Equal(t, apiCSP, res.Header.Get("Content-Security-Policy"),
				"the route fiber served carries the profile of the prefix it was routed under")
		},
	}
}
