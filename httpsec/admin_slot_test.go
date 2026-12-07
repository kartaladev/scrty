package httpsec_test

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/session"
)

// TestAdminRoutesBeforeRules pins that the consumer's authorization rules never
// judge a built-in administration route: the routes answer before the
// authorization stage (slot 900), so a rule denying everything under /admin
// is never asked about them, while it still judges the consumer's own routes
// there.
func TestAdminRoutesBeforeRules(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		path   string
		assert func(t *testing.T, out served, judged int64)
	}

	// answeredByAdmin is a request the administration endpoints answered
	// themselves: the rule was never asked, its denial is not the answer, and
	// the application never ran.
	answeredByAdmin := func(t *testing.T, out served, judged int64) {
		t.Helper()

		assert.Zero(t, judged, "the consumer's rule judged a built-in administration route")
		assert.NotErrorIs(t, out.err, authorize.ErrAccessDenied, "the rule's denial answered")
		assert.False(t, out.handlerRan, "the application answered a built-in administration route")
		assert.Equal(t, "no-store", out.rec.Header().Get("Cache-Control"))
	}

	cases := []testCase{
		{name: "user listing", path: "/admin/users", assert: answeredByAdmin},
		{name: "one user", path: "/admin/users/42", assert: answeredByAdmin},
		{name: "a user's roles", path: "/admin/users/42/roles", assert: answeredByAdmin},
		{name: "one role", path: "/admin/roles/ops", assert: answeredByAdmin},
		{
			// The control shows the rule is live: under the same prefix, a
			// path no administration route answers is the consumer's, and the
			// rule denies it.
			name: "the consumer's own route under the prefix (control)",
			path: "/admin/reports",
			assert: func(t *testing.T, out served, judged int64) {
				t.Helper()

				assert.Equal(t, int64(1), judged, "the rule judged the consumer's route")
				require.ErrorIs(t, out.err, authorize.ErrAccessDenied)
				assert.False(t, out.handlerRan)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sessions, err := session.New()
			require.NoError(t, err)

			principal := adminSuperPrincipal()

			s, err := sessions.Create(t.Context(), principal.ID, session.WithFirstFactor(factor.Password))
			require.NoError(t, err)

			var judged atomic.Int64

			denyAdmin := authorize.Rule[httpsec.Request]{
				Match: func(r httpsec.Request) bool { return strings.HasPrefix(r.Path(), "/admin/") },
				Require: func(context.Context) error {
					judged.Add(1)

					return authorize.ErrAccessDenied
				},
			}

			c, err := httpsec.New(
				httpsec.RegisterInterceptor(adminCarrier{sessions: sessions, s: s, principal: principal}, httpsec.OrderBearerToken),
				httpsec.EnableCSRFProtection(),
				httpsec.EnableSecurityHeaders(),
				httpsec.EnableAdminEndpoints(adminDeps(t)),
				// The real handlers would call the strict store mocks; the recorder
				// answers in their place, so the test judges only the slot.
				(&adminServed{}).option(),
				httpsec.EnableAuthorization(NewMockAuthorizer(gomock.NewController(t)), denyAdmin),
			)
			require.NoError(t, err)

			tc.assert(t, serve(t, c, adminGet(t.Context(), tc.path)), judged.Load())
		})
	}
}

// TestAdminRoutesInsideGates pins the administration slot inside every gate: a
// session that still owes a second factor, a password change, an enrolment or
// a recovery gets that gate's refusal on GET <base>/admin/users, and never
// reaches the route.
func TestAdminRoutesInsideGates(t *testing.T) {
	t.Parallel()

	const base = "/auth"

	type testCase struct {
		name    string
		session func(t *testing.T, h *enrolHarness) *session.Session
		assert  func(t *testing.T, out served)
	}

	inState := func(state session.MFAState, passwordChange bool) func(t *testing.T, h *enrolHarness) *session.Session {
		return func(t *testing.T, h *enrolHarness) *session.Session {
			t.Helper()

			var s *session.Session

			switch state {
			case session.MFARecoveryPending:
				s = h.recoveryPending(t)
			default:
				s = h.sessionIn(t, factor.Password, state)
			}

			if passwordChange {
				s.PasswordChangePending = true
				require.NoError(t, h.sessions.Save(t.Context(), s))
			}

			return s
		}
	}

	refusedByGate := func(kind policy.ChallengeKind) func(t *testing.T, out served) {
		return func(t *testing.T, out served) {
			t.Helper()

			var got *httpsec.ChallengeError
			require.ErrorAs(t, out.err, &got, "the gate's refusal")
			assert.Equal(t, kind, got.Kind)
			assert.False(t, out.handlerRan)
			assert.Equal(t, "no-store", out.rec.Header().Get("Cache-Control"), "a refusal under the prefix is not cached")
		}
	}

	cases := []testCase{
		{name: "second factor owed", session: inState(session.MFAPending, false), assert: refusedByGate(policy.ChallengeMFA)},
		{name: "password change owed", session: inState(session.MFASatisfied, true), assert: refusedByGate(policy.ChallengePasswordChange)},
		{name: "enrolment owed", session: inState(session.MFAEnrolmentPending, false), assert: refusedByGate(policy.ChallengeMFAEnrolment)},
		{name: "recovery owed", session: inState(session.MFARecoveryPending, false), assert: refusedByGate(policy.ChallengeAccountRecovery)},
		{
			// The control: a session owing nothing passes every gate and is
			// answered by the administration endpoints.
			name:    "nothing owed (control)",
			session: inState(session.MFASatisfied, false),
			assert: func(t *testing.T, out served) {
				t.Helper()

				var challenge *httpsec.ChallengeError
				assert.NotErrorAs(t, out.err, &challenge)
				assert.False(t, out.handlerRan, "the administration endpoints answered, not the application")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newEnrolHarness(t)
			h.extraMethods = []mfa.Method{enrolledEmailMethod(t, false)}

			s := tc.session(t, h)

			opts := append(h.options(t, s), adminCookieChain()...)
			opts = append(opts,
				httpsec.EnableRecoveryGateForTest(),
				httpsec.EnablePasswordChangeGate(h.sessions),
				httpsec.EnableAdminEndpoints(adminDeps(t)),
				httpsec.WithBasePath(base),
			)

			c, err := httpsec.New(opts...)
			require.NoError(t, err)

			tc.assert(t, serve(t, c, adminGet(t.Context(), base+"/admin/users")))
		})
	}
}

// TestAdminEscapedPathsJudgedByCSRF pins that an escaped spelling of an
// administration path, which the routes answer as the path it decodes to, is
// judged by the chain's CSRF protection like the plain spelling: New refuses
// any exemption that would let it through (TestAdminEndpointsConstruction), and
// on a chain it accepts, a cross-site POST spelled with escapes never reaches
// the operation.
func TestAdminEscapedPathsJudgedByCSRF(t *testing.T) {
	t.Parallel()

	const origin = "https://app.example.com"

	type testCase struct {
		name   string
		method string
		path   string
		assert func(t *testing.T, out served)
	}

	// refusedBeforeTheOperation asserts the request was refused and neither
	// the operation nor the application answered it. The stores are strict
	// doubles, so an operation that ran would also fail the test.
	refusedBeforeTheOperation := func(t *testing.T, out served) {
		t.Helper()

		require.Error(t, out.err)
		assert.False(t, out.handlerRan)
	}

	cases := []testCase{
		{name: "the plain spelling (control)", method: http.MethodPost, path: "/admin/users", assert: refusedCrossSite},
		{name: "an escaped letter", method: http.MethodPost, path: "/admin/%75sers", assert: refusedCrossSite},
		{name: "escapes in upper-case hex", method: http.MethodPost, path: "/a%64%6Din/users", assert: refusedCrossSite},
		{name: "an escaped prefix", method: http.MethodPost, path: "/%61dmin/roles", assert: refusedCrossSite},
		{name: "an escaped literal of a template route", method: http.MethodPost, path: "/admin/users/42/%64eactivate", assert: refusedBeforeTheOperation},
		{
			// The control showing the escaped spelling is the administration
			// route: a method it does not serve, which CSRF protection never
			// judges, is answered by the route's own 405.
			name:   "the escaped spelling is the administration route (control)",
			method: http.MethodOptions,
			path:   "/admin/%75sers",
			assert: func(t *testing.T, out served) {
				t.Helper()

				require.NoError(t, out.err)
				assert.False(t, out.handlerRan)
				assert.Equal(t, http.StatusMethodNotAllowed, out.rec.Code)
				assert.Contains(t, out.rec.Header().Get("Allow"), http.MethodPost)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sessions, err := session.New()
			require.NoError(t, err)

			principal := adminSuperPrincipal()

			s, err := sessions.Create(t.Context(), principal.ID, session.WithFirstFactor(factor.Password))
			require.NoError(t, err)

			c, err := httpsec.New(
				httpsec.RegisterInterceptor(adminCarrier{sessions: sessions, s: s, principal: principal}, httpsec.OrderBearerToken),
				httpsec.EnableCSRFProtection(),
				httpsec.EnableSecurityHeaders(),
				httpsec.EnableAdminEndpoints(adminDeps(t)),
			)
			require.NoError(t, err)

			req := csrfRequest(t.Context(), tc.method, origin+tc.path,
				map[string]string{"Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"}, "")
			require.Equal(t, tc.path, req.URL.EscapedPath(), "the request keeps the spelling sent")

			tc.assert(t, serve(t, c, req))
		})
	}
}
