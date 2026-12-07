package httpsec_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/session"
)

// orderOutcome is one request's answer, whichever world served it: the
// refusal the chain returned, the status it or a handler answered, the
// headers, and the access denials the chain reported.
type orderOutcome struct {
	err    error
	status int
	header http.Header
	denied []event.Event
}

// TestAdminCheckOrder pins D4's check order where the administration endpoints
// can observe it: each row is a request failing two adjacent checks at once,
// and asserts the earlier check's answer. A row whose later check answered
// instead has the order wrong.
//
// Pairs no request can make fail together are left out, each for its reason:
//
//   - path canonicalisation (1) and the chain's authentication and gates (3,
//     4) against each other: they are the chain's own layers, ordered and
//     pinned by its tests, and run before the administration interceptor;
//   - the token's scope (3) against the super role (5): the provider fixture
//     signs in only super administrators, and the caller-gate row below pins
//     the authentication side of the pair;
//   - recency (8) against the list budget (9), and the list budget against
//     the body (10): recency judges writes, the budget lists, and a list has
//     no body. The budget is pinned against the added requirement before it
//     and the list's query after it instead;
//   - the store's super-actor rule against its self rule (12), and either
//     against an unknown record (13): one store call judges them all and
//     returns one answer, so their order is the store's (admin-write-guards),
//     not observable over HTTP.
func TestAdminCheckOrder(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		run    func(t *testing.T) orderOutcome
		assert func(t *testing.T, out orderOutcome)
	}

	ops := &identity.AssignedRole{ID: "g-ops", Name: "ops", Primary: true}
	nonSuper := &identity.Principal{ID: "u-ops", Username: "ops@example.com", Roles: []*identity.AssignedRole{ops}, ActiveRole: ops}

	const (
		deactivate = "/admin/users/42/deactivate"
		ownPath    = "/admin/users/u-admin"
	)

	stale := 20 * time.Minute
	oversized := `{"name":"` + strings.Repeat("a", 65*1024) + `"}`
	denyOn := func(op string) []httpsec.AdminOption {
		return []httpsec.AdminOption{httpsec.WithAdminOperation(op, authorize.HasAnyRole("owner"))}
	}

	// cookie runs one request through a cookie world whose operations are
	// answered by a recorder: the interceptor's own checks, before any
	// handler. withToken presents the session's CSRF token.
	cookie := func(setup adminCookieSetup, method, path string, withToken bool) func(t *testing.T) orderOutcome {
		return func(t *testing.T) orderOutcome {
			t.Helper()

			w := newAdminCookieWorld(t, setup)

			req := adminGet(t.Context(), path)
			req.Method = method

			if withToken {
				req.Header.Set(httpsec.DefaultCSRFTokenHeader, adminCSRFToken)
			}

			out := adminSend(t, w.chain, w.served, req)
			require.Empty(t, out.served, "no operation ran")

			return orderOutcome{err: out.err, status: out.status, header: out.header, denied: w.events.named(event.AdminAccessDenied)}
		}
	}

	// users runs one request through the user routes' real handlers over
	// strict store doubles: a store call the row did not expect fails it.
	users := func(setup adminUsersSetup, expect func(w *adminUsersWorld), req adminUsersRequest) func(t *testing.T) orderOutcome {
		return func(t *testing.T) orderOutcome {
			t.Helper()

			w := newAdminUsersWorld(t, setup)
			if expect != nil {
				expect(w)
			}

			out := w.send(t, req)

			return orderOutcome{err: out.err, status: out.status, header: out.header, denied: w.deniedEvents()}
		}
	}

	refused := func(status int, kind error) func(t *testing.T, out orderOutcome) {
		return func(t *testing.T, out orderOutcome) {
			t.Helper()

			require.ErrorIs(t, out.err, kind)
			assert.Equal(t, status, out.status)
		}
	}

	superActorRefused := func(t *testing.T, out orderOutcome) {
		t.Helper()

		var esc admin.EscalationError
		require.ErrorAs(t, out.err, &esc)
		assert.Equal(t, admin.RuleSuperActor, esc.Rule)
		assert.Equal(t, http.StatusForbidden, out.status)
		require.Len(t, out.denied, 1)
		assert.Equal(t, string(admin.RuleSuperActor), out.denied[0].Cause)
	}

	requirementDenied := func(t *testing.T, out orderOutcome) {
		t.Helper()

		require.ErrorIs(t, out.err, authorize.ErrAccessDenied)
		assert.Equal(t, http.StatusForbidden, out.status)

		var esc admin.EscalationError
		assert.NotErrorAs(t, out.err, &esc, "not the super role's refusal")
	}

	reauthenticate := func(t *testing.T, out orderOutcome) {
		t.Helper()

		var stale *httpsec.ReauthenticationRequiredError
		require.ErrorAs(t, out.err, &stale)
		assert.Equal(t, http.StatusForbidden, out.status)
	}

	methodRefused := func(t *testing.T, out orderOutcome) {
		t.Helper()

		require.NoError(t, out.err)
		assert.Equal(t, http.StatusMethodNotAllowed, out.status)
		assert.Equal(t, "GET, POST", out.header.Get("Allow"))
	}

	selfRefused := func(t *testing.T, out orderOutcome) {
		t.Helper()

		var esc admin.EscalationError
		require.ErrorAs(t, out.err, &esc)
		assert.Equal(t, admin.RuleSelf, esc.Rule)
		assert.Equal(t, http.StatusForbidden, out.status)
		require.Len(t, out.denied, 1)
		assert.Equal(t, string(admin.RuleSelf), out.denied[0].Cause)
	}

	ownWeakTag := func(w *adminUsersWorld) {
		w.checker.EXPECT().CheckTarget(gomock.Any(), adminSelf).Return(admin.EscalationError{Rule: admin.RuleSelf})
	}

	cases := []testCase{
		// The method (2) against the chain's layers and the interceptor's own
		// checks after it.
		{
			name:   "method before the caller: a request with no credential, of a method the route does not serve, is 405",
			run:    cookie(adminCookieSetup{}, http.MethodOptions, "/admin/users", false),
			assert: methodRefused,
		},
		{
			name:   "the chain's CSRF check before the method: a write of a method the route does not serve, without the token, is refused as cross-site",
			run:    cookie(adminCookieSetup{principal: adminSuperPrincipal()}, http.MethodPut, "/admin/users", false),
			assert: refused(http.StatusForbidden, httpsec.ErrCrossSiteRequest),
		},
		{
			name:   "method before the super role: a caller who is no super administrator is answered 405",
			run:    cookie(adminCookieSetup{principal: nonSuper}, http.MethodDelete, "/admin/users", true),
			assert: methodRefused,
		},

		// The caller (3) and the chain's gates (4) against the super role (5).
		{
			name: "the caller before the super role: an unadmitted caller who is no super administrator is 401",
			run: func(t *testing.T) orderOutcome {
				t.Helper()

				s := adminSessionOf(nonSuper, adminSignedIn)
				w := newAdminCookieWorld(t, adminCookieSetup{chain: []httpsec.Option{
					httpsec.RegisterInterceptor(adminHeaderAuthenticator{s: s, principal: nonSuper}, httpsec.OrderBearerToken),
				}})

				req := adminGet(t.Context(), "/admin/users")
				req.Header.Set("Authorization", adminCustomScheme)

				out := adminSend(t, w.chain, w.served, req)

				return orderOutcome{err: out.err, status: out.status, header: out.header, denied: w.events.named(event.AdminAccessDenied)}
			},
			assert: func(t *testing.T, out orderOutcome) {
				refused(http.StatusUnauthorized, httpsec.ErrAuthenticationRequired)(t, out)
				assert.Empty(t, out.denied, "the super role was never judged")
			},
		},
		{
			name: "the chain's gates before the super role: a caller owing a second factor, who is no super administrator, gets the gate's refusal",
			run: func(t *testing.T) orderOutcome {
				t.Helper()

				h := newEnrolHarness(t)
				h.extraMethods = []mfa.Method{enrolledEmailMethod(t, false)}

				// The harness's caller (testPrincipal) holds no role at all.
				s := h.sessionIn(t, factor.Password, session.MFAPending)

				opts := append(h.options(t, s), adminCookieChain()...)
				opts = append(opts, httpsec.EnableAdminEndpoints(adminDeps(t)))

				c, err := httpsec.New(opts...)
				require.NoError(t, err)

				out := serve(t, c, adminGet(t.Context(), "/admin/users"))

				return orderOutcome{err: out.err, status: out.rec.Code, header: out.rec.Header()}
			},
			assert: func(t *testing.T, out orderOutcome) {
				var challenge *httpsec.ChallengeError
				require.ErrorAs(t, out.err, &challenge)
				assert.Equal(t, policy.ChallengeMFA, challenge.Kind)
			},
		},

		// The super role (5), the added requirement (6), the chain's CSRF check
		// (7) and recency (8).
		{
			name:   "the super role before the added requirement",
			run:    cookie(adminCookieSetup{principal: nonSuper, admin: denyOn(httpsec.OperationAdminUsersList)}, http.MethodGet, "/admin/users", true),
			assert: superActorRefused,
		},
		{
			// The chain's CSRF layer and the consumer's cookie authenticator
			// run before the administration interceptor, so a missing token
			// is answered before the interceptor's own checks.
			name:   "the chain's CSRF check before the super role",
			run:    cookie(adminCookieSetup{principal: nonSuper}, http.MethodPost, deactivate, false),
			assert: refused(http.StatusForbidden, httpsec.ErrCrossSiteRequest),
		},
		{
			name:   "the chain's CSRF check before the added requirement",
			run:    cookie(adminCookieSetup{principal: adminSuperPrincipal(), admin: denyOn(httpsec.OperationAdminUsersDeactivate)}, http.MethodPost, deactivate, false),
			assert: refused(http.StatusForbidden, httpsec.ErrCrossSiteRequest),
		},
		{
			name:   "the chain's CSRF check before recency",
			run:    cookie(adminCookieSetup{principal: adminSuperPrincipal(), signedIn: stale}, http.MethodPost, deactivate, false),
			assert: refused(http.StatusForbidden, httpsec.ErrCrossSiteRequest),
		},
		{
			name: "the added requirement before recency",
			run: cookie(adminCookieSetup{
				principal: adminSuperPrincipal(), signedIn: stale, admin: denyOn(httpsec.OperationAdminUsersDeactivate),
			}, http.MethodPost, deactivate, true),
			assert: requirementDenied,
		},

		// The list budget (9) against the requirement before it, and the
		// list's query after it.
		{
			name: "the added requirement before the list budget",
			run: users(adminUsersSetup{admin: append(denyOn(httpsec.OperationAdminUsersList),
				httpsec.WithAdminListLimiter(roleChargerDown{}, time.Minute))}, nil,
				adminUsersRequest{method: http.MethodGet, path: "/admin/users"}),
			assert: requirementDenied,
		},
		{
			name: "the list budget before the query",
			run: users(adminUsersSetup{admin: []httpsec.AdminOption{httpsec.WithAdminListLimiter(roleChargerDown{}, time.Minute)}}, nil,
				adminUsersRequest{method: http.MethodGet, path: "/admin/users?active=maybe"}),
			assert: refused(http.StatusServiceUnavailable, httpsec.ErrAdminListUnavailable),
		},

		// The body (10) against the checks before it.
		{
			name:   "the super role before the body: 403, not 413",
			run:    users(adminUsersSetup{principal: nonSuper}, nil, adminUsersRequest{method: http.MethodPost, path: "/admin/users", body: oversized}),
			assert: superActorRefused,
		},
		{
			name: "the added requirement before the body",
			run: users(adminUsersSetup{admin: denyOn(httpsec.OperationAdminUsersCreate)}, nil,
				adminUsersRequest{method: http.MethodPost, path: "/admin/users", body: oversized}),
			assert: requirementDenied,
		},
		{
			name:   "recency before the body",
			run:    users(adminUsersSetup{signedIn: stale}, nil, adminUsersRequest{method: http.MethodPost, path: "/admin/users", body: oversized}),
			assert: reauthenticate,
		},

		// Within the body: media type (415), size (413), decoding (400), the
		// field allowlist (422).
		{
			name:   "the media type before the size",
			run:    users(adminUsersSetup{}, nil, adminUsersRequest{method: http.MethodPost, path: "/admin/users", body: oversized, contentType: "text/plain"}),
			assert: refused(http.StatusUnsupportedMediaType, httpsec.ErrAdminMediaType),
		},
		{
			name:   "the size before decoding",
			run:    users(adminUsersSetup{}, nil, adminUsersRequest{method: http.MethodPost, path: "/admin/users", body: oversized + "{}"}),
			assert: refused(http.StatusRequestEntityTooLarge, httpsec.ErrAdminBodyTooLarge),
		},
		{
			name:   "decoding before the field allowlist",
			run:    users(adminUsersSetup{}, nil, adminUsersRequest{method: http.MethodPost, path: "/admin/users", body: `{"password":"x"}{}`}),
			assert: refused(http.StatusBadRequest, httpsec.ErrAdminMalformed),
		},

		// The body (10) against If-Match (11).
		{
			name:   "the field allowlist before If-Match: 422, not 428",
			run:    users(adminUsersSetup{}, nil, adminUsersRequest{method: http.MethodPatch, path: adminAdaPath, body: `{"active":true}`}),
			assert: refused(http.StatusUnprocessableEntity, httpsec.ErrAdminFieldRefused),
		},
		{
			name:   "decoding before If-Match: 400, not 428",
			run:    users(adminUsersSetup{}, nil, adminUsersRequest{method: http.MethodPatch, path: adminAdaPath, body: `{"name":"x"}{}`}),
			assert: refused(http.StatusBadRequest, httpsec.ErrAdminMalformed),
		},

		// If-Match (11) against the store's rules (12): the strict doubles
		// fail a row that asks the store anything.
		{
			name:   "If-Match's presence before the store's rules: the caller's own record without it is 428",
			run:    users(adminUsersSetup{}, nil, adminUsersRequest{method: http.MethodPatch, path: ownPath, body: `{"name":"Me"}`}),
			assert: refused(http.StatusPreconditionRequired, httpsec.ErrAdminPreconditionRequired),
		},
		{
			name:   "If-Match's form before the store's rules: the caller's own record with a malformed tag is 400",
			run:    users(adminUsersSetup{}, nil, adminUsersRequest{method: http.MethodPatch, path: ownPath, body: `{"name":"Me"}`, ifMatch: []string{`"07"`}}),
			assert: refused(http.StatusBadRequest, httpsec.ErrAdminMalformed),
		},

		// The store's rules (12) and existence (13) against the version (13).
		{
			name:   "the caller's own record before the version: a weak tag is 403, not 412",
			run:    users(adminUsersSetup{}, ownWeakTag, adminUsersRequest{method: http.MethodPatch, path: ownPath, body: `{"name":"Me"}`, ifMatch: []string{`W/"3"`}}),
			assert: selfRefused,
		},
		{
			name: "the caller's own record before the version: tags none of which can be current are 403, and the record is never read",
			run: users(adminUsersSetup{}, ownWeakTag,
				adminUsersRequest{method: http.MethodPost, path: ownPath + "/deactivate", ifMatch: []string{`"1", "2"`}}),
			assert: selfRefused,
		},
		{
			name: "an unknown record before the version: a weak tag is 404, not 412",
			run: users(adminUsersSetup{}, func(w *adminUsersWorld) {
				w.checker.EXPECT().CheckTarget(gomock.Any(), adminAda).Return(admin.ErrNotFound)
			}, adminUsersRequest{method: http.MethodDelete, path: adminAdaPath, ifMatch: []string{`"0"`}}),
			assert: refused(http.StatusNotFound, admin.ErrNotFound),
		},

		// The version (13) against last-holder protection (14).
		{
			name: "the version before last-holder protection: deleting the last super role with stale tags is 412, and nothing is written",
			run: func(t *testing.T) orderOutcome {
				t.Helper()

				w := newRoleWorld(t, roleWorldSetup{})
				w.roles.EXPECT().GetRole(gomock.Any(), "root").Return(admin.Role{Name: "root", SuperRole: true, Version: 1, Assigned: 1}, nil)
				// No DeleteRole is expected: its 409 is never reached.

				a := w.send(t, roleReq{method: http.MethodDelete, path: "/admin/roles/root?force=true", ifMatch: `"5", "6"`})

				return orderOutcome{err: a.err, status: a.status, header: a.header}
			},
			assert: func(t *testing.T, out orderOutcome) {
				refused(http.StatusPreconditionFailed, admin.ErrStaleUpdate)(t, out)
				assert.False(t, errors.Is(out.err, admin.ErrLastHolder))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out := tc.run(t)
			tc.assert(t, out)

			// Every answer under the prefix, a refusal included, is never
			// stored.
			assert.Equal(t, "no-store", out.header.Get("Cache-Control"))
		})
	}
}
