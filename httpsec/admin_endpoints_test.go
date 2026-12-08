package httpsec_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/session"
)

// adminOperation is one administration operation as the inventory lists it,
// with its path relative to the administration prefix.
type adminOperation struct {
	id, literal string
	method      string
	path        string
	match       httpsec.PathMatch
	shares      string
}

// adminOperations is D2's table, with the opt-in operations (the session
// view, the reset trigger) last: every administration operation, its method, its path under the
// prefix, how the path is matched and the shared path its methods declare.
func adminOperations() []adminOperation {
	const (
		exact    = httpsec.MatchExact
		template = httpsec.MatchTemplate
	)

	return []adminOperation{
		{httpsec.OperationAdminUsersList, "scrty.admin.users.list", http.MethodGet, "/users", exact, "scrty.admin.users"},
		{httpsec.OperationAdminUsersCreate, "scrty.admin.users.create", http.MethodPost, "/users", exact, "scrty.admin.users"},
		{httpsec.OperationAdminUsersGet, "scrty.admin.users.get", http.MethodGet, "/users/{id}", template, "scrty.admin.user"},
		{httpsec.OperationAdminUsersUpdate, "scrty.admin.users.update", http.MethodPatch, "/users/{id}", template, "scrty.admin.user"},
		{httpsec.OperationAdminUsersDeactivate, "scrty.admin.users.deactivate", http.MethodPost, "/users/{id}/deactivate", template, ""},
		{httpsec.OperationAdminUsersReactivate, "scrty.admin.users.reactivate", http.MethodPost, "/users/{id}/reactivate", template, ""},
		{httpsec.OperationAdminUsersDelete, "scrty.admin.users.delete", http.MethodDelete, "/users/{id}", template, "scrty.admin.user"},
		{httpsec.OperationAdminRolesList, "scrty.admin.roles.list", http.MethodGet, "/roles", exact, "scrty.admin.roles"},
		{httpsec.OperationAdminRolesCreate, "scrty.admin.roles.create", http.MethodPost, "/roles", exact, "scrty.admin.roles"},
		{httpsec.OperationAdminRolesGet, "scrty.admin.roles.get", http.MethodGet, "/roles/{name}", template, "scrty.admin.role"},
		{httpsec.OperationAdminRolesUpdate, "scrty.admin.roles.update", http.MethodPatch, "/roles/{name}", template, "scrty.admin.role"},
		{httpsec.OperationAdminRolesDelete, "scrty.admin.roles.delete", http.MethodDelete, "/roles/{name}", template, "scrty.admin.role"},
		{httpsec.OperationAdminAssignmentsList, "scrty.admin.assignments.list", http.MethodGet, "/users/{id}/roles", template, "scrty.admin.assignments"},
		{httpsec.OperationAdminAssignmentsAdd, "scrty.admin.assignments.add", http.MethodPost, "/users/{id}/roles", template, "scrty.admin.assignments"},
		{httpsec.OperationAdminAssignmentsRemove, "scrty.admin.assignments.remove", http.MethodDelete, "/users/{id}/roles/{grantID}", template, ""},
		{httpsec.OperationAdminAssignmentsPrimary, "scrty.admin.assignments.primary", http.MethodPost, "/users/{id}/roles/{grantID}/primary", template, ""},
		// Opt-in: listed only with WithAdminSessionView.
		{httpsec.OperationAdminSessionsList, "scrty.admin.sessions.list", http.MethodGet, "/users/{id}/sessions", template, ""},
		// Opt-in: listed only with WithAdminPasswordReset.
		{httpsec.OperationAdminUsersPasswordReset, "scrty.admin.users.password-reset", http.MethodPost, "/users/{id}/password-reset", template, ""},
	}
}

// TestAdminEndpointsListed pins that the inventory lists every administration
// operation at D2's path, under a base path and a consumer prefix, and that a
// chain carrying all of them builds: no two administration routes collide.
func TestAdminEndpointsListed(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		basePath string
		opts     []httpsec.AdminOption
		// assert names, through listsEveryOperation, where the operations
		// are expected, base path included.
		assert func(t *testing.T, c *httpsec.Chain, err error)
	}

	listsEveryOperation := func(prefix string) func(t *testing.T, c *httpsec.Chain, err error) {
		return func(t *testing.T, c *httpsec.Chain, err error) {
			t.Helper()

			require.NoError(t, err, "the administration routes collide with nothing")

			listed := c.Endpoints()

			for _, op := range adminOperations() {
				assert.Equal(t, op.literal, op.id, "the identifier's documented string")

				e, ok := findEndpoint(listed, op.id)
				if !assert.True(t, ok, "%s is listed", op.id) {
					continue
				}

				assert.Equal(t, []string{op.method}, e.Methods, "%s methods", op.id)
				assert.Equal(t, prefix+op.path, e.Path, "%s path", op.id)
				assert.Equal(t, op.match, e.Match, "%s match", op.id)
				assert.Equal(t, httpsec.OtherMethodsRefused, e.OtherMethods, "%s other methods", op.id)
				assert.Equal(t, httpsec.RequiresSessionOrBearer, e.Requires, "%s requires", op.id)
				assert.Equal(t, "WithAdminPrefix", e.PlacedBy, "%s placed by", op.id)
				assert.Equal(t, op.shares, e.SharesPath, "%s shares path", op.id)
			}
		}
	}

	cases := []testCase{
		{name: "default prefix", assert: listsEveryOperation("/admin")},
		{name: "under a base path", basePath: "/auth", assert: listsEveryOperation("/auth/admin")},
		{
			name:     "consumer prefix under a base path",
			basePath: "/auth",
			opts:     []httpsec.AdminOption{httpsec.WithAdminPrefix("/manage")},
			assert:   listsEveryOperation("/auth/manage"),
		},
		{
			name:   "consumer prefix with a trailing slash",
			opts:   []httpsec.AdminOption{httpsec.WithAdminPrefix("/manage/")},
			assert: listsEveryOperation("/manage"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Every operation, the opt-in session view's and reset trigger's
			// included; the trigger needs a Users with the email-change notice.
			adminOpts := append([]httpsec.AdminOption{
				httpsec.WithAdminSessionView(must.Must(session.New())),
				httpsec.WithAdminPasswordReset(adminTriggerResets(t, true)),
			}, tc.opts...)

			deps := adminDepsFor(t, adminSetup{emailChangeNotice: true})
			opts := append(adminCookieChain(), httpsec.EnableAdminEndpoints(deps, adminOpts...))
			if tc.basePath != "" {
				opts = append(opts, httpsec.WithBasePath(tc.basePath))
			}

			c, err := httpsec.New(opts...)
			tc.assert(t, c, err)
		})
	}
}

// TestAdminEndpointsNotEnabled pins that a chain without administration
// endpoints lists none and hands their paths to the application.
func TestAdminEndpointsNotEnabled(t *testing.T) {
	t.Parallel()

	c, err := httpsec.New(adminCookieChain()...)
	require.NoError(t, err)

	for _, op := range adminOperations() {
		_, listed := findEndpoint(c.Endpoints(), op.id)
		assert.False(t, listed, op.id)
	}

	out := serve(t, c, adminGet(t.Context(), "/admin/users"))
	require.NoError(t, out.err)
	assert.True(t, out.handlerRan, "GET /admin/users reaches the application")
}

// TestAdminEndpointsRefuseOtherMethods pins OtherMethodsRefused: a method an
// administration path does not serve answers 405 naming the methods it does,
// never reaching the application, and is not cached.
func TestAdminEndpointsRefuseOtherMethods(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		method string
		path   string
		assert func(t *testing.T, out served)
	}

	refusedAllowing := func(allow string) func(t *testing.T, out served) {
		return func(t *testing.T, out served) {
			t.Helper()

			require.NoError(t, out.err)
			assert.False(t, out.handlerRan)
			assert.Equal(t, http.StatusMethodNotAllowed, out.rec.Code)
			assert.Equal(t, allow, out.rec.Header().Get("Allow"))
			assert.Equal(t, "no-store", out.rec.Header().Get("Cache-Control"))
		}
	}

	cases := []testCase{
		{name: "PUT on a user", method: http.MethodPut, path: "/admin/users/42", assert: refusedAllowing("GET, PATCH, DELETE")},
		{name: "DELETE on the user list", method: http.MethodDelete, path: "/admin/users", assert: refusedAllowing("GET, POST")},
		{name: "GET on a deactivation", method: http.MethodGet, path: "/admin/users/42/deactivate", assert: refusedAllowing("POST")},
		{name: "HEAD on the role list", method: http.MethodHead, path: "/admin/roles", assert: refusedAllowing("GET, POST")},
		{name: "POST on an assignment", method: http.MethodPost, path: "/admin/users/42/roles/g-1", assert: refusedAllowing("DELETE")},
		{
			name:   "a path below no administration route passes on",
			method: http.MethodGet,
			path:   "/admin/users/42/sessions",
			assert: func(t *testing.T, out served) {
				t.Helper()

				require.NoError(t, out.err)
				assert.True(t, out.handlerRan, "the application answers its own route")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, err := httpsec.New(append(adminCookieChain(), httpsec.EnableAdminEndpoints(adminDeps(t)))...)
			require.NoError(t, err)

			req := adminGet(t.Context(), tc.path)
			req.Method = tc.method

			tc.assert(t, serve(t, c, req))
		})
	}
}

// TestAdminResponsesNotStored pins that every response to a request under the
// administration prefix carries Cache-Control: no-store, whatever answers it:
// a refusal at the chain's entry, which runs no interceptor, included. A
// request outside the prefix is left as it was.
func TestAdminResponsesNotStored(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		target string
		assert func(t *testing.T, out served)
	}

	cases := []testCase{
		{
			name:   "an encoded slash in a user identifier, refused at the entry",
			target: "/admin/users/a%2Fb",
			assert: func(t *testing.T, out served) {
				t.Helper()

				require.ErrorIs(t, out.err, httpsec.ErrMalformedRequest)
				assert.Equal(t, "no-store", out.rec.Header().Get("Cache-Control"))
			},
		},
		{
			name:   "the consumer's own route under the prefix",
			target: "/admin/reports",
			assert: func(t *testing.T, out served) {
				t.Helper()

				require.NoError(t, out.err)
				assert.True(t, out.handlerRan)
				assert.Equal(t, "no-store", out.rec.Header().Get("Cache-Control"))
			},
		},
		{
			name:   "a path beside the prefix",
			target: "/administration",
			assert: func(t *testing.T, out served) {
				t.Helper()

				require.NoError(t, out.err)
				assert.True(t, out.handlerRan)
				assert.Empty(t, out.rec.Header().Get("Cache-Control"))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, err := httpsec.New(append(adminCookieChain(), httpsec.EnableAdminEndpoints(adminDeps(t)))...)
			require.NoError(t, err)

			tc.assert(t, serve(t, c, adminGet(t.Context(), tc.target)))
		})
	}
}
