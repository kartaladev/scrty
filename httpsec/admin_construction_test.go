package httpsec_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
)

// adminOtherIssuer is a remote issuer no provider of these tests answers for.
const adminOtherIssuer = "https://partner-idp.example.com"

// TestAdminEndpointsConstruction pins every wiring EnableAdminEndpoints refuses
// at New (D13), one row each, and the wirings it accepts, one per kind of chain
// an administrator can reach it on.
func TestAdminEndpointsConstruction(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		build  func(t *testing.T) []httpsec.Option
		assert func(t *testing.T, c *httpsec.Chain, err error)
	}

	// refused asserts a configuration error naming each of names.
	refused := func(names ...string) func(t *testing.T, c *httpsec.Chain, err error) {
		return func(t *testing.T, c *httpsec.Chain, err error) {
			t.Helper()

			require.ErrorIs(t, err, httpsec.ErrConfig)
			assert.Nil(t, c)

			for _, name := range names {
				assert.ErrorContains(t, err, name)
			}
		}
	}

	accepted := func(t *testing.T, c *httpsec.Chain, err error) {
		t.Helper()

		require.NoError(t, err)
		require.NotNil(t, c)

		_, listed := findEndpoint(c.Endpoints(), httpsec.OperationAdminUsersList)
		assert.True(t, listed, "the administration endpoints are listed")
	}

	const option = "EnableAdminEndpoints"

	// acceptedWithTrigger is accepted, with the reset trigger listed as a
	// template POST beside the other routes.
	acceptedWithTrigger := func(t *testing.T, c *httpsec.Chain, err error) {
		t.Helper()

		accepted(t, c, err)

		e, listed := findEndpoint(c.Endpoints(), httpsec.OperationAdminUsersPasswordReset)
		require.True(t, listed, "the reset trigger is listed")
		assert.Equal(t, "/admin/users/{id}/password-reset", e.Path)
		assert.Equal(t, httpsec.MatchTemplate, e.Match)
		assert.Equal(t, []string{http.MethodPost}, e.Methods)
	}

	notListed := func(id string) func(t *testing.T, c *httpsec.Chain, err error) {
		return func(t *testing.T, c *httpsec.Chain, err error) {
			t.Helper()

			accepted(t, c, err)

			_, listed := findEndpoint(c.Endpoints(), id)
			assert.False(t, listed, "%s is not listed", id)
		}
	}

	// onCookieChain is a cookie chain carrying the endpoints over deps.
	onCookieChain := func(deps func(t *testing.T) httpsec.AdminDeps, opts ...httpsec.AdminOption) func(t *testing.T) []httpsec.Option {
		return func(t *testing.T) []httpsec.Option {
			t.Helper()

			return append(adminCookieChain(), httpsec.EnableAdminEndpoints(deps(t), opts...))
		}
	}

	withSetup := func(setup adminSetup) func(t *testing.T) httpsec.AdminDeps {
		return func(t *testing.T) httpsec.AdminDeps {
			t.Helper()

			return adminDepsFor(t, setup)
		}
	}

	without := func(drop func(*httpsec.AdminDeps)) func(t *testing.T) httpsec.AdminDeps {
		return func(t *testing.T) httpsec.AdminDeps {
			t.Helper()

			d := adminDeps(t)
			drop(&d)

			return d
		}
	}

	memoryCharger := func(t *testing.T) ratelimit.Charger {
		t.Helper()

		l, err := ratelimit.NewMemoryLimiter(10, time.Minute)
		require.NoError(t, err)

		return l
	}

	sessionBearer := func(t *testing.T, opts ...httpsec.SessionBearerOption) httpsec.Option {
		t.Helper()

		sessions, err := session.New()
		require.NoError(t, err)

		return httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{Sessions: sessions, Users: NewMockUserLoader(gomock.NewController(t))}, opts...)
	}

	signedBearer := func(t *testing.T) httpsec.Option {
		t.Helper()

		sessions, err := session.New()
		require.NoError(t, err)

		ctrl := gomock.NewController(t)

		return httpsec.EnableBearerToken(httpsec.BearerTokenDeps{
			Verifier: NewMockVerifier(ctrl), Sessions: sessions, Users: NewMockUserLoader(ctrl),
		})
	}

	// providerChain is a chain running the OpenID provider, with a session
	// bearer, over deps.
	providerChain := func(setup adminSetup, opts ...httpsec.AdminOption) func(t *testing.T) []httpsec.Option {
		return func(t *testing.T) []httpsec.Option {
			t.Helper()

			f := newOPFixture(t)
			p := f.provider(t)

			return append(f.wired(t, p), httpsec.EnableOIDCProvider(p),
				httpsec.EnableAdminEndpoints(adminDepsFor(t, setup), opts...))
		}
	}

	// tokenChain is a chain whose only credential is an access token of a
	// provider another chain serves, through the resource servers rs builds.
	tokenChain := func(rs func(t *testing.T, f *opFixture) []httpsec.Option, opts ...httpsec.AdminOption) func(t *testing.T) []httpsec.Option {
		return func(t *testing.T) []httpsec.Option {
			t.Helper()

			f := newOPFixture(t)

			return append(append([]httpsec.Option{httpsec.EnableCertificateBinding()}, rs(t, f)...),
				httpsec.EnableAdminEndpoints(adminDeps(t), opts...))
		}
	}

	coveringProvider := func(t *testing.T, f *opFixture) []httpsec.Option {
		t.Helper()

		return []httpsec.Option{httpsec.EnableResourceServer("urn:orders", httpsec.FromProvider(f.provider(t)))}
	}

	// csrfExempt is a cookie chain carrying the endpoints whose CSRF protection
	// exempts method on pattern.
	csrfExempt := func(method, pattern string) func(t *testing.T) []httpsec.Option {
		return func(t *testing.T) []httpsec.Option {
			t.Helper()

			return []httpsec.Option{
				httpsec.RegisterInterceptor(adminCookieMarker{}, httpsec.OrderBearerToken),
				httpsec.EnableCSRFProtection(httpsec.WithCSRFExemption(method, pattern)),
				httpsec.EnableSecurityHeaders(),
				httpsec.EnableAdminEndpoints(adminDeps(t)),
			}
		}
	}

	allow := authorize.Requirement(func(context.Context) error { return nil })

	cases := []testCase{
		// Cookie chains.
		{
			name: "cookie chain without CSRF protection",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{
					httpsec.RegisterInterceptor(adminCookieMarker{}, httpsec.OrderBearerToken),
					httpsec.WithoutCSRFProtection(), httpsec.EnableSecurityHeaders(),
					httpsec.EnableAdminEndpoints(adminDeps(t)),
				}
			},
			assert: refused(option, "WithoutCSRFProtection"),
		},
		{
			name: "cookie chain without security headers",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{
					httpsec.RegisterInterceptor(adminCookieMarker{}, httpsec.OrderBearerToken),
					httpsec.EnableCSRFProtection(), httpsec.WithoutSecurityHeaders(),
					httpsec.EnableAdminEndpoints(adminDeps(t)),
				}
			},
			assert: refused(option, "WithoutSecurityHeaders"),
		},
		{
			// The checks run once every option is applied, so an opt-out
			// given after the endpoints is refused too.
			name: "cookie chain opting out of CSRF protection after the endpoints",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{
					httpsec.RegisterInterceptor(adminCookieMarker{}, httpsec.OrderBearerToken),
					httpsec.EnableSecurityHeaders(),
					httpsec.EnableAdminEndpoints(adminDeps(t)),
					httpsec.WithoutCSRFProtection(),
				}
			},
			assert: refused(option, "WithoutCSRFProtection"),
		},
		{
			name: "a CSRF exemption given after the endpoints",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{
					httpsec.RegisterInterceptor(adminCookieMarker{}, httpsec.OrderBearerToken),
					httpsec.EnableSecurityHeaders(),
					httpsec.EnableAdminEndpoints(adminDeps(t)),
					httpsec.EnableCSRFProtection(httpsec.WithCSRFExemption(http.MethodPost, "/admin/roles")),
				}
			},
			assert: refused(option, "WithCSRFExemption", httpsec.OperationAdminRolesCreate),
		},
		{
			name: "a CSRF exemption for POST /admin/*",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{
					httpsec.RegisterInterceptor(adminCookieMarker{}, httpsec.OrderBearerToken),
					httpsec.EnableCSRFProtection(httpsec.WithCSRFExemption(http.MethodPost, "/admin/*")),
					httpsec.EnableSecurityHeaders(),
					httpsec.EnableAdminEndpoints(adminDeps(t)),
				}
			},
			assert: refused(option, "WithCSRFExemption", httpsec.OperationAdminUsersCreate),
		},
		{
			name: "a CSRF exemption naming one user's deactivation under the base path",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{
					httpsec.WithBasePath("/auth"),
					httpsec.RegisterInterceptor(adminCookieMarker{}, httpsec.OrderBearerToken),
					httpsec.EnableCSRFProtection(httpsec.WithCSRFExemption(http.MethodPost, "/auth/admin/users/42/deactivate")),
					httpsec.EnableSecurityHeaders(),
					httpsec.EnableAdminEndpoints(adminDeps(t)),
				}
			},
			assert: refused(option, "WithCSRFExemption", httpsec.OperationAdminUsersDeactivate),
		},
		{
			name: "a CSRF exemption for another method on an administration path",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{
					httpsec.RegisterInterceptor(adminCookieMarker{}, httpsec.OrderBearerToken),
					httpsec.EnableCSRFProtection(httpsec.WithCSRFExemption(http.MethodDelete, "/admin/users/*/roles/*")),
					httpsec.EnableSecurityHeaders(),
					httpsec.EnableAdminEndpoints(adminDeps(t)),
				}
			},
			assert: refused(option, "WithCSRFExemption", httpsec.OperationAdminAssignmentsRemove),
		},

		// Escaped spellings of an administration path: the fixed routes match
		// the decoded path, and the router a consumer puts behind the chain
		// may decode as well, so an exemption is judged as it decodes, segment
		// by segment.
		{
			name:   "a CSRF exemption spelling the user path with an escape",
			build:  csrfExempt(http.MethodPost, "/admin/%75sers"),
			assert: refused(option, "WithCSRFExemption", httpsec.OperationAdminUsersCreate),
		},
		{
			name:   "a CSRF exemption spelling the prefix with an escape before a wildcard",
			build:  csrfExempt(http.MethodPost, "/%61dmin/*"),
			assert: refused(option, "WithCSRFExemption", httpsec.OperationAdminUsersCreate),
		},
		{
			name:   "a CSRF exemption with an escape inside a literal before a wildcard",
			build:  csrfExempt(http.MethodDelete, "/admin/u%73ers/*"),
			assert: refused(option, "WithCSRFExemption", httpsec.OperationAdminUsersDelete),
		},
		{
			name:   "a CSRF exemption with upper-case hex escapes",
			build:  csrfExempt(http.MethodPost, "/a%64%6Din/roles"),
			assert: refused(option, "WithCSRFExemption", httpsec.OperationAdminRolesCreate),
		},
		{
			name: "a CSRF exemption with an escape under the base path",
			build: func(t *testing.T) []httpsec.Option {
				return append(csrfExempt(http.MethodPost, "/auth/%61dmin/users/*/deactivate")(t), httpsec.WithBasePath("/auth"))
			},
			assert: refused(option, "WithCSRFExemption", httpsec.OperationAdminUsersDeactivate),
		},
		{
			// The routes compare letters byte for byte, so another case is
			// another path, which the administration endpoints never answer.
			name:   "a CSRF exemption differing from an administration path in case only",
			build:  csrfExempt(http.MethodPost, "/ADMIN/users"),
			assert: accepted,
		},
		{
			// A path is decoded once: "%2575sers" is "%75sers", not "users".
			name:   "a CSRF exemption whose escape decodes to an escape",
			build:  csrfExempt(http.MethodPost, "/admin/%2575sers"),
			assert: accepted,
		},

		// The services.
		{name: "no user service", build: onCookieChain(without(func(d *httpsec.AdminDeps) { d.Users = nil })), assert: refused(option, "Users")},
		{name: "no role service", build: onCookieChain(without(func(d *httpsec.AdminDeps) { d.Roles = nil })), assert: refused(option, "Roles")},
		{name: "no assignment service", build: onCookieChain(without(func(d *httpsec.AdminDeps) { d.Assignments = nil })), assert: refused(option, "Assignments")},
		{name: "users over an unguarded store", build: onCookieChain(withSetup(adminSetup{unguardedUsers: true})), assert: refused(option, "Users", "write guards")},
		{name: "roles over an unguarded store", build: onCookieChain(withSetup(adminSetup{unguardedRoles: true})), assert: refused(option, "Roles", "write guards")},
		{name: "assignments over an unguarded store", build: onCookieChain(withSetup(adminSetup{unguardedAssignments: true})), assert: refused(option, "Assignments", "write guards")},
		{name: "users that revoke no session", build: onCookieChain(withSetup(adminSetup{noSessionRevocation: true})), assert: refused(option, "WithSessionRevocation")},
		{
			name:   "the provider beside users that revoke no grant",
			build:  providerChain(adminSetup{}, httpsec.WithAdminSessionBearer()),
			assert: refused(option, "EnableOIDCProvider", "WithGrantRevocation"),
		},
		{
			name: "the provider enabled after the endpoints, beside users that revoke no grant",
			build: func(t *testing.T) []httpsec.Option {
				f := newOPFixture(t)
				p := f.provider(t)

				return append(f.wired(t, p),
					httpsec.EnableAdminEndpoints(adminDeps(t), httpsec.WithAdminSessionBearer()),
					httpsec.EnableOIDCProvider(p))
			},
			assert: refused(option, "EnableOIDCProvider", "WithGrantRevocation"),
		},
		{
			name:   "audit required over services without it",
			build:  onCookieChain(adminDeps, httpsec.WithAdminAuditRequired()),
			assert: refused(option, "WithAdminAuditRequired", "WithAuditRequired"),
		},
		{
			name:   "audit required over roles without it",
			build:  onCookieChain(withSetup(adminSetup{auditRequired: true, auditRequiredExceptRoles: true}), httpsec.WithAdminAuditRequired()),
			assert: refused(option, "WithAdminAuditRequired", "Roles"),
		},
		{
			name:   "audit required over users without it",
			build:  onCookieChain(withSetup(adminSetup{auditRequired: true, auditRequiredExceptUsers: true}), httpsec.WithAdminAuditRequired()),
			assert: refused(option, "WithAdminAuditRequired", "AdminDeps.Users"),
		},
		{
			name:   "audit required over assignments without it",
			build:  onCookieChain(withSetup(adminSetup{auditRequired: true, auditRequiredExceptAssignments: true}), httpsec.WithAdminAuditRequired()),
			assert: refused(option, "WithAdminAuditRequired", "AdminDeps.Assignments"),
		},
		{
			name:   "audit required over users whose store cannot open its own transaction",
			build:  onCookieChain(auditedOpening(adminOpening{users: false, roles: true, assignments: true}), httpsec.WithAdminAuditRequired()),
			assert: refused(option, "WithAdminAuditRequired", "AdminDeps.Users", "transaction"),
		},
		{
			name:   "audit required over roles whose store cannot open its own transaction",
			build:  onCookieChain(auditedOpening(adminOpening{users: true, roles: false, assignments: true}), httpsec.WithAdminAuditRequired()),
			assert: refused(option, "WithAdminAuditRequired", "AdminDeps.Roles", "transaction"),
		},
		{
			name:   "audit required over assignments whose store cannot open its own transaction",
			build:  onCookieChain(auditedOpening(adminOpening{users: true, roles: true, assignments: false}), httpsec.WithAdminAuditRequired()),
			assert: refused(option, "WithAdminAuditRequired", "AdminDeps.Assignments", "transaction"),
		},

		// Added requirements.
		{
			name:   "a requirement on an unknown operation",
			build:  onCookieChain(adminDeps, httpsec.WithAdminOperation("scrty.admin.users.purge", allow)),
			assert: refused("WithAdminOperation", "scrty.admin.users.purge"),
		},
		{
			name:   "a nil requirement",
			build:  onCookieChain(adminDeps, httpsec.WithAdminOperation(httpsec.OperationAdminUsersDelete, nil)),
			assert: refused("WithAdminOperation", httpsec.OperationAdminUsersDelete),
		},

		// Credentials.
		{
			// FromProvider takes no WithUnboundTokens at all, so the resource
			// server refuses it before the administration check could.
			name: "a covering provider source accepting unbound tokens",
			build: tokenChain(func(t *testing.T, f *opFixture) []httpsec.Option {
				return []httpsec.Option{httpsec.EnableResourceServer("urn:orders",
					httpsec.FromProvider(f.provider(t), httpsec.WithUnboundTokens()))}
			}),
			assert: refused("WithUnboundTokens"),
		},
		{
			name:   "the session-bearer opt-in on a chain with no bearer mode",
			build:  onCookieChain(adminDeps, httpsec.WithAdminSessionBearer()),
			assert: refused("WithAdminSessionBearer", "EnableSessionBearer", "EnableBearerToken"),
		},
		{
			name: "the session-bearer opt-in on a chain confining references",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{
					sessionBearer(t, httpsec.WithSessionBearerRequests(httpsec.AnyRequest().Not())),
					httpsec.EnableAdminEndpoints(adminDeps(t), httpsec.WithAdminSessionBearer()),
				}
			},
			assert: refused("WithAdminSessionBearer", "WithSessionBearerRequests"),
		},
		{
			// D13 refuses the opt-in on a confining chain even beside a signed
			// bearer. That chain never builds: one chain has one bearer mode,
			// so the opt-in can never admit a signed bearer where references
			// are confined.
			name: "the session-bearer opt-in on a chain confining references beside a signed bearer",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{
					sessionBearer(t, httpsec.WithSessionBearerRequests(httpsec.AnyRequest().Not())),
					signedBearer(t),
					httpsec.EnableAdminEndpoints(adminDeps(t), httpsec.WithAdminSessionBearer()),
				}
			},
			assert: refused("EnableSessionBearer", "EnableBearerToken", "one bearer mode"),
		},
		{
			name: "a signed bearer without the opt-in",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{signedBearer(t), httpsec.EnableAdminEndpoints(adminDeps(t))}
			},
			assert: refused(option, "no credential"),
		},
		{
			name: "a provider source covering only part of the prefix",
			build: tokenChain(func(t *testing.T, f *opFixture) []httpsec.Option {
				return []httpsec.Option{httpsec.EnableResourceServer("urn:orders", httpsec.WithPathPrefix("/admin/users/"),
					httpsec.FromProvider(f.provider(t)))}
			}),
			assert: refused(option, "no credential"),
		},
		{
			name: "no credential at all",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{httpsec.EnableAdminEndpoints(adminDeps(t))}
			},
			assert: refused(option, "no credential"),
		},
		{
			name: "a session bearer without the opt-in",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{sessionBearer(t), httpsec.EnableAdminEndpoints(adminDeps(t))}
			},
			assert: refused(option, "no credential"),
		},
		{
			name: "a provider source on another prefix only",
			build: tokenChain(func(t *testing.T, f *opFixture) []httpsec.Option {
				return []httpsec.Option{httpsec.EnableResourceServer("urn:orders", httpsec.WithPathPrefix("/api/"),
					httpsec.FromProvider(f.provider(t)))}
			}),
			assert: refused(option, "no credential"),
		},

		// Option values.
		{name: "an empty token scope", build: onCookieChain(adminDeps, httpsec.WithAdminTokenScope("")), assert: refused("WithAdminTokenScope")},
		{name: "a token scope holding a space", build: onCookieChain(adminDeps, httpsec.WithAdminTokenScope("ops admin")), assert: refused("WithAdminTokenScope")},
		{name: "a token scope holding a quote", build: onCookieChain(adminDeps, httpsec.WithAdminTokenScope(`ops"admin`)), assert: refused("WithAdminTokenScope")},
		{name: "a token scope holding a backslash", build: onCookieChain(adminDeps, httpsec.WithAdminTokenScope(`ops\admin`)), assert: refused("WithAdminTokenScope")},
		{name: "a token scope outside ASCII", build: onCookieChain(adminDeps, httpsec.WithAdminTokenScope("ops:adm\u00edn")), assert: refused("WithAdminTokenScope")},
		{name: "a recency window below one second", build: onCookieChain(adminDeps, httpsec.WithAdminRecency(999*time.Millisecond)), assert: refused("WithAdminRecency")},
		{name: "a zero body limit", build: onCookieChain(adminDeps, httpsec.WithAdminBodyLimit(0)), assert: refused("WithAdminBodyLimit")},
		{name: "a negative body limit", build: onCookieChain(adminDeps, httpsec.WithAdminBodyLimit(-1)), assert: refused("WithAdminBodyLimit")},
		{name: "a nil list charger", build: onCookieChain(adminDeps, httpsec.WithAdminListLimiter(nil, time.Minute)), assert: refused("WithAdminListLimiter")},
		{
			name: "a list window below one second",
			build: func(t *testing.T) []httpsec.Option {
				return onCookieChain(adminDeps, httpsec.WithAdminListLimiter(memoryCharger(t), 500*time.Millisecond))(t)
			},
			assert: refused("WithAdminListLimiter"),
		},
		{
			name: "a list limiter and no list limit",
			build: func(t *testing.T) []httpsec.Option {
				return onCookieChain(adminDeps, httpsec.WithAdminListLimiter(memoryCharger(t), time.Minute), httpsec.WithoutAdminListLimit())(t)
			},
			assert: refused("WithAdminListLimiter", "WithoutAdminListLimit"),
		},
		{
			name: "no list limit and a list limiter",
			build: func(t *testing.T) []httpsec.Option {
				return onCookieChain(adminDeps, httpsec.WithoutAdminListLimit(), httpsec.WithAdminListLimiter(memoryCharger(t), time.Minute))(t)
			},
			assert: refused("WithAdminListLimiter", "WithoutAdminListLimit"),
		},
		{name: "the root as prefix", build: onCookieChain(adminDeps, httpsec.WithAdminPrefix("/")), assert: refused("WithAdminPrefix")},
		{name: "an empty prefix", build: onCookieChain(adminDeps, httpsec.WithAdminPrefix("")), assert: refused("WithAdminPrefix")},
		{name: "a prefix with a dot-dot segment", build: onCookieChain(adminDeps, httpsec.WithAdminPrefix("/manage/..")), assert: refused("WithAdminPrefix")},
		{name: "a prefix holding a percent sign", build: onCookieChain(adminDeps, httpsec.WithAdminPrefix("/ma%6Eage")), assert: refused("WithAdminPrefix")},
		{name: "a prefix holding a brace", build: onCookieChain(adminDeps, httpsec.WithAdminPrefix("/{tenant}/admin")), assert: refused("WithAdminPrefix")},

		// Paths.
		{
			name: "a prefix colliding with another endpoint",
			build: func(t *testing.T) []httpsec.Option {
				sessions, err := session.New()
				require.NoError(t, err)

				return append(adminCookieChain(), httpsec.WithSessions(sessions),
					httpsec.EnableSessionManagement(httpsec.WithSessionManagementPrefix("/admin/users")),
					httpsec.EnableAdminEndpoints(adminDeps(t)))
			},
			assert: refused("WithAdminPrefix", "WithSessionManagementPrefix"),
		},
		{
			name: "enabled twice",
			build: func(t *testing.T) []httpsec.Option {
				return append(adminCookieChain(), httpsec.EnableAdminEndpoints(adminDeps(t)),
					httpsec.EnableAdminEndpoints(adminDeps(t), httpsec.WithAdminPrefix("/manage")))
			},
			assert: refused(option, "twice"),
		},

		// Accepted wirings, one per kind of chain.
		{name: "cookie chain, with no authorization stage rules", build: onCookieChain(adminDeps), assert: accepted},
		{
			name: "cookie chain with authorization rules",
			build: func(t *testing.T) []httpsec.Option {
				return append(onCookieChain(adminDeps)(t), httpsec.EnableAuthorization(NewMockAuthorizer(gomock.NewController(t)),
					authorize.Rule[httpsec.Request]{Match: func(httpsec.Request) bool { return true }, Require: authorize.PermitAll()}))
			},
			assert: accepted,
		},
		{name: "token chain whose provider source covers every path", build: tokenChain(coveringProvider), assert: accepted},
		{
			name: "token chain beside an unbound issuer source on another prefix",
			build: tokenChain(func(t *testing.T, f *opFixture) []httpsec.Option {
				return []httpsec.Option{
					httpsec.EnableResourceServer("urn:orders", httpsec.WithPathPrefix("/admin/"), httpsec.FromProvider(f.provider(t))),
					httpsec.EnableResourceServer("urn:partner", httpsec.WithPathPrefix("/api/"),
						httpsec.FromIssuer(adminOtherIssuer, httpsec.WithUnboundTokens(), httpsec.WithJWKSURL(adminOtherIssuer+"/keys"))),
				}
			}),
			assert: accepted,
		},
		{
			name: "session-bearer chain with the opt-in",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{sessionBearer(t), httpsec.EnableAdminEndpoints(adminDeps(t), httpsec.WithAdminSessionBearer())}
			},
			assert: accepted,
		},
		{
			name: "signed-bearer chain with the opt-in",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{signedBearer(t), httpsec.EnableAdminEndpoints(adminDeps(t), httpsec.WithAdminSessionBearer())}
			},
			assert: accepted,
		},
		{
			name:   "the provider beside users that revoke grants",
			build:  providerChain(adminSetup{grantRevocation: true}, httpsec.WithAdminSessionBearer()),
			assert: accepted,
		},
		{
			// The stores do not implement admin.AuditTxOpener: taken at their word.
			name:   "audit required over services requiring it",
			build:  onCookieChain(withSetup(adminSetup{auditRequired: true}), httpsec.WithAdminAuditRequired()),
			assert: accepted,
		},
		{
			name:   "audit required over stores that open their own transaction",
			build:  onCookieChain(auditedOpening(adminOpening{users: true, roles: true, assignments: true}), httpsec.WithAdminAuditRequired()),
			assert: accepted,
		},
		{
			// Without the option the capability is not asked.
			name:   "fail-open audit over stores that cannot open their own transaction",
			build:  onCookieChain(failOpenOpening),
			assert: accepted,
		},
		{
			name: "every option given a valid value",
			build: func(t *testing.T) []httpsec.Option {
				return onCookieChain(adminDeps,
					httpsec.WithAdminPrefix("/manage"),
					httpsec.WithAdminTokenScope("ops:admin"),
					httpsec.WithAdminRecency(5*time.Minute),
					httpsec.WithAdminBodyLimit(1<<20),
					httpsec.WithAdminListLimiter(memoryCharger(t), time.Second),
					httpsec.WithAdminOperation(httpsec.OperationAdminUsersDelete, allow),
					httpsec.WithAdminOperation(httpsec.OperationAdminUsersDelete, allow),
				)(t)
			},
			assert: accepted,
		},
		// The reset trigger route (WithAdminPasswordReset).
		{
			name:   "reset trigger given a nil manager",
			build:  onCookieChain(withSetup(adminSetup{emailChangeNotice: true}), httpsec.WithAdminPasswordReset(nil)),
			assert: refused("WithAdminPasswordReset"),
		},
		{
			name: "reset trigger over a user service that sends no email-change notice",
			build: func(t *testing.T) []httpsec.Option {
				return onCookieChain(adminDeps, httpsec.WithAdminPasswordReset(adminTriggerResets(t, true)))(t)
			},
			assert: refused(option, "WithAdminPasswordReset", "WithEmailChangeNotice"),
		},
		{
			name: "reset trigger on a provider chain whose manager left grants undecided",
			build: func(t *testing.T) []httpsec.Option {
				return providerChain(adminSetup{grantRevocation: true, emailChangeNotice: true}, httpsec.WithAdminSessionBearer(),
					httpsec.WithAdminPasswordReset(adminTriggerResets(t, false)))(t)
			},
			assert: refused(option, "WithAdminPasswordReset", "EnableOIDCProvider", "WithGrantRevoker"),
		},
		{
			name: "reset trigger on a provider chain whose manager decided grants",
			build: func(t *testing.T) []httpsec.Option {
				return providerChain(adminSetup{grantRevocation: true, emailChangeNotice: true}, httpsec.WithAdminSessionBearer(),
					httpsec.WithAdminPasswordReset(adminTriggerResets(t, true)))(t)
			},
			assert: acceptedWithTrigger,
		},
		{
			name: "reset trigger on a cookie chain, with a requirement added to it",
			build: func(t *testing.T) []httpsec.Option {
				return onCookieChain(withSetup(adminSetup{emailChangeNotice: true}),
					httpsec.WithAdminOperation(httpsec.OperationAdminUsersPasswordReset, allow),
					httpsec.WithAdminPasswordReset(adminTriggerResets(t, false)))(t)
			},
			assert: acceptedWithTrigger,
		},
		{
			name: "a CSRF exemption covering the reset trigger",
			build: func(t *testing.T) []httpsec.Option {
				return []httpsec.Option{
					httpsec.RegisterInterceptor(adminCookieMarker{}, httpsec.OrderBearerToken),
					httpsec.EnableCSRFProtection(httpsec.WithCSRFExemption(http.MethodPost, "/admin/users/*/password-reset")),
					httpsec.EnableSecurityHeaders(),
					httpsec.EnableAdminEndpoints(adminDepsFor(t, adminSetup{emailChangeNotice: true}),
						httpsec.WithAdminPasswordReset(adminTriggerResets(t, true))),
				}
			},
			assert: refused(option, "WithCSRFExemption", httpsec.OperationAdminUsersPasswordReset),
		},
		{
			name: "a requirement for the reset trigger without the route",
			build: onCookieChain(withSetup(adminSetup{emailChangeNotice: true}),
				httpsec.WithAdminOperation(httpsec.OperationAdminUsersPasswordReset, allow)),
			assert: refused(option, httpsec.OperationAdminUsersPasswordReset, "WithAdminPasswordReset"),
		},
		{
			name:   "without the reset trigger the route is not listed",
			build:  onCookieChain(adminDeps),
			assert: notListed(httpsec.OperationAdminUsersPasswordReset),
		},
		{name: "no list limit", build: onCookieChain(adminDeps, httpsec.WithoutAdminListLimit()), assert: accepted},
		{name: "a nil option is skipped", build: onCookieChain(adminDeps, nil), assert: accepted},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, err := httpsec.New(tc.build(t)...)
			tc.assert(t, c, err)
		})
	}
}

// adminOpening is what each service's store answers to
// admin.AuditTxOpener.CanOpenAuditedTx.
type adminOpening struct {
	users, roles, assignments bool
}

// The stores of auditedOpening: a guarded, audited store double that also
// reports whether it can open its own audited transaction.
type (
	openingUserStore struct {
		adminUserStore
		admin.AuditTxOpener
	}
	openingRoleStore struct {
		adminRoleStore
		admin.AuditTxOpener
	}
	openingAssignmentStore struct {
		adminAssignmentStore
		admin.AuditTxOpener
	}
)

// auditedOpening builds the three services with admin.WithAuditRequired, each
// over a store implementing admin.AuditTxOpener with the answer o gives it.
func auditedOpening(o adminOpening) func(t *testing.T) httpsec.AdminDeps {
	return func(t *testing.T) httpsec.AdminDeps {
		t.Helper()

		return adminDepsOpening(t, o, true)
	}
}

// failOpenOpening builds the three services with fail-open audit, over stores
// that each answer they cannot open their own transaction.
func failOpenOpening(t *testing.T) httpsec.AdminDeps {
	t.Helper()

	return adminDepsOpening(t, adminOpening{}, false)
}

// adminDepsOpening builds the three services over stores reporting o, with
// required audit when required is set.
func adminDepsOpening(t *testing.T, o adminOpening, required bool) httpsec.AdminDeps {
	t.Helper()

	ctrl := gomock.NewController(t)

	opener := func(can bool) admin.AuditTxOpener {
		m := NewMockAdminAuditTxOpener(ctrl)
		m.EXPECT().CanOpenAuditedTx().Return(can).AnyTimes()

		return m
	}

	opts := []admin.RequiredAuditOption{}
	if required {
		opts = append(opts, admin.WithAuditRequired())
	}

	sink := admin.WithAudit(func(context.Context, admin.Change) error { return nil })

	sessions, err := session.New()
	require.NoError(t, err)

	userOpts := []admin.UsersOption{sink, admin.WithSessionRevocation(sessions)}
	roleOpts := []admin.RolesOption{sink}
	assignmentOpts := []admin.AssignmentsOption{sink}

	for _, opt := range opts {
		userOpts = append(userOpts, opt)
		roleOpts = append(roleOpts, opt)
		assignmentOpts = append(assignmentOpts, opt)
	}

	users, err := admin.NewUsers(openingUserStore{adminUserStore{
		UserStore:     NewMockAdminUserStore(ctrl),
		GuardReporter: adminReporter(t, true),
		TargetChecker: NewMockAdminTargetChecker(ctrl),
		AuditInTx:     NewMockAdminAuditInTx(ctrl),
	}, opener(o.users)}, userOpts...)
	require.NoError(t, err)

	roles, err := admin.NewRoles(openingRoleStore{adminRoleStore{
		RoleStore:     NewMockAdminRoleStore(ctrl),
		GuardReporter: adminReporter(t, true),
		TargetChecker: NewMockAdminTargetChecker(ctrl),
		AuditInTx:     NewMockAdminAuditInTx(ctrl),
	}, opener(o.roles)}, roleOpts...)
	require.NoError(t, err)

	assignments, err := admin.NewAssignments(openingAssignmentStore{adminAssignmentStore{
		AssignmentStore: NewMockAdminAssignmentStore(ctrl),
		GuardReporter:   adminReporter(t, true),
		TargetChecker:   NewMockAdminTargetChecker(ctrl),
		AuditInTx:       NewMockAdminAuditInTx(ctrl),
	}, opener(o.assignments)}, assignmentOpts...)
	require.NoError(t, err)

	return httpsec.AdminDeps{Users: users, Roles: roles, Assignments: assignments}
}
