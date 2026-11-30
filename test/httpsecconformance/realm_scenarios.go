package httpsecconformance

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/httpsectest"
	"github.com/kartaladev/scrty/policy"
)

// realmScenarios is the group of rows that put the test realm of httpsectest
// through an adapter, so that a test written against it behaves the same on
// every framework.
//
// Scenarios includes it, so it is not exported: reusing one call's slice
// across adapters would share state. Each row builds its own realm with the
// row's own t, so the realm closes when that row ends and no row sees
// another's users.
func realmScenarios() []Scenario {
	return []Scenario{
		realmDefaultUser(),
		realmSelectedUser(),
		realmAnonymousSelection(),
		realmUnknownSelection(),
		realmIdentityConflict(),
		realmClosed(),
		realmPrivilegeRefusal(),
		realmSecondFactorGate(),
		realmSelectionRemovedBeforeRoute(),
		realmLowerCaseHeaderSelects(),
	}
}

// realmHeader holds the selection header a row's Build produced, for the row's
// Request, which is called after Build and is given only the built spec. Each
// call to realmScenarios makes new ones, and Build runs once per adapter.
type realmHeader struct{ name, value string }

func (h *realmHeader) request() func(ChainSpec) RequestSpec {
	return func(ChainSpec) RequestSpec {
		r := RequestSpec{Method: http.MethodGet, Path: RoutePath, ClientAddress: ClientAddress}
		// Always a non-nil map, so a row may add headers to it.
		r.Header = map[string]string{}
		if h.name != "" {
			r.Header[h.name] = h.value
		}

		return r
	}
}

// realmReaderGrants is the privilege the guard of the privilege rows requires.
func realmReaderGrants() httpsectest.UserOption {
	return httpsectest.Grants(GuardGroup, GuardResource, GuardPrivilegeName)
}

// realmAuthorizer is the authorizer over the realm that the chain and the
// guard are both given.
func realmAuthorizer(t *testing.T, realm *httpsectest.Realm) authorize.Authorizer {
	t.Helper()

	az, err := authorize.NewPrivilegeAuthorizer(realm)
	require.NoError(t, err)

	return az
}

// realmSpec is a chain with the realm and its authorizer, and the route the
// rows read the caller from, behind guard.
func realmSpec(t *testing.T, realm *httpsectest.Realm, effects *Effects, guard GuardKind, extra ...httpsec.Option) ChainSpec {
	t.Helper()

	az := realmAuthorizer(t, realm)

	return ChainSpec{
		Options: append([]httpsec.Option{realm.Option(), httpsec.EnableAuthorization(az)}, extra...),
		Effects: effects,
		Routes:  plainRoute(),
		Guard:   GuardSpec{Kind: guard, Path: RoutePath, Authorizer: az},
	}
}

func realmDefaultUser() Scenario {
	h := &realmHeader{}

	return Scenario{
		Name: "a realm with one user serves it as the default",
		Build: func(t *testing.T) ChainSpec {
			realm := httpsectest.NewRealm(t, httpsectest.User("reader", realmReaderGrants()))

			return realmSpec(t, realm, newEffects(t), GuardPrivilege)
		},
		Request: h.request(),
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusOK, res.Status)
			assert.NoError(t, res.Refusal)
			require.True(t, res.RouteRan)
			require.True(t, res.PrincipalKnown)
			assert.Equal(t, "reader", res.Principal.Username)
		},
	}
}

func realmSelectedUser() Scenario {
	h := &realmHeader{}

	return Scenario{
		Name: "a realm selection names the user the route sees",
		Build: func(t *testing.T) ChainSpec {
			realm := httpsectest.NewRealm(t,
				httpsectest.User("first", realmReaderGrants()),
				httpsectest.User("second", realmReaderGrants()))
			h.name, h.value = realm.SelectionHeader(t, "second")

			return realmSpec(t, realm, newEffects(t), GuardPrivilege)
		},
		Request: h.request(),
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusOK, res.Status)
			assert.NoError(t, res.Refusal)
			require.True(t, res.PrincipalKnown)
			assert.Equal(t, "second", res.Principal.Username,
				"the selection header must reach the chain and name the user, not the default")
		},
	}
}

func realmAnonymousSelection() Scenario {
	h := &realmHeader{}

	return Scenario{
		Name: "an anonymous realm selection is refused on a route that needs a caller",
		Build: func(t *testing.T) ChainSpec {
			realm := httpsectest.NewRealm(t, httpsectest.User("reader", realmReaderGrants()))
			h.name, h.value = realm.AnonymousHeader(t)

			return realmSpec(t, realm, newEffects(t), GuardAuthenticated)
		},
		Request: h.request(),
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusUnauthorized, res.Status)
			assert.False(t, res.RouteRan)
			assert.False(t, res.PrincipalKnown)
		},
	}
}

func realmUnknownSelection() Scenario {
	h := &realmHeader{}

	return Scenario{
		Name: "a forged realm selection is refused",
		Build: func(t *testing.T) ChainSpec {
			realm := httpsectest.NewRealm(t, httpsectest.User("reader", realmReaderGrants()))
			h.name, _ = realm.SelectionHeader(t, "reader")
			h.value = "forged"

			return realmSpec(t, realm, newEffects(t), GuardPrivilege)
		},
		Request: h.request(),
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusInternalServerError, res.Status)
			require.ErrorIs(t, res.Refusal, httpsectest.ErrUnknownSelection)
			assert.False(t, res.RouteRan)
		},
	}
}

func realmIdentityConflict() Scenario {
	h := &realmHeader{}

	return Scenario{
		Name: "a bearer token with a realm selection is refused as two identities",
		Build: func(t *testing.T) ChainSpec {
			realm := httpsectest.NewRealm(t, httpsectest.User("reader", realmReaderGrants()))
			h.name, h.value = realm.SelectionHeader(t, "reader")

			effects := newEffects(t)
			liveSession(t, effects)

			return realmSpec(t, realm, effects, GuardPrivilege, bearerOptions(effects)...)
		},
		Request: func(spec ChainSpec) RequestSpec {
			req := h.request()(spec)
			req.Header["Authorization"] = "Bearer " + issuedTokenFor(string(UserID), spec.Effects.SessionID)

			return req
		},
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusInternalServerError, res.Status)
			require.ErrorIs(t, res.Refusal, httpsectest.ErrIdentityConflict)
			assert.False(t, res.RouteRan)
		},
	}
}

func realmClosed() Scenario {
	h := &realmHeader{}

	return Scenario{
		Name: "a realm whose test has ended refuses every request",
		Build: func(t *testing.T) ChainSpec {
			var realm *httpsectest.Realm

			// The realm closes when the test that built it ends. This subtest
			// ends before Build returns, so the chain is wired to a closed realm.
			t.Run("realm", func(t *testing.T) {
				realm = httpsectest.NewRealm(t, httpsectest.User("reader", realmReaderGrants()))
				h.name, h.value = realm.SelectionHeader(t, "reader")
			})

			return realmSpec(t, realm, newEffects(t), GuardPrivilege)
		},
		Request: h.request(),
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusInternalServerError, res.Status)
			require.ErrorIs(t, res.Refusal, httpsectest.ErrRealmClosed)
			assert.False(t, res.RouteRan)
		},
	}
}

func realmPrivilegeRefusal() Scenario {
	h := &realmHeader{}

	return Scenario{
		Name: "a realm user without the privilege is refused by the guard",
		Build: func(t *testing.T) ChainSpec {
			realm := httpsectest.NewRealm(t,
				httpsectest.User("reader", realmReaderGrants()),
				httpsectest.User("nobody"))
			h.name, h.value = realm.SelectionHeader(t, "nobody")

			return realmSpec(t, realm, newEffects(t), GuardPrivilege, httpsec.EnableSecurityHeaders())
		},
		Request: h.request(),
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusForbidden, res.Status)
			require.ErrorIs(t, res.Refusal, authorize.ErrAccessDenied)
			assert.Equal(t, "nosniff", res.Header.Get("X-Content-Type-Options"),
				"the privilege refusal must carry the library-set headers on every framework")
			assert.False(t, res.RouteRan)
		},
	}
}

func realmSecondFactorGate() Scenario {
	h := &realmHeader{}

	return Scenario{
		Name: "a realm user owing a second factor is challenged by the gate",
		Build: func(t *testing.T) ChainSpec {
			effects := newEffects(t)
			realm := httpsectest.NewRealm(t,
				httpsectest.User("owes-mfa", httpsectest.PendingSecondFactor()),
				httpsectest.User("plain"),
				httpsectest.WithSessions(effects.Sessions))
			h.name, h.value = realm.SelectionHeader(t, "owes-mfa")

			// EnableMFA needs a session manager among the built-ins, which the
			// password-change gate supplies, as in the package's own example.
			return realmSpec(t, realm, effects, GuardNone, mfaGateFor(t),
				httpsec.EnablePasswordChangeGate(effects.Sessions))
		},
		Request: h.request(),
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusUnauthorized, res.Status)
			assert.False(t, res.RouteRan)

			var challenge *httpsec.ChallengeError
			require.ErrorAs(t, res.Refusal, &challenge)
			assert.Equal(t, policy.ChallengeMFA, challenge.Kind)
		},
	}
}

func realmSelectionRemovedBeforeRoute() Scenario {
	h := &realmHeader{}

	return Scenario{
		Name: "the realm selection header is removed before the route",
		Build: func(t *testing.T) ChainSpec {
			realm := httpsectest.NewRealm(t,
				httpsectest.User("first", realmReaderGrants()),
				httpsectest.User("second", realmReaderGrants()))
			h.name, h.value = realm.SelectionHeader(t, "second")

			return realmSpec(t, realm, newEffects(t), GuardPrivilege)
		},
		Request: h.request(),
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusOK, res.Status)
			require.True(t, res.RouteRan)
			assert.Empty(t, res.RouteHeader.Values(httpsectest.DefaultHeader),
				"the route must not see the selection that picked its caller")
		},
	}
}

// The runners canonicalise header names before the request reaches the chain
// (net/http Header.Set, the same helper for gin, and httputil.DumpRequest plus
// fasthttp normalisation for fiber), so this row never puts a lower-case name
// on the wire. It pins that a selection survives that canonicalisation on every
// framework. A hand-built request whose map key is non-canonical is an accepted
// case in the design: it does not select.
func realmLowerCaseHeaderSelects() Scenario {
	h := &realmHeader{}

	return Scenario{
		Name: "a realm selection survives the framework's header canonicalisation",
		Build: func(t *testing.T) ChainSpec {
			realm := httpsectest.NewRealm(t,
				httpsectest.User("first", realmReaderGrants()),
				httpsectest.User("second", realmReaderGrants()))
			name, value := realm.SelectionHeader(t, "second")
			h.name, h.value = strings.ToLower(name), value

			return realmSpec(t, realm, newEffects(t), GuardPrivilege)
		},
		Request: h.request(),
		Assert: func(t *testing.T, res Result) {
			assert.Equal(t, http.StatusOK, res.Status)
			assert.NoError(t, res.Refusal)
			require.True(t, res.PrincipalKnown)
			assert.Equal(t, "second", res.Principal.Username)
			assert.Empty(t, res.RouteHeader.Values(httpsectest.DefaultHeader))
		},
	}
}
