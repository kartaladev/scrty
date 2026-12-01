package httpsecconformance

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
)

// sbcBase is the base path the confinement scenarios move the chain's own
// endpoints under, and sbcUnprefixedSessions the path the consumer serves
// that the same endpoint answers at by default.
const (
	sbcBase               = "/api/v1/auth"
	sbcUnprefixedSessions = "/sessions"
)

// sessionBearerConfinementScenarios is what a confined session reference is
// accepted on, which every adapter must agree on: the chain's own endpoints at
// their resolved paths, the consumer's matcher, and nothing else.
func sessionBearerConfinementScenarios() []Scenario {
	return []Scenario{
		sessionBearerConfinedToBuiltIns(),
		sessionBearerConfinedWithConsumerRoute(),
	}
}

// newSessionBearerConfinementSpec wires the session-reference bearer, confined
// by matcher, and session management under sbcBase, with a live session and
// the consumer's routes at RoutePath and at the unprefixed session path.
func newSessionBearerConfinementSpec(t *testing.T, matcher httpsec.RequestMatcher) ChainSpec {
	t.Helper()

	effects := newEffects(t)
	liveSession(t, effects)

	return ChainSpec{
		Options: []httpsec.Option{
			httpsec.WithBasePath(sbcBase),
			httpsec.EnableSessionBearer(
				httpsec.SessionBearerDeps{Sessions: effects.Sessions, Users: fixtureUsers{}},
				httpsec.WithSessionBearerRequests(matcher),
			),
			httpsec.EnableSessionManagement(),
		},
		Effects: effects,
		Routes: []Route{
			{Method: http.MethodGet, Path: RoutePath},
			{Method: http.MethodGet, Path: sbcUnprefixedSessions},
		},
	}
}

// assertNotAccepted pins that the reference was refused as outside the
// accepted requests, and the consumer's handler never ran.
func assertNotAccepted(t *testing.T, res Result) {
	t.Helper()

	assert.Equal(t, http.StatusUnauthorized, res.Status, res.Body)
	assert.False(t, res.RouteRan, "the application handler never ran")
	require.Error(t, res.Refusal)
	assert.ErrorIs(t, res.Refusal, httpsec.ErrSessionReferenceNotAccepted)
	assert.ErrorIs(t, res.Refusal, httpsec.ErrAuthenticationRequired)
}

func sessionBearerConfinedToBuiltIns() Scenario {
	return Scenario{
		Name: "session bearer confinement: a reference is accepted on the chain's endpoint under /api/v1/auth, " +
			"and refused on the consumer's routes, the unprefixed path included",
		Build: func(t *testing.T) ChainSpec {
			t.Helper()

			return newSessionBearerConfinementSpec(t, httpsec.AnyRequest().Not())
		},
		Steps: func(t *testing.T, spec ChainSpec, send func(RequestSpec) Result) {
			ref := spec.Effects.SessionID

			listed := send(rsGet(sbcBase+sbcUnprefixedSessions, ref))
			assert.Equal(t, http.StatusOK, listed.Status, listed.Body)
			assert.False(t, listed.RouteRan, "the chain answered it itself")
			assert.NoError(t, listed.Refusal)

			assertNotAccepted(t, send(rsGet(RoutePath, ref)))
			assertNotAccepted(t, send(rsGet(sbcUnprefixedSessions, ref)))
		},
	}
}

func sessionBearerConfinedWithConsumerRoute() Scenario {
	return Scenario{
		Name: "session bearer confinement: a consumer route the matcher admits authenticates, and another is refused",
		Build: func(t *testing.T) ChainSpec {
			t.Helper()

			return newSessionBearerConfinementSpec(t, httpsec.RequestWithPathPrefix("/records/"))
		},
		Steps: func(t *testing.T, spec ChainSpec, send func(RequestSpec) Result) {
			ref := spec.Effects.SessionID

			admitted := send(rsGet(RoutePath, ref))
			assert.Equal(t, http.StatusOK, admitted.Status, admitted.Body)
			assert.True(t, admitted.RouteRan)
			assert.True(t, admitted.SessionKnown, "the route sees the session")

			assertNotAccepted(t, send(rsGet(sbcUnprefixedSessions, ref)))
		},
	}
}
