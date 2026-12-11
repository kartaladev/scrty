package httpsecconformance

import (
	"net/http"
	"net/http/httptrace"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
)

const (
	// keptHeader is the request header the keep-alive row's interceptor keeps,
	// and keptPath the path it is sent to.
	keptHeader = "X-Kept"
	keptPath   = "/kept"

	// keptFirst and keptSecond are two values of one length. The second request
	// on a connection is read into the buffers the first one was, so a value
	// that merely pointed into them would show the second's bytes; one length
	// leaves no room for the difference to hide in a shorter read.
	keptFirst  = "first-request-value"
	keptSecond = "other-request-value"

	// repeatedBearerChallenge is what a chain with a bearer answers a repeated
	// Authorization header with (RFC 6750 section 3.1).
	repeatedBearerChallenge = `Bearer error="invalid_request"` //nolint:gosec // G101: a challenge header, and no credential
)

// repeatedAuthorizationScenarios is how a request carrying the Authorization
// header more than once is answered, and what a chain keeps of a request on a
// connection the next request reuses.
func repeatedAuthorizationScenarios() []Scenario {
	return []Scenario{
		repeatedAuthorizationOnABearerChain(),
		repeatedAuthorizationOnABasicChain(
			"repeated Authorization: two lines on a chain with Basic and no bearer are 400 malformed with no challenge",
			basicAuth(Username, Password)),
		repeatedAuthorizationOnABasicChain(
			"repeated Authorization: a second, empty line on a chain with Basic is 400 malformed too", ""),
		{Name: "a value the chain kept from a request is unchanged after the next request on the connection", Stream: keptValueSurvivesKeepAlive},
	}
}

// refusedAsMalformed pins that a request was refused as malformed (400)
// before any credential was judged, whatever the lines held.
func refusedAsMalformed(t *testing.T, res Result) {
	t.Helper()

	assert.Equal(t, http.StatusBadRequest, res.Status, res.Body)
	require.ErrorIs(t, res.Refusal, httpsec.ErrMalformedRequest)
	assert.False(t, res.RouteRan, "the application handler never ran")
	assert.Zero(t, res.Effects.AuthenticatorCalls(), "no credential was judged")
}

func repeatedAuthorizationOnABearerChain() Scenario {
	return Scenario{
		Name: "repeated Authorization: two lines on a chain with a bearer are 400 malformed with the invalid_request challenge",
		Build: func(t *testing.T) ChainSpec {
			t.Helper()

			effects := newEffects(t)
			liveSession(t, effects)

			return ChainSpec{Options: bearerOptions(effects), Effects: effects, Routes: plainRoute()}
		},
		Request: func(spec ChainSpec) RequestSpec {
			return RequestSpec{
				Method: http.MethodGet,
				Path:   RoutePath,
				HeaderLines: map[string][]string{"Authorization": {
					"Bearer " + issuedTokenFor(string(UserID), spec.Effects.SessionID),
					"Bearer not-a-token",
				}},
				ClientAddress: ClientAddress,
			}
		},
		Assert: func(t *testing.T, res Result) {
			refusedAsMalformed(t, res)
			assert.Equal(t, []string{repeatedBearerChallenge}, res.Header.Values("WWW-Authenticate"))
		},
	}
}

// repeatedAuthorizationOnABasicChain is the refusal on a chain with Basic and
// no bearer, whose second line is second.
func repeatedAuthorizationOnABasicChain(name, second string) Scenario {
	return Scenario{
		Name: name,
		Build: func(t *testing.T) ChainSpec {
			t.Helper()

			effects := newEffects(t)

			return ChainSpec{
				Options: []httpsec.Option{httpsec.EnableBasicAuth(httpsec.BasicAuthDeps{
					Authenticator: &fixtureAuthenticator{calls: &effects.authCalls},
					Attempts:      effects.Attempts,
				})},
				Effects: effects,
				Routes:  plainRoute(),
			}
		},
		Request: sending(RequestSpec{
			Method:        http.MethodGet,
			Path:          RoutePath,
			HeaderLines:   map[string][]string{"Authorization": {basicAuth(Username, Password), second}},
			ClientAddress: ClientAddress,
		}),
		Assert: func(t *testing.T, res Result) {
			refusedAsMalformed(t, res)
			assert.Empty(t, res.Header.Values("WWW-Authenticate"), "no scheme on the chain defines a challenge for it")
		},
	}
}

// keptValueSurvivesKeepAlive serves two requests over one keep-alive
// connection to a chain whose interceptor keeps the header it read, and pins
// that the first request's value is still what it was once the second has been
// served. A framework that reuses a connection's read buffers, as fiber does,
// would otherwise hand the chain a view the next request overwrites.
func keptValueSurvivesKeepAlive(t *testing.T, listen func(ChainSpec) StreamServer) {
	var (
		mu   sync.Mutex
		kept []string
	)

	srv := listen(ChainSpec{Options: []httpsec.Option{httpsec.RegisterInterceptor(
		httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
			if ex.Request.Path() == keptPath {
				mu.Lock()
				kept = append(kept, ex.Request.Header(keptHeader))
				mu.Unlock()
			}

			return next(ex)
		}), httpsec.OrderBearerToken)}})

	// One connection for both requests: a transport that may open only one.
	tr := &http.Transport{MaxConnsPerHost: 1}
	t.Cleanup(tr.CloseIdleConnections)

	client := &http.Client{Transport: tr}

	// reused is whether each request ran on a connection an earlier one had
	// used: without it a server that closed the connection would leave this row
	// green while no buffer was ever reused.
	var reused []bool

	for _, value := range []string{keptFirst, keptSecond} {
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = append(reused, info.Reused) }}

		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), http.MethodGet, srv.URL+keptPath, http.NoBody)
		require.NoError(t, err)

		req.Header.Set(keptHeader, value)

		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
	}

	require.Equal(t, []bool{false, true}, reused, "the second request ran on the first one's connection")

	mu.Lock()
	defer mu.Unlock()

	assert.Equal(t, []string{keptFirst, keptSecond}, kept,
		"each request's value is what that request sent, whatever the next one reused")
}

func opResumeRepeatedAuthorizationIsMalformed() Scenario {
	return Scenario{
		Name:  "oidcprovider resume with two Authorization lines is 400 Bearer invalid_request, and the handle stays unspent",
		Build: opBuild,
		Steps: func(t *testing.T, spec ChainSpec, send func(RequestSpec) Result) {
			browser, handle, _ := opStartAuthorize(t, send, opFirstParty)
			body := opDoc(t, map[string]any{"req": handle})

			// The signed-in user's credential, and a second line beside it.
			repeated := RequestSpec{
				Method:        http.MethodPost,
				Path:          opResumePath,
				Header:        browser.with(map[string]string{"Content-Type": "application/json"}, spec, false),
				HeaderLines:   map[string][]string{"Authorization": {"Bearer " + spec.Effects.SessionID, "Basic dTpw"}},
				Body:          body,
				ClientAddress: ClientAddress,
			}

			res := send(repeated)

			assert.Equal(t, http.StatusBadRequest, res.Status, res.Body)
			require.ErrorIs(t, res.Refusal, httpsec.ErrMalformedRequest)
			assert.Equal(t, []string{repeatedBearerChallenge}, res.Header.Values("WWW-Authenticate"))
			assert.Empty(t, res.Header.Values("Set-Cookie"), "nothing is set for a request refused as malformed")

			// The refusal spent nothing: the same flow still resumes.
			again := opResume(spec, send, browser, body)
			require.NoError(t, again.Refusal)
			assert.Equal(t, http.StatusOK, again.Status, again.Body)
		},
	}
}
