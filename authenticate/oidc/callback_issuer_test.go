package oidc_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/identity"
)

// issuerNow is when every flow in the issuer-check tests is begun.
var issuerNow = time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)

// foreignIssuer is the "iss" a mixed-up or forged response carries. No
// refusal may echo it.
const foreignIssuer = "https://evil.example"

// issuerSetup is the provider an issuer-check test signs in at.
type issuerSetup struct {
	// flag, when not empty, is the raw JSON value of the discovery document's
	// authorization_response_iss_parameter_supported; empty omits it.
	flag string

	// pinned pins all three endpoints, so discovery is never read.
	pinned bool

	policy oidc.IssuerResponsePolicy

	// next is the destination requested at Authorize; empty means "/after".
	next string

	// opts are extra relying-party options.
	opts []oidc.Option
}

var (
	advertising = issuerSetup{flag: "true"}
	silent      = issuerSetup{}
	pinnedAuto  = issuerSetup{pinned: true}
)

func (s issuerSetup) with(policy oidc.IssuerResponsePolicy) issuerSetup {
	s.policy = policy
	return s
}

// issuerEnv is one login begun at provider corp, whose token endpoint answers
// the flow's code with a valid ID token.
type issuerEnv struct {
	m    *oidc.RelyingParty
	p    *testProvider
	clk  *clockwork.FakeClock
	auth oidc.Authorization
	flow oidc.Flow
	next string
}

// serveDiscoveryFlag makes p's discovery document carry the issuer-response
// flag with the given raw JSON value.
func serveDiscoveryFlag(t *testing.T, p *testProvider, raw string) {
	t.Helper()

	doc := map[string]any{
		"issuer":                                p.Issuer(),
		"authorization_endpoint":                p.Issuer() + "/authorize",
		"token_endpoint":                        p.Issuer() + "/token",
		"jwks_uri":                              p.Issuer() + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"authorization_response_iss_parameter_supported": json.RawMessage(raw),
	}
	body, err := json.Marshal(doc)
	require.NoError(t, err)
	p.discoveryBody.Store(string(body))
}

// issuerProvider is corp's configuration under s.
func issuerProvider(p *testProvider, s issuerSetup) oidc.Provider {
	prov := p.Provider("corp")
	prov.IssuerResponse = s.policy
	if s.pinned {
		prov.AuthorizationEndpoint = p.Issuer() + "/authorize"
		prov.TokenEndpoint = p.Issuer() + "/token"
		prov.JWKSURI = p.Issuer() + "/jwks"
	}
	return prov
}

func newIssuerEnv(t *testing.T, s issuerSetup) *issuerEnv {
	t.Helper()

	p := newTestProvider(t)
	if s.flag != "" {
		serveDiscoveryFlag(t, p, s.flag)
	}
	reg, err := oidc.NewRegistry(issuerProvider(p, s))
	require.NoError(t, err)

	e := &issuerEnv{p: p, clk: clockwork.NewFakeClockAt(issuerNow), next: s.next}
	if e.next == "" {
		e.next = "/after"
	}
	opts := append([]oidc.Option{
		oidc.WithOutboundClient(p.Outbound(t)),
		oidc.WithClock(e.clk),
		oidc.WithLogger(testTextLogger(io.Discard)),
	}, s.opts...)
	e.m, err = oidc.NewRelyingParty(reg, stubBroker{}, opts...)
	require.NoError(t, err)

	e.auth, err = e.m.Authorize(t.Context(), "corp", e.next)
	require.NoError(t, err)
	e.flow = authorizeFlow(t, e.m, e.auth.Handle)

	idTok := p.Sign(t, map[string]any{
		"iss": p.Issuer(), "aud": "client-corp", "sub": "subject-1",
		"exp": issuerNow.Add(30 * time.Minute).Unix(), "iat": issuerNow.Unix(),
		"nonce": e.flow.Nonce,
	})
	verifier := e.flow.Verifier
	p.SetTokenResponse(func(r *http.Request) (int, string) {
		if r.ParseForm() != nil || r.PostForm.Get("code") != "the-code" || r.PostForm.Get("code_verifier") != verifier {
			return http.StatusBadRequest, `{"error":"invalid_grant"}`
		}
		return http.StatusOK, `{"access_token":"at","id_token":"` + idTok + `"}`
	})
	return e
}

// params is the flow's code response carrying the given "iss".
func (e *issuerEnv) params(iss string, present bool) oidc.CallbackParams {
	return oidc.CallbackParams{
		Provider: "corp", Code: "the-code", State: e.flow.State, Handle: e.auth.Handle,
		Issuer: iss, IssuerPresent: present,
	}
}

// absent is the flow's code response with no "iss".
func (e *issuerEnv) absent() oidc.CallbackParams { return e.params("", false) }

// matching is the flow's code response carrying the provider's own issuer.
func (e *issuerEnv) matching() oidc.CallbackParams { return e.params(e.p.Issuer(), true) }

// errorResponse is p as an error response: no code.
func errorResponse(p oidc.CallbackParams) oidc.CallbackParams {
	p.Code = ""
	return p
}

// assertSpent asserts the flow can no longer be completed.
func assertSpent(t *testing.T, e *issuerEnv) {
	t.Helper()
	_, err := e.m.Callback(t.Context(), e.matching())
	require.ErrorIs(t, err, oidc.ErrInvalidState, "the flow is spent")
}

// assertCompleted asserts a callback that completed the login, and spent the
// flow.
func assertCompleted(t *testing.T, e *issuerEnv, res oidc.CallbackResult, err error) {
	t.Helper()
	require.NoError(t, err)
	require.NotNil(t, res.Principal)
	assert.Equal(t, identity.UserID("user-1"), res.Principal.ID)
	assert.Equal(t, e.next, res.Next)
	assertSpent(t, e)
}

// assertStillCompletable asserts the flow survived a refusal: no code was
// exchanged, and the genuine response with the right "iss" completes it.
func assertStillCompletable(t *testing.T, e *issuerEnv) {
	t.Helper()
	assert.Zero(t, e.p.tokenCalls.Load(), "no code is exchanged for a refused response")
	res, err := e.m.Callback(t.Context(), e.matching())
	assertCompleted(t, e, res, err)
}

// refusedUnspent asserts a refusal with want, as an authentication failure
// that leaves the flow live, carrying neither a result nor the received "iss".
func refusedUnspent(want error) func(t *testing.T, e *issuerEnv, res oidc.CallbackResult, err error) {
	return func(t *testing.T, e *issuerEnv, res oidc.CallbackResult, err error) {
		t.Helper()
		require.ErrorIs(t, err, want, "the response is accepted")
		assert.ErrorIs(t, err, oidc.ErrFlowUnspent)
		assert.ErrorIs(t, err, authenticate.ErrAuthenticationFailed)
		assert.NotContains(t, err.Error(), "evil.example", "the refusal never echoes the received iss")
		assert.Equal(t, oidc.CallbackResult{}, res, "an unspent refusal carries no result, not even Next")
		assertStillCompletable(t, e)
	}
}

func TestCallback_ChecksIssuer(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		setup  issuerSetup
		params func(e *issuerEnv) oidc.CallbackParams
		// act, when set, replaces the single callback with params.
		act    func(t *testing.T, e *issuerEnv) (oidc.CallbackResult, error)
		assert func(t *testing.T, e *issuerEnv, res oidc.CallbackResult, err error)
	}

	foreign := func(e *issuerEnv) oidc.CallbackParams { return e.params(foreignIssuer, true) }
	matching := func(e *issuerEnv) oidc.CallbackParams { return e.matching() }
	absent := func(e *issuerEnv) oidc.CallbackParams { return e.absent() }
	empty := func(e *issuerEnv) oidc.CallbackParams { return e.params("", true) }
	mismatch := refusedUnspent(oidc.ErrIssuerMismatch)
	missing := refusedUnspent(oidc.ErrIssuerMissing)

	cases := []testCase{
		// A matching iss completes, whatever the provider advertises.
		{name: "advertising provider, matching iss completes", setup: advertising, params: matching, assert: assertCompleted},
		{name: "non-advertising provider, matching iss completes", setup: silent, params: matching, assert: assertCompleted},
		{name: "pinned provider, matching iss completes", setup: pinnedAuto, params: matching, assert: assertCompleted},
		{name: "required pinned provider, matching iss completes",
			setup: pinnedAuto.with(oidc.IssuerResponseRequired), params: matching, assert: assertCompleted},

		// A present iss that is not the issuer is a mismatch.
		{name: "advertising provider, foreign iss is a mismatch", setup: advertising, params: foreign, assert: mismatch},
		{name: "non-advertising provider, foreign iss is a mismatch", setup: silent, params: foreign, assert: mismatch},
		{name: "pinned provider, foreign iss is a mismatch", setup: pinnedAuto, params: foreign, assert: mismatch},
		{name: "a trailing-slash difference is a mismatch", setup: silent,
			params: func(e *issuerEnv) oidc.CallbackParams { return e.params(e.p.Issuer()+"/", true) },
			assert: mismatch},
		{name: "an empty but present iss is a mismatch", setup: silent, params: empty, assert: mismatch},
		{name: "an empty but present iss is a mismatch at a pinned provider", setup: pinnedAuto, params: empty, assert: mismatch},
		{name: "an iss set without IssuerPresent is checked as present", setup: silent,
			params: func(e *issuerEnv) oidc.CallbackParams { return e.params(foreignIssuer, false) },
			assert: mismatch},

		// An absent iss is refused only when required or advertised.
		{name: "advertising provider, absent iss is missing", setup: advertising, params: absent, assert: missing},
		{name: "required discovered provider, absent iss is missing",
			setup: silent.with(oidc.IssuerResponseRequired), params: absent, assert: missing},
		{name: "required pinned provider, absent iss is missing",
			setup: pinnedAuto.with(oidc.IssuerResponseRequired), params: absent, assert: missing},
		{name: "non-advertising provider, absent iss completes", setup: silent, params: absent, assert: assertCompleted},
		{name: "a flag of false is not advertising", setup: issuerSetup{flag: "false"}, params: absent, assert: assertCompleted},
		{name: "a null flag is not advertising", setup: issuerSetup{flag: "null"}, params: absent, assert: assertCompleted},
		{name: "pinned provider under the default, absent iss completes", setup: pinnedAuto, params: absent, assert: assertCompleted},

		// Ignored skips every check, even at an advertising provider.
		{name: "ignored, foreign iss completes", setup: advertising.with(oidc.IssuerResponseIgnored), params: foreign, assert: assertCompleted},
		{name: "ignored, empty iss completes", setup: advertising.with(oidc.IssuerResponseIgnored), params: empty, assert: assertCompleted},
		{name: "ignored, absent iss at an advertising provider completes",
			setup: advertising.with(oidc.IssuerResponseIgnored), params: absent, assert: assertCompleted},

		// A parked request's flow refused on iss reports no Next.
		{name: "a parked flow refused on a foreign iss is unspent with no Next",
			setup: issuerSetup{next: parkedNext}, params: foreign, assert: mismatch},
		{name: "a parked flow refused on an absent iss is unspent with no Next",
			setup: issuerSetup{flag: "true", next: parkedNext}, params: absent, assert: missing},

		// A forged response racing the genuine one cannot win: it is refused
		// before the flow is completed.
		{name: "a foreign iss racing the genuine callback is refused, and the genuine one completes",
			setup: silent,
			act: func(t *testing.T, e *issuerEnv) (oidc.CallbackResult, error) {
				var (
					wg         sync.WaitGroup
					start      = make(chan struct{})
					res        oidc.CallbackResult
					err        error
					foreignErr error
				)
				wg.Go(func() {
					<-start
					_, foreignErr = e.m.Callback(t.Context(), e.params(foreignIssuer, true))
				})
				wg.Go(func() {
					<-start
					res, err = e.m.Callback(t.Context(), e.matching())
				})
				close(start)
				wg.Wait()
				require.ErrorIs(t, foreignErr, oidc.ErrIssuerMismatch)
				assert.ErrorIs(t, foreignErr, oidc.ErrFlowUnspent)
				return res, err
			},
			assert: assertCompleted},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := newIssuerEnv(t, tc.setup)
			var (
				res oidc.CallbackResult
				err error
			)
			if tc.act != nil {
				res, err = tc.act(t, e)
			} else {
				res, err = e.m.Callback(t.Context(), tc.params(e))
			}
			tc.assert(t, e, res, err)
		})
	}
}

func TestAbortFlowNext_ChecksIssuer(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		setup  issuerSetup
		params func(e *issuerEnv) oidc.CallbackParams
		assert func(t *testing.T, e *issuerEnv, got oidc.AbortedFlow, err error)
	}

	refused := func(want error) func(t *testing.T, e *issuerEnv, got oidc.AbortedFlow, err error) {
		return func(t *testing.T, e *issuerEnv, got oidc.AbortedFlow, err error) {
			t.Helper()
			require.ErrorIs(t, err, want, "the error response is accepted")
			assert.ErrorIs(t, err, oidc.ErrFlowUnspent)
			assert.ErrorIs(t, err, authenticate.ErrAuthenticationFailed)
			assert.NotContains(t, err.Error(), "evil.example", "the refusal never echoes the received iss")
			assert.Equal(t, oidc.AbortedFlow{}, got, "nothing is ended and no Next is reported")
			assertStillCompletable(t, e)
		}
	}
	ended := func(t *testing.T, e *issuerEnv, got oidc.AbortedFlow, err error) {
		t.Helper()
		require.NoError(t, err)
		assert.Equal(t, oidc.AbortedFlow{Ended: true, Next: e.next}, got)
		assertSpent(t, e)
	}

	cases := []testCase{
		{name: "a foreign iss is a mismatch, and the flow stays completable", setup: silent,
			params: func(e *issuerEnv) oidc.CallbackParams { return errorResponse(e.params(foreignIssuer, true)) },
			assert: refused(oidc.ErrIssuerMismatch)},
		{name: "an empty but present iss is a mismatch", setup: silent,
			params: func(e *issuerEnv) oidc.CallbackParams { return errorResponse(e.params("", true)) },
			assert: refused(oidc.ErrIssuerMismatch)},
		{name: "an advertising provider's error without iss is missing, and the flow stays completable", setup: advertising,
			params: func(e *issuerEnv) oidc.CallbackParams { return errorResponse(e.absent()) },
			assert: refused(oidc.ErrIssuerMissing)},
		{name: "an auto provider's error without iss under a mistyped flag is the discovery outage, and the flow stays completable",
			setup:  issuerSetup{flag: `"true"`},
			params: func(e *issuerEnv) oidc.CallbackParams { return errorResponse(e.absent()) },
			assert: func(t *testing.T, e *issuerEnv, got oidc.AbortedFlow, err error) {
				t.Helper()
				require.ErrorIs(t, err, oidc.ErrDiscoveryFailed, "a mistyped flag must not read as false")
				assert.ErrorIs(t, err, oidc.ErrFlowUnspent)
				assert.NotErrorIs(t, err, authenticate.ErrAuthenticationFailed, "a broken document is not a bad login")
				assert.Equal(t, oidc.AbortedFlow{}, got, "nothing is ended and no Next is reported")
				assertStillCompletable(t, e)
			}},
		{name: "a required pinned provider's error without iss is missing",
			setup:  pinnedAuto.with(oidc.IssuerResponseRequired),
			params: func(e *issuerEnv) oidc.CallbackParams { return errorResponse(e.absent()) },
			assert: refused(oidc.ErrIssuerMissing)},
		{name: "a matching iss ends a parked flow and reports its Next",
			setup:  issuerSetup{flag: "true", next: parkedNext},
			params: func(e *issuerEnv) oidc.CallbackParams { return errorResponse(e.matching()) },
			assert: ended},
		{name: "a non-advertising provider's error without iss ends the flow", setup: silent,
			params: func(e *issuerEnv) oidc.CallbackParams { return errorResponse(e.absent()) },
			assert: ended},
		{name: "an ignored provider's error with a foreign iss ends the flow",
			setup:  advertising.with(oidc.IssuerResponseIgnored),
			params: func(e *issuerEnv) oidc.CallbackParams { return errorResponse(e.params(foreignIssuer, true)) },
			assert: ended},
		{name: "a non-empty Code in an error response is ignored", setup: silent,
			params: func(e *issuerEnv) oidc.CallbackParams { return e.matching() },
			assert: ended},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := newIssuerEnv(t, tc.setup)
			got, err := e.m.AbortFlowNext(t.Context(), tc.params(e))
			tc.assert(t, e, got, err)
		})
	}
}

func TestCallback_IssuerCheckDiscoveryOutage(t *testing.T) {
	t.Parallel()

	const ttl = time.Minute

	type testCase struct {
		name  string
		setup issuerSetup
		ctx   func(ctx context.Context) context.Context
		// act sends the response; discoveries is the number of discovery
		// requests it caused.
		act    func(t *testing.T, ctx context.Context, e *issuerEnv) error
		assert func(t *testing.T, e *issuerEnv, discoveries int64, err error)
	}

	callback := func(params func(e *issuerEnv) oidc.CallbackParams) func(t *testing.T, ctx context.Context, e *issuerEnv) error {
		return func(_ *testing.T, ctx context.Context, e *issuerEnv) error {
			_, err := e.m.Callback(ctx, params(e))
			return err
		}
	}
	// outage asserts the discovery outage, unspent, after one failed fetch;
	// once discovery recovers, the genuine callback completes.
	outage := func(t *testing.T, e *issuerEnv, discoveries int64, err error) {
		t.Helper()
		require.ErrorIs(t, err, oidc.ErrFlowUnspent, "the flow is spent by a check that could not run")
		assert.ErrorIs(t, err, oidc.ErrDiscoveryFailed)
		assert.NotErrorIs(t, err, authenticate.ErrAuthenticationFailed, "an outage is not a bad login")
		assert.EqualValues(t, 1, discoveries)
		assert.Zero(t, e.p.tokenCalls.Load())

		e.p.failDiscovery.Store(false)
		e.clk.Advance(oidc.DefaultDiscoveryBackoffMax + time.Second)
		res, err := e.m.Callback(t.Context(), e.matching())
		assertCompleted(t, e, res, err)
	}
	// checkedWithoutFetch asserts the check passed without fetching: the one
	// discovery request is the exchange's, after the flow was spent.
	checkedWithoutFetch := func(t *testing.T, e *issuerEnv, discoveries int64, err error) {
		t.Helper()
		require.ErrorIs(t, err, oidc.ErrDiscoveryFailed)
		assert.NotErrorIs(t, err, oidc.ErrFlowUnspent, "the check passed and the flow was spent")
		assert.EqualValues(t, 1, discoveries, "the check fetched nothing; the exchange fetched once")
		assertSpent(t, e)
	}
	refusedWithoutFetch := func(want error) func(t *testing.T, e *issuerEnv, discoveries int64, err error) {
		return func(t *testing.T, _ *issuerEnv, discoveries int64, err error) {
			t.Helper()
			require.ErrorIs(t, err, want)
			assert.ErrorIs(t, err, oidc.ErrFlowUnspent)
			assert.Zero(t, discoveries, "the check needed no metadata")
		}
	}

	cases := []testCase{
		{name: "an absent iss is the discovery outage, unspent", setup: advertising,
			act: callback(func(e *issuerEnv) oidc.CallbackParams { return e.absent() }), assert: outage},
		{name: "an absent iss at a non-advertising provider is the discovery outage, unspent", setup: silent,
			act: callback(func(e *issuerEnv) oidc.CallbackParams { return e.absent() }), assert: outage},
		{name: "an error response without iss is the discovery outage, and ends nothing", setup: advertising,
			act: func(t *testing.T, ctx context.Context, e *issuerEnv) error {
				got, err := e.m.AbortFlowNext(ctx, errorResponse(e.absent()))
				assert.Equal(t, oidc.AbortedFlow{}, got, "nothing is ended")
				return err
			},
			assert: outage},
		{name: "a matching iss is compared with no fetch", setup: advertising,
			act: callback(func(e *issuerEnv) oidc.CallbackParams { return e.matching() }), assert: checkedWithoutFetch},
		{name: "an ignored provider fetches nothing for the check", setup: advertising.with(oidc.IssuerResponseIgnored),
			act: callback(func(e *issuerEnv) oidc.CallbackParams { return e.absent() }), assert: checkedWithoutFetch},
		{name: "a foreign iss is refused with no fetch", setup: advertising,
			act:    callback(func(e *issuerEnv) oidc.CallbackParams { return e.params(foreignIssuer, true) }),
			assert: refusedWithoutFetch(oidc.ErrIssuerMismatch)},
		{name: "a required provider refuses an absent iss with no fetch", setup: advertising.with(oidc.IssuerResponseRequired),
			act:    callback(func(e *issuerEnv) oidc.CallbackParams { return e.absent() }),
			assert: refusedWithoutFetch(oidc.ErrIssuerMissing)},
		{name: "a context cancelled during the check leaves the flow unspent", setup: advertising,
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()
				return cctx
			},
			act: callback(func(e *issuerEnv) oidc.CallbackParams { return e.absent() }),
			assert: func(t *testing.T, e *issuerEnv, _ int64, err error) {
				t.Helper()
				require.ErrorIs(t, err, oidc.ErrFlowUnspent)
				assert.NotErrorIs(t, err, authenticate.ErrAuthenticationFailed)
				assert.Zero(t, e.p.tokenCalls.Load())
			}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := tc.setup
			s.opts = append(s.opts, oidc.WithDiscoveryTTL(ttl))
			e := newIssuerEnv(t, s)

			// The metadata cached at Authorize expires, and discovery is down.
			e.clk.Advance(2 * ttl)
			e.p.failDiscovery.Store(true)
			before := e.p.discoveryCalls.Load()

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}
			err := tc.act(t, ctx, e)
			tc.assert(t, e, e.p.discoveryCalls.Load()-before, err)
		})
	}
}

// A discovery document whose issuer-response flag is not a boolean is read
// only where the flag is needed: an Auto callback with no "iss". Every other
// reader of the document, Authorize, the exchange's metadata read and the key
// set, works as before, and the mistyped value is never read as false nor
// echoed. The document is fetched once: a mistyped flag is a successful fetch
// for the cache, so it causes no refetch and no backoff.
func TestCallback_MistypedIssuerFlag(t *testing.T) {
	t.Parallel()

	const marker = "LEAKMARKER-91c4"

	type testCase struct {
		name   string
		setup  issuerSetup
		params func(e *issuerEnv) oidc.CallbackParams
		assert func(t *testing.T, e *issuerEnv, res oidc.CallbackResult, err error)
	}

	absent := func(e *issuerEnv) oidc.CallbackParams { return e.absent() }
	matching := func(e *issuerEnv) oidc.CallbackParams { return e.matching() }

	// completes asserts the login completed off the one discovery fetch
	// Authorize made.
	completes := func(t *testing.T, e *issuerEnv, res oidc.CallbackResult, err error) {
		t.Helper()
		assertCompleted(t, e, res, err)
		assert.EqualValues(t, 1, e.p.discoveryCalls.Load(), "the document is fetched once, at Authorize")
	}
	// wrongType asserts the discovery outage, unspent and not echoing the
	// value; a repeat is refused alike from the cache, and the genuine
	// response with a matching iss then completes.
	wrongType := func(raw string) func(t *testing.T, e *issuerEnv, res oidc.CallbackResult, err error) {
		return func(t *testing.T, e *issuerEnv, res oidc.CallbackResult, err error) {
			t.Helper()
			require.ErrorIs(t, err, oidc.ErrDiscoveryFailed, "a mistyped flag must not read as false")
			assert.ErrorIs(t, err, oidc.ErrFlowUnspent)
			assert.NotErrorIs(t, err, authenticate.ErrAuthenticationFailed, "a broken document is not a bad login")
			assert.Contains(t, err.Error(), "a member of the document has the wrong type")
			assert.NotContains(t, err.Error(), marker, "the document's values are never echoed")
			assert.NotContains(t, err.Error(), raw, "the document's values are never echoed")
			assert.Equal(t, oidc.CallbackResult{}, res)
			assert.Zero(t, e.p.tokenCalls.Load())

			_, err = e.m.Callback(t.Context(), e.absent())
			require.ErrorIs(t, err, oidc.ErrDiscoveryFailed)
			assert.ErrorIs(t, err, oidc.ErrFlowUnspent)

			res, err = e.m.Callback(t.Context(), e.matching())
			assertCompleted(t, e, res, err)
			assert.EqualValues(t, 1, e.p.discoveryCalls.Load(), "a mistyped flag causes no refetch")
		}
	}

	var cases []testCase
	for _, raw := range []string{`"true"`, `1`, `[]`, `{}`, `"` + marker + `"`} {
		flag := issuerSetup{flag: raw}
		cases = append(cases,
			testCase{name: "ignored provider completes with flag " + raw,
				setup: flag.with(oidc.IssuerResponseIgnored), params: absent, assert: completes},
			testCase{name: "required provider with a matching iss completes with flag " + raw,
				setup: flag.with(oidc.IssuerResponseRequired), params: matching, assert: completes},
			testCase{name: "auto provider with a matching iss completes with flag " + raw,
				setup: flag, params: matching, assert: completes},
			testCase{name: "auto provider without iss is the discovery outage with flag " + raw,
				setup: flag, params: absent, assert: wrongType(raw)},
		)
	}
	cases = append(cases,
		testCase{name: "required provider without iss is missing, not a discovery outage, with a mistyped flag",
			setup: issuerSetup{flag: `"true"`}.with(oidc.IssuerResponseRequired), params: absent,
			assert: func(t *testing.T, e *issuerEnv, res oidc.CallbackResult, err error) {
				t.Helper()
				assert.NotErrorIs(t, err, oidc.ErrDiscoveryFailed, "the flag is not read under Required")
				refusedUnspent(oidc.ErrIssuerMissing)(t, e, res, err)
				assert.EqualValues(t, 1, e.p.discoveryCalls.Load(), "no fetch beyond Authorize's")
			}},
		testCase{name: "a null flag reads as false", setup: issuerSetup{flag: `null`}, params: absent, assert: completes},
		testCase{name: "a missing flag reads as false", setup: silent, params: absent, assert: completes},
		testCase{name: "a false flag reads as false", setup: issuerSetup{flag: `false`}, params: absent, assert: completes},
		testCase{name: "a true flag still refuses an absent iss", setup: advertising, params: absent,
			assert: refusedUnspent(oidc.ErrIssuerMissing)},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := newIssuerEnv(t, tc.setup)
			res, err := e.m.Callback(t.Context(), tc.params(e))
			tc.assert(t, e, res, err)
		})
	}
}

// A discovery document with a mistyped member, other than the issuer-response
// flag, or that is not a JSON object at all (an array, a string), is
// unusable, and the document's values are never echoed.
func TestDiscovery_RefusesMalformedDocument(t *testing.T) {
	t.Parallel()

	const marker = "LEAKMARKER-7f3a"

	type testCase struct {
		name   string
		serve  func(t *testing.T, p *testProvider)
		ctx    func(ctx context.Context) context.Context
		assert func(t *testing.T, err error)
	}

	refuses := func(text string) func(t *testing.T, err error) {
		return func(t *testing.T, err error) {
			t.Helper()
			require.ErrorIs(t, err, oidc.ErrDiscoveryFailed)
			assert.Contains(t, err.Error(), text)
			assert.NotContains(t, err.Error(), marker, "the document's values are never echoed")
		}
	}

	cases := []testCase{
		{name: "a mistyped member other than the flag has the wrong type",
			serve: func(_ *testing.T, p *testProvider) {
				p.discoveryBody.Store(`{"issuer":"` + p.Issuer() + `","authorization_endpoint":"` + p.Issuer() +
					`/authorize","token_endpoint":["` + marker + `"],"jwks_uri":"` + p.Issuer() + `/jwks"}`)
			},
			assert: refuses("wrong type")},
		{name: "a top-level array is not an object",
			serve:  func(_ *testing.T, p *testProvider) { p.discoveryBody.Store(`["not","an","object","` + marker + `"]`) },
			assert: refuses("not a JSON object")},
		{name: "a top-level string is not an object",
			serve:  func(_ *testing.T, p *testProvider) { p.discoveryBody.Store(`"` + marker + `"`) },
			assert: refuses("not a JSON object")},
		{name: "a canceled context is refused",
			serve: func(t *testing.T, p *testProvider) { serveDiscoveryFlag(t, p, `true`) },
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()
				return cctx
			},
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, context.Canceled) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := newTestProvider(t)
			tc.serve(t, p)
			reg, err := oidc.NewRegistry(p.Provider("corp"))
			require.NoError(t, err)
			m, err := oidc.NewRelyingParty(reg, stubBroker{}, oidc.WithOutboundClient(p.Outbound(t)),
				oidc.WithLogger(testTextLogger(io.Discard)))
			require.NoError(t, err)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}
			_, err = m.Authorize(ctx, "corp", "/after")
			tc.assert(t, err)
		})
	}
}

func TestAbortFlow_ChecksIssuer(t *testing.T) {
	t.Parallel()

	e := newIssuerEnv(t, silent)

	ended, err := e.m.AbortFlow(t.Context(), errorResponse(e.params(foreignIssuer, true)))
	require.ErrorIs(t, err, oidc.ErrIssuerMismatch)
	assert.ErrorIs(t, err, oidc.ErrFlowUnspent)
	assert.False(t, ended, "a refused response ends nothing")
	assertStillCompletable(t, e)
}

// Two registrations at one issuer each check "iss" against that shared
// issuer: the flow's provider decides which registration completes it, and a
// foreign "iss" is refused whichever provider the flow began at.
func TestCallback_SharedIssuerRegistrations(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		provider string
		// iss is the response's "iss"; empty is sent as present-but-empty
		// only when foreign is set.
		iss    func(p *testProvider) string
		assert func(t *testing.T, complete func() (oidc.CallbackResult, error), res oidc.CallbackResult, err error)
	}

	shared := func(p *testProvider) string { return p.Issuer() }
	foreign := func(*testProvider) string { return foreignIssuer }

	completes := func(t *testing.T, _ func() (oidc.CallbackResult, error), res oidc.CallbackResult, err error) {
		t.Helper()
		require.NoError(t, err)
		require.NotNil(t, res.Principal)
		assert.Equal(t, identity.UserID("user-1"), res.Principal.ID)
		assert.Equal(t, "/after", res.Next)
	}
	refused := func(t *testing.T, complete func() (oidc.CallbackResult, error), res oidc.CallbackResult, err error) {
		t.Helper()
		require.ErrorIs(t, err, oidc.ErrIssuerMismatch, "the response is accepted")
		assert.ErrorIs(t, err, oidc.ErrFlowUnspent)
		assert.NotContains(t, err.Error(), "evil.example", "the refusal never echoes the received iss")
		assert.Equal(t, oidc.CallbackResult{}, res)

		// The flow survived the refusal: the genuine response completes it.
		res, err = complete()
		completes(t, nil, res, err)
	}

	cases := []testCase{
		{name: "provider a, shared iss completes", provider: "a", iss: shared, assert: completes},
		{name: "provider b, shared iss completes", provider: "b", iss: shared, assert: completes},
		{name: "provider a, foreign iss is refused and the flow still completes", provider: "a", iss: foreign, assert: refused},
		{name: "provider b, foreign iss is refused and the flow still completes", provider: "b", iss: foreign, assert: refused},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := newTestProvider(t)
			reg, err := oidc.NewRegistry(p.Provider("a"), p.Provider("b"))
			require.NoError(t, err)

			clk := clockwork.NewFakeClockAt(issuerNow)
			m, err := oidc.NewRelyingParty(reg, stubBroker{},
				oidc.WithOutboundClient(p.Outbound(t)),
				oidc.WithClock(clk),
				oidc.WithLogger(testTextLogger(io.Discard)),
			)
			require.NoError(t, err)

			auth, err := m.Authorize(t.Context(), tc.provider, "/after")
			require.NoError(t, err)
			flow := authorizeFlow(t, m, auth.Handle)

			idTok := p.Sign(t, map[string]any{
				"iss": p.Issuer(), "aud": "client-" + tc.provider, "sub": "subject-1",
				"exp": issuerNow.Add(30 * time.Minute).Unix(), "iat": issuerNow.Unix(),
				"nonce": flow.Nonce,
			})
			p.SetTokenResponse(func(r *http.Request) (int, string) {
				if r.ParseForm() != nil || r.PostForm.Get("code") != "the-code" || r.PostForm.Get("code_verifier") != flow.Verifier {
					return http.StatusBadRequest, `{"error":"invalid_grant"}`
				}
				return http.StatusOK, `{"access_token":"at","id_token":"` + idTok + `"}`
			})

			callback := func(iss string) (oidc.CallbackResult, error) {
				return m.Callback(t.Context(), oidc.CallbackParams{
					Provider: tc.provider, Code: "the-code", State: flow.State, Handle: auth.Handle,
					Issuer: iss, IssuerPresent: true,
				})
			}
			res, err := callback(tc.iss(p))
			tc.assert(t, func() (oidc.CallbackResult, error) { return callback(p.Issuer()) }, res, err)
		})
	}
}
