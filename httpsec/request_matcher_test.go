package httpsec_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
)

// requestFor builds a Request for method and target.
func requestFor(method, target string) httpsec.Request {
	return httpsec.NewHTTPRequest(httptest.NewRequest(method, target, nil))
}

// requireConfigPanic requires build to panic with an error that wraps
// httpsec.ErrConfig and whose message contains wantInMsg.
func requireConfigPanic(t *testing.T, build func(), wantInMsg string) {
	t.Helper()

	var recovered any

	func() {
		defer func() { recovered = recover() }()

		build()
	}()

	require.NotNil(t, recovered, "building must panic, not defer the failure to match time")

	err, ok := recovered.(error)
	require.True(t, ok, "the panic value must be an error, got %T", recovered)
	require.ErrorIs(t, err, httpsec.ErrConfig)
	assert.Contains(t, err.Error(), wantInMsg)
}

func TestRequestMatcher_InAuthorizationRules(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		rules  []authorize.Rule[httpsec.Request]
		assert func(t *testing.T, chain *httpsec.Chain)
	}

	cases := []testCase{
		{
			name: "consumer predicate",
			rules: []authorize.Rule[httpsec.Request]{
				{
					Match:   httpsec.RequestMatcher(func(r httpsec.Request) bool { return r.Query("debug") != "" }),
					Require: authorize.DenyAll(),
				},
				{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
			},
			assert: func(t *testing.T, chain *httpsec.Chain) {
				denied := serveAs(t, chain, testPrincipal(), "/x?debug=1")
				require.ErrorIs(t, denied.err, authorize.ErrAccessDenied)
				assert.False(t, denied.handlerRan)

				permitted := serveAs(t, chain, testPrincipal(), "/x")
				require.NoError(t, permitted.err)
				assert.True(t, permitted.handlerRan)
			},
		},
		{
			name: "trailing permit",
			rules: []authorize.Rule[httpsec.Request]{
				{
					Match:   httpsec.RequestMatcher(func(r httpsec.Request) bool { return strings.HasPrefix(r.Path(), "/admin/") }),
					Require: authorize.DenyAll(),
				},
				{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
			},
			assert: func(t *testing.T, chain *httpsec.Chain) {
				s := serveAs(t, chain, testPrincipal(), "/home")
				require.NoError(t, s.err, "the trailing AnyRequest rule must catch what no earlier rule matched")
				assert.True(t, s.handlerRan)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			az := NewMockAuthorizer(gomock.NewController(t))
			chain, err := httpsec.New(httpsec.EnableAuthorization(az, tc.rules...))
			require.NoError(t, err)

			tc.assert(t, chain)
		})
	}
}

func TestRequestMatcher_Compose(t *testing.T) {
	t.Parallel()

	yes := httpsec.RequestMatcher(func(httpsec.Request) bool { return true })
	no := httpsec.RequestMatcher(func(httpsec.Request) bool { return false })

	var calls int

	recorder := httpsec.RequestMatcher(func(httpsec.Request) bool {
		calls++

		return true
	})

	isPost := httpsec.RequestMatcher(func(r httpsec.Request) bool { return r.Method() == http.MethodPost })
	isOrders := httpsec.RequestMatcher(func(r httpsec.Request) bool { return r.Path() == "/orders" })
	isPublic := httpsec.RequestMatcher(func(r httpsec.Request) bool { return strings.HasPrefix(r.Path(), "/public/") })

	type testCase struct {
		name   string
		build  func() httpsec.RequestMatcher
		req    httpsec.Request
		assert func(t *testing.T, got bool)
	}

	is := func(want bool) func(t *testing.T, got bool) {
		return func(t *testing.T, got bool) { assert.Equal(t, want, got) }
	}

	noCalls := func(want bool) func(t *testing.T, got bool) {
		return func(t *testing.T, got bool) {
			assert.Equal(t, want, got)
			assert.Zero(t, calls, "the right operand must not run")
		}
	}

	req := requestFor(http.MethodGet, "/")

	cases := []testCase{
		{name: "And yes yes", build: func() httpsec.RequestMatcher { return yes.And(yes) }, req: req, assert: is(true)},
		{name: "And yes no", build: func() httpsec.RequestMatcher { return yes.And(no) }, req: req, assert: is(false)},
		{name: "And no yes", build: func() httpsec.RequestMatcher { return no.And(yes) }, req: req, assert: is(false)},
		{name: "And no no", build: func() httpsec.RequestMatcher { return no.And(no) }, req: req, assert: is(false)},
		{name: "Or yes yes", build: func() httpsec.RequestMatcher { return yes.Or(yes) }, req: req, assert: is(true)},
		{name: "Or yes no", build: func() httpsec.RequestMatcher { return yes.Or(no) }, req: req, assert: is(true)},
		{name: "Or no yes", build: func() httpsec.RequestMatcher { return no.Or(yes) }, req: req, assert: is(true)},
		{name: "Or no no", build: func() httpsec.RequestMatcher { return no.Or(no) }, req: req, assert: is(false)},
		{name: "Not yes", build: func() httpsec.RequestMatcher { return yes.Not() }, req: req, assert: is(false)},
		{name: "Not no", build: func() httpsec.RequestMatcher { return no.Not() }, req: req, assert: is(true)},
		{name: "And skips the right operand after false", build: func() httpsec.RequestMatcher { return no.And(recorder) }, req: req, assert: noCalls(false)},
		{name: "Or skips the right operand after true", build: func() httpsec.RequestMatcher { return yes.Or(recorder) }, req: req, assert: noCalls(true)},
		{name: "And of method and path matches POST /orders", build: func() httpsec.RequestMatcher { return isPost.And(isOrders) }, req: requestFor(http.MethodPost, "/orders"), assert: is(true)},
		{name: "And of method and path refuses GET /orders", build: func() httpsec.RequestMatcher { return isPost.And(isOrders) }, req: requestFor(http.MethodGet, "/orders"), assert: is(false)},
		{name: "Not of a public prefix refuses /public/x", build: func() httpsec.RequestMatcher { return isPublic.Not() }, req: requestFor(http.MethodGet, "/public/x"), assert: is(false)},
		{name: "Not of a public prefix matches /private", build: func() httpsec.RequestMatcher { return isPublic.Not() }, req: requestFor(http.MethodGet, "/private"), assert: is(true)},
		{
			name: "composition captures the operand values",
			build: func() httpsec.RequestMatcher {
				operand := yes
				composed := operand.And(yes)
				operand = no

				_ = operand

				return composed
			},
			req:    req,
			assert: is(true),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls = 0

			tc.assert(t, tc.build()(tc.req))
		})
	}
}

func TestRequestMatcher_ComposeRefusesNil(t *testing.T) {
	t.Parallel()

	yes := httpsec.RequestMatcher(func(httpsec.Request) bool { return true })

	var nilM httpsec.RequestMatcher

	type testCase struct {
		name  string
		build func()
		want  string
	}

	cases := []testCase{
		{name: "And nil operand", build: func() { _ = yes.And(nil) }, want: "RequestMatcher.And"},
		{name: "Or nil operand", build: func() { _ = yes.Or(nil) }, want: "RequestMatcher.Or"},
		{name: "And nil receiver", build: func() { _ = nilM.And(yes) }, want: "RequestMatcher.And"},
		{name: "Or nil receiver", build: func() { _ = nilM.Or(yes) }, want: "RequestMatcher.Or"},
		{name: "Not nil receiver", build: func() { _ = nilM.Not() }, want: "RequestMatcher.Not"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			requireConfigPanic(t, tc.build, tc.want)
		})
	}

}
