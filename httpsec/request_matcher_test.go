package httpsec_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/sync/errgroup"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
)

// requestFor builds a Request for method and target.
func requestFor(method, target string) httpsec.Request {
	return httpsec.NewHTTPRequest(httptest.NewRequestWithContext(context.Background(), method, target, nil))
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
		{
			name: "built-in prefix matcher",
			rules: []authorize.Rule[httpsec.Request]{
				{Match: httpsec.RequestWithPathPrefix("/admin/"), Require: authorize.DenyAll()},
				{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
			},
			assert: func(t *testing.T, chain *httpsec.Chain) {
				denied := serveAs(t, chain, testPrincipal(), "/admin/users")
				require.ErrorIs(t, denied.err, authorize.ErrAccessDenied)
				assert.False(t, denied.handlerRan)

				permitted := serveAs(t, chain, testPrincipal(), "/administrator")
				require.NoError(t, permitted.err, "the prefix must select whole segments only")
				assert.True(t, permitted.handlerRan)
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

	builtinPostOrders := func() httpsec.RequestMatcher {
		return httpsec.RequestWithMethod(http.MethodPost).And(httpsec.RequestWithPath("/orders"))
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
		{name: "And of built-in method and path matches POST /orders", build: func() httpsec.RequestMatcher { return builtinPostOrders() }, req: requestFor(http.MethodPost, "/orders"), assert: is(true)},
		{name: "And of built-in method and path refuses GET /orders", build: func() httpsec.RequestMatcher { return builtinPostOrders() }, req: requestFor(http.MethodGet, "/orders"), assert: is(false)},
		{name: "Not of a built-in public prefix refuses /public/x", build: func() httpsec.RequestMatcher { return httpsec.RequestWithPathPrefix("/public/").Not() }, req: requestFor(http.MethodGet, "/public/x"), assert: is(false)},
		{name: "Not of a built-in public prefix matches /private", build: func() httpsec.RequestMatcher { return httpsec.RequestWithPathPrefix("/public/").Not() }, req: requestFor(http.MethodGet, "/private"), assert: is(true)},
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

func TestRequestWithMethod(t *testing.T) {
	t.Parallel()

	postOrPut := func() httpsec.RequestMatcher { return httpsec.RequestWithMethod(http.MethodPost, http.MethodPut) }

	// mutatedAfterBuild builds a POST matcher, then overwrites the caller's
	// slice, which must not reach the matcher.
	mutatedAfterBuild := func() httpsec.RequestMatcher {
		names := []string{http.MethodPost}
		m := httpsec.RequestWithMethod(names...)
		names[0] = http.MethodGet

		return m
	}

	runMatcherCases(t, []matcherCase{
		{name: "POST matches POST or PUT", build: postOrPut, req: requestFor(http.MethodPost, "/"), assert: matches(true)},
		{name: "PUT matches POST or PUT", build: postOrPut, req: requestFor(http.MethodPut, "/"), assert: matches(true)},
		{name: "lower-case post does not match POST", build: postOrPut, req: requestFor("post", "/"), assert: matches(false)},
		{name: "DELETE does not match POST or PUT", build: postOrPut, req: requestFor(http.MethodDelete, "/"), assert: matches(false)},
		{
			name:   "GET covers HEAD",
			build:  func() httpsec.RequestMatcher { return httpsec.RequestWithMethod(http.MethodGet) },
			req:    requestFor(http.MethodHead, "/"),
			assert: matches(true),
		},
		{
			name:   "HEAD does not cover GET",
			build:  func() httpsec.RequestMatcher { return httpsec.RequestWithMethod(http.MethodHead) },
			req:    requestFor(http.MethodGet, "/"),
			assert: matches(false),
		},
		{
			name: "consumer override for GET alone does not match HEAD",
			build: func() httpsec.RequestMatcher {
				return func(r httpsec.Request) bool { return r.Method() == http.MethodGet }
			},
			req:    requestFor(http.MethodHead, "/"),
			assert: matches(false),
		},
		{name: "mutating the caller's slice after building keeps POST", build: mutatedAfterBuild, req: requestFor(http.MethodPost, "/"), assert: matches(true)},
		{name: "mutating the caller's slice after building does not add GET", build: mutatedAfterBuild, req: requestFor(http.MethodGet, "/"), assert: matches(false)},
	})
}

func TestRequestWithMethod_RefusesInvalidNames(t *testing.T) {
	t.Parallel()

	build := func(methods ...string) func() { return func() { _ = httpsec.RequestWithMethod(methods...) } }

	runPanicCases(t, []panicCase{
		{name: "no names", build: build(), assert: refused("RequestWithMethod")},
		{name: "empty name", build: build(""), assert: refused("RequestWithMethod")},
		{name: "name with a space", build: build("GE T"), assert: refused(`"GE T"`)},
		{name: "valid name before an invalid one", build: build(http.MethodGet, "GE T"), assert: refused("RequestWithMethod")},
	})
}

// matcherCase is one row of a table that builds a matcher and judges one
// request with it.
type matcherCase struct {
	name   string
	build  func() httpsec.RequestMatcher
	req    httpsec.Request
	assert func(t *testing.T, got bool)
}

// matches returns an assert closure that requires the matcher's answer to be
// want.
func matches(want bool) func(t *testing.T, got bool) {
	return func(t *testing.T, got bool) { assert.Equal(t, want, got) }
}

// runMatcherCases runs each case as a parallel subtest.
func runMatcherCases(t *testing.T, cases []matcherCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.build()(tc.req))
		})
	}
}

// panicCase is one row of a table that requires building a matcher to panic
// with an ErrConfig error.
type panicCase struct {
	name   string
	build  func()
	assert func(t *testing.T, build func())
}

// refused returns an assert closure that requires build to panic with an
// ErrConfig error whose message contains wantInMsg.
func refused(wantInMsg string) func(t *testing.T, build func()) {
	return func(t *testing.T, build func()) { requireConfigPanic(t, build, wantInMsg) }
}

// runPanicCases runs each case as a parallel subtest.
func runPanicCases(t *testing.T, cases []panicCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.build)
		})
	}
}

func TestRequestWithPath(t *testing.T) {
	t.Parallel()

	path := func(p string) func() httpsec.RequestMatcher {
		return func() httpsec.RequestMatcher { return httpsec.RequestWithPath(p) }
	}

	runMatcherCases(t, []matcherCase{
		{name: "percent-encoding is decoded", build: path("/api/orders"), req: requestFor(http.MethodGet, "/api/ord%65rs"), assert: matches(true)},
		{name: "letter case is significant", build: path("/admin"), req: requestFor(http.MethodGet, "/ADMIN"), assert: matches(false)},
		{name: "exact path matches", build: path("/orders"), req: requestFor(http.MethodGet, "/orders"), assert: matches(true)},
		{name: "trailing slash is significant", build: path("/orders"), req: requestFor(http.MethodGet, "/orders/"), assert: matches(false)},
		{name: "a deeper path does not match", build: path("/orders"), req: requestFor(http.MethodGet, "/orders/1"), assert: matches(false)},
		{name: "root matches only root", build: path("/"), req: requestFor(http.MethodGet, "/x"), assert: matches(false)},
	})
}

func TestRequestWithPath_RefusesInvalidPaths(t *testing.T) {
	t.Parallel()

	build := func(p string) func() { return func() { _ = httpsec.RequestWithPath(p) } }

	runPanicCases(t, []panicCase{
		{name: "empty", build: build(""), assert: refused("RequestWithPath")},
		{name: "relative", build: build("api/orders"), assert: refused(`"api/orders"`)},
		{name: "dot-dot segment", build: build("/api/../admin"), assert: refused("RequestWithPath")},
		{name: "dot segment", build: build("/api/./admin"), assert: refused("RequestWithPath")},
		{name: "trailing dot-dot segment", build: build("/api/.."), assert: refused("RequestWithPath")},
		{name: "empty interior segment", build: build("/a//b"), assert: refused("RequestWithPath")},
	})
}

func TestRequestWithPathPrefix(t *testing.T) {
	t.Parallel()

	prefix := func(p string) func() httpsec.RequestMatcher {
		return func() httpsec.RequestMatcher { return httpsec.RequestWithPathPrefix(p) }
	}

	// The same paths and answers are asserted for "/api" and "/api/", which
	// is what proves a trailing slash on the prefix changes nothing.
	shared := []struct {
		path string
		want bool
	}{
		{path: "/api", want: true},
		{path: "/api/", want: true},
		{path: "/api/orders", want: true},
		{path: "/api/orders/1", want: true},
		{path: "/apix", want: false},
		{path: "/ap", want: false},
		{path: "/", want: false},
		{path: "/x/api", want: false},
	}

	var cases []matcherCase

	for _, p := range []string{"/api", "/api/"} {
		for _, s := range shared {
			cases = append(cases, matcherCase{
				name:   "prefix " + p + " on " + s.path,
				build:  prefix(p),
				req:    requestFor(http.MethodGet, s.path),
				assert: matches(s.want),
			})
		}
	}

	cases = append(cases,
		matcherCase{name: "root prefix matches root", build: prefix("/"), req: requestFor(http.MethodGet, "/"), assert: matches(true)},
		matcherCase{name: "root prefix matches a deep path", build: prefix("/"), req: requestFor(http.MethodGet, "/anything/deep"), assert: matches(true)},
		matcherCase{name: "prefix reads the decoded path", build: prefix("/admin"), req: requestFor(http.MethodGet, "/ad%6Din/users"), assert: matches(true)},
		matcherCase{name: "prefix is case-sensitive", build: prefix("/admin"), req: requestFor(http.MethodGet, "/ADMIN/users"), assert: matches(false)},
	)

	runMatcherCases(t, cases)
}

func TestRequestWithPathPrefix_RefusesInvalidPrefixes(t *testing.T) {
	t.Parallel()

	build := func(p string) func() { return func() { _ = httpsec.RequestWithPathPrefix(p) } }

	runPanicCases(t, []panicCase{
		{name: "empty", build: build(""), assert: refused("RequestWithPathPrefix")},
		{name: "relative", build: build("api"), assert: refused(`"api"`)},
		{name: "dot-dot segment", build: build("/api/../admin"), assert: refused("RequestWithPathPrefix")},
		{name: "prefix ending in two slashes", build: build("/api//"), assert: refused("RequestWithPathPrefix")},
		{name: "two slashes alone", build: build("//"), assert: refused("RequestWithPathPrefix")},
		{name: "empty interior segment", build: build("/a//b"), assert: refused("RequestWithPathPrefix")},
	})
}

func TestRequestWithPathPattern(t *testing.T) {
	t.Parallel()

	pattern := func(p string) func() httpsec.RequestMatcher {
		return func() httpsec.RequestMatcher { return httpsec.RequestWithPathPattern(p) }
	}

	get := func(path string) httpsec.Request { return requestFor(http.MethodGet, path) }

	runMatcherCases(t, []matcherCase{
		{name: "star matches one segment", build: pattern("/users/*/orders"), req: get("/users/42/orders"), assert: matches(true)},
		{name: "star does not match two segments", build: pattern("/users/*/orders"), req: get("/users/42/7/orders"), assert: matches(false)},
		{name: "star does not match an empty segment", build: pattern("/users/*/orders"), req: get("/users//orders"), assert: matches(false)},
		{name: "star does not match zero segments", build: pattern("/users/*/orders"), req: get("/users/orders"), assert: matches(false)},
		{name: "trailing double star matches zero segments", build: pattern("/api/**"), req: get("/api"), assert: matches(true)},
		{name: "trailing double star matches one segment", build: pattern("/api/**"), req: get("/api/a"), assert: matches(true)},
		{name: "trailing double star matches a trailing slash", build: pattern("/api/**"), req: get("/api/a/b/"), assert: matches(true)},
		{name: "trailing double star keeps whole segments", build: pattern("/api/**"), req: get("/apix"), assert: matches(false)},
		{name: "inner double star matches zero segments", build: pattern("/a/**/z"), req: get("/a/z"), assert: matches(true)},
		{name: "inner double star matches one segment", build: pattern("/a/**/z"), req: get("/a/b/z"), assert: matches(true)},
		{name: "inner double star matches many segments", build: pattern("/a/**/z"), req: get("/a/b/c/z"), assert: matches(true)},
		{name: "inner double star needs the closing literal", build: pattern("/a/**/z"), req: get("/a/b"), assert: matches(false)},
		{name: "inner double star needs the closing literal last", build: pattern("/a/**/z"), req: get("/a/z/b"), assert: matches(false)},
		{name: "double stars around a literal backtrack", build: pattern("/**/b/**/c"), req: get("/x/b/y/b/z/c"), assert: matches(true)},
		{name: "consecutive double stars act as one", build: pattern("/a/**/**/z"), req: get("/a/z"), assert: matches(true)},
		{name: "trailing empty segment matches a trailing slash", build: pattern("/api/"), req: get("/api/"), assert: matches(true)},
		{name: "trailing empty segment needs the trailing slash", build: pattern("/api/"), req: get("/api"), assert: matches(false)},
		{name: "trailing empty segment matches nothing deeper", build: pattern("/api/"), req: get("/api/a"), assert: matches(false)},
		{name: "root pattern matches root", build: pattern("/"), req: get("/"), assert: matches(true)},
		{name: "root pattern matches nothing else", build: pattern("/"), req: get("/a"), assert: matches(false)},
		{name: "literal is case-sensitive", build: pattern("/admin/**"), req: get("/ADMIN/users"), assert: matches(false)},
		{name: "pattern reads the decoded path", build: pattern("/admin/*"), req: get("/ad%6Din/users"), assert: matches(true)},
	})
}

func TestRequestWithPathPattern_RefusesInvalidPatterns(t *testing.T) {
	t.Parallel()

	build := func(p string) func() { return func() { _ = httpsec.RequestWithPathPattern(p) } }

	runPanicCases(t, []panicCase{
		{name: "partial-segment star", build: build("/files/*.pdf"), assert: refused(`"/files/*.pdf"`)},
		{name: "triple star", build: build("/a/***"), assert: refused("RequestWithPathPattern")},
		{name: "star inside a literal", build: build("/a*b"), assert: refused("RequestWithPathPattern")},
		{name: "empty interior segment", build: build("/a//b"), assert: refused("RequestWithPathPattern")},
		{name: "dot-dot segment", build: build("/a/../b"), assert: refused("RequestWithPathPattern")},
		{name: "relative", build: build("a/*"), assert: refused("RequestWithPathPattern")},
		{name: "empty", build: build(""), assert: refused("RequestWithPathPattern")},
	})
}

// TestRequestWithPathPattern_Bounded pins that matching does not backtrack
// exponentially: a pattern of many double stars against a path of thousands
// of segments answers well inside the deadline.
func TestRequestWithPathPattern_Bounded(t *testing.T) {
	t.Parallel()

	long := "/" + strings.Repeat("a/", 4096)

	type testCase struct {
		name    string
		pattern string
		path    string
		assert  func(t *testing.T, got bool)
	}

	cases := []testCase{
		{name: "ten double stars refuse", pattern: strings.Repeat("/**", 10) + "/x", path: long, assert: matches(false)},
		{name: "ten double stars accept", pattern: strings.Repeat("/**", 10) + "/x", path: long + "x", assert: matches(true)},
		{name: "ten interleaved double stars refuse", pattern: strings.Repeat("/**/a", 10) + "/x", path: long, assert: matches(false)},
		{name: "ten interleaved double stars accept", pattern: strings.Repeat("/**/a", 10) + "/x", path: long + "x", assert: matches(true)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			m := httpsec.RequestWithPathPattern(tc.pattern)
			req := requestFor(http.MethodGet, tc.path)

			done := make(chan bool, 1)

			go func() { done <- m(req) }()

			select {
			case got := <-done:
				tc.assert(t, got)
			case <-time.After(5 * time.Second):
				t.Fatal("matching did not finish within 5s: the walk is not bounded")
			case <-t.Context().Done():
				t.Fatal("matching outlived the test")
			}
		})
	}
}

// TestRequestWithPathPattern_NoAlloc pins that matching a request allocates
// nothing: the walk reads the path in place without splitting it. It is not
// parallel, because testing.AllocsPerRun refuses to run in a parallel test.
func TestRequestWithPathPattern_NoAlloc(t *testing.T) {
	type testCase struct {
		name    string
		pattern string
		path    string
		assert  func(t *testing.T, got bool, allocs float64)
	}

	noAlloc := func(want bool) func(t *testing.T, got bool, allocs float64) {
		return func(t *testing.T, got bool, allocs float64) {
			assert.Equal(t, want, got)
			assert.Zero(t, allocs, "matching must not allocate")
		}
	}

	cases := []testCase{
		{name: "single star", pattern: "/users/*/orders", path: "/users/42/orders", assert: noAlloc(true)},
		{name: "double star with backtracking", pattern: "/**/b/**/c", path: "/x/b/y/b/z/c", assert: noAlloc(true)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := httpsec.RequestWithPathPattern(tc.pattern)
			req := requestFor(http.MethodGet, tc.path)

			var got bool

			allocs := testing.AllocsPerRun(100, func() { got = m(req) })
			tc.assert(t, got, allocs)
		})
	}
}

// requestWithHost is a GET request whose Host is host.
func requestWithHost(host string) httpsec.Request {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req.Host = host

	return httpsec.NewHTTPRequest(req)
}

func TestRequestWithHost(t *testing.T) {
	t.Parallel()

	host := func(h string) func() httpsec.RequestMatcher {
		return func() httpsec.RequestMatcher { return httpsec.RequestWithHost(h) }
	}

	runMatcherCases(t, []matcherCase{
		{name: "case-insensitive and port ignored", build: host("Example.COM"), req: requestWithHost("example.com:8443"), assert: matches(true)},
		// The chain's entry (Middleware) removes every trailing dot before
		// any rule runs; the matcher strips none of its own, so a dot an
		// adapter left on the request (fiber) is judged as the router sees it.
		{name: "a trailing dot left on the request does not match", build: host("Example.COM"), req: requestWithHost("Example.com.:443"), assert: matches(false)},
		{name: "two trailing dots on the request do not match", build: host("example.com"), req: requestWithHost("example.com.."), assert: matches(false)},
		{name: "trailing dot on the argument ignored", build: host("example.com."), req: requestWithHost("example.com"), assert: matches(true)},
		{name: "a subdomain does not match", build: host("Example.COM"), req: requestWithHost("api.example.com"), assert: matches(false)},
		{name: "a longer host does not match", build: host("example.com"), req: requestWithHost("example.com.evil.test"), assert: matches(false)},
		{name: "port in the argument is required", build: host("example.com:8443"), req: requestWithHost("example.com"), assert: matches(false)},
		{name: "port in the argument must be equal", build: host("example.com:8443"), req: requestWithHost("example.com:443"), assert: matches(false)},
		{name: "port in the argument matches the same port", build: host("example.com:8443"), req: requestWithHost("EXAMPLE.com:8443"), assert: matches(true)},
		{name: "bracketed IPv6 matches with a port", build: host("[::1]"), req: requestWithHost("[::1]:8080"), assert: matches(true)},
		{name: "bracketed IPv6 matches without a port", build: host("[::1]"), req: requestWithHost("[::1]"), assert: matches(true)},
		{name: "IPv6 with a port matches that port", build: host("[::1]:8080"), req: requestWithHost("[::1]:8080"), assert: matches(true)},
		{name: "IPv6 with a port refuses another port", build: host("[::1]:8080"), req: requestWithHost("[::1]:9090"), assert: matches(false)},
		{name: "IPv6 with a port refuses no port", build: host("[::1]:8080"), req: requestWithHost("[::1]"), assert: matches(false)},
		{name: "IPv6 refuses another address", build: host("[::1]"), req: requestWithHost("[::2]:8080"), assert: matches(false)},
		{name: "an empty request host matches nothing", build: host("example.com"), req: requestWithHost(""), assert: matches(false)},
		{name: "a malformed request host matches nothing", build: host("example.com"), req: requestWithHost("[example.com"), assert: matches(false)},
	})
}

// TestRequestWithHost_FoldsOnlyASCIILetters pins that a host rule folds the
// case of ASCII letters only. Unicode simple folding equates U+212A (the Kelvin
// sign) with "k" and U+017F (long s) with "s", so a request for a host no DNS
// name or router equates with the rule's would otherwise be selected by it.
func TestRequestWithHost_FoldsOnlyASCIILetters(t *testing.T) {
	t.Parallel()

	host := func(h string) func() httpsec.RequestMatcher {
		return func() httpsec.RequestMatcher { return httpsec.RequestWithHost(h) }
	}

	runMatcherCases(t, []matcherCase{
		{name: "mixed-case ASCII matches", build: host("docs.example"), req: requestWithHost("DOCS.Example"), assert: matches(true)},
		{name: "mixed-case ASCII with a port matches", build: host("docs.example:8443"), req: requestWithHost("Docs.EXAMPLE:8443"), assert: matches(true)},
		{name: "long s is not s", build: host("docs.example"), req: requestWithHost("doc\u017f.example"), assert: matches(false)},
		{name: "long s with a port is not s", build: host("docs.example"), req: requestWithHost("doc\u017f.example:443"), assert: matches(false)},
		{name: "Kelvin sign is not k", build: host("key.example"), req: requestWithHost("\u212aey.example"), assert: matches(false)},
		{name: "Kelvin sign is not K", build: host("KEY.example"), req: requestWithHost("\u212aEY.example"), assert: matches(false)},
		{name: "another non-ASCII letter matches nothing", build: host("docs.example"), req: requestWithHost("d\u00f6cs.example"), assert: matches(false)},
		{name: "a stray non-ASCII byte matches nothing", build: host("docs.example"), req: requestWithHost("docs.example\xff"), assert: matches(false)},
		{name: "an empty host matches nothing", build: host("docs.example"), req: requestWithHost(""), assert: matches(false)},
		{name: "trailing dot left on a request that was not normalised", build: host("example.com"), req: requestWithHost("example.com."), assert: matches(false)},
	})
}

func TestRequestWithHost_RefusesInvalidHosts(t *testing.T) {
	t.Parallel()

	build := func(h string) func() { return func() { _ = httpsec.RequestWithHost(h) } }

	runPanicCases(t, []panicCase{
		{name: "empty", build: build(""), assert: refused("RequestWithHost")},
		{name: "URL", build: build("https://example.com/"), assert: refused("RequestWithHost")},
		{name: "path", build: build("example.com/x"), assert: refused("RequestWithHost")},
		{name: "userinfo", build: build("user@example.com"), assert: refused("RequestWithHost")},
		{name: "whitespace", build: build("exa mple.com"), assert: refused("RequestWithHost")},
		{name: "control character", build: build("example.com\r\n"), assert: refused("RequestWithHost")},
		{name: "only a dot", build: build("."), assert: refused("RequestWithHost")},
		{name: "port without host", build: build(":8443"), assert: refused("RequestWithHost")},
		{name: "empty port", build: build("example.com:"), assert: refused("RequestWithHost")},
		{name: "non-numeric port", build: build("example.com:http"), assert: refused("RequestWithHost")},
		{name: "unbracketed IPv6", build: build("::1"), assert: refused("RequestWithHost")},
		{name: "unclosed bracket", build: build("[::1"), assert: refused("RequestWithHost")},
		{name: "port with a leading zero", build: build("example.com:0443"), assert: refused("RequestWithHost")},
		{name: "non-ASCII host", build: build("bücher.de"), assert: refused("punycode")},
		{name: "several trailing dots", build: build("docs.example.."), assert: refused("trailing dot")},
		{name: "several trailing dots before a port", build: build("docs.example..:8443"), assert: refused("trailing dot")},
		// Dots after a closing bracket are not a trailing dot of a name: the host is
		// refused earlier, as not a host, so the trailing-dot check is never reached.
		{name: "dots after a bracketed host are not a host", build: build("[::1].."), assert: refused("not a host with an optional numeric port")},
	})
}

// requestWithHeader is a GET request carrying the header lines of name.
func requestWithHeader(name string, lines ...string) httpsec.Request {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	for _, l := range lines {
		req.Header.Add(name, l)
	}

	return httpsec.NewHTTPRequest(req)
}

func TestRequestWithHeader(t *testing.T) {
	t.Parallel()

	header := func(name, value string) func() httpsec.RequestMatcher {
		return func() httpsec.RequestMatcher { return httpsec.RequestWithHeader(name, value) }
	}

	emptyLine := httpsec.NewHTTPRequest(func() *http.Request {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.Header["X-Empty"] = []string{""}

		return req
	}())

	runMatcherCases(t, []matcherCase{
		{name: "any line matches", build: header("X-Tenant", "blue"), req: requestWithHeader("x-tenant", "red", "blue"), assert: matches(true)},
		{name: "value is case-sensitive", build: header("X-Tenant", "blue"), req: requestWithHeader("X-Tenant", "Blue"), assert: matches(false)},
		{name: "name is case-insensitive", build: header("x-TENANT", "blue"), req: requestWithHeader("X-Tenant", "blue"), assert: matches(true)},
		{name: "a comma list is not split", build: header("Accept", "a"), req: requestWithHeader("Accept", "a, b"), assert: matches(false)},
		{name: "a comma list matches as a whole", build: header("Accept", "a, b"), req: requestWithHeader("Accept", "a, b"), assert: matches(true)},
		{name: "a value is not a substring match", build: header("X-Tenant", "blue"), req: requestWithHeader("X-Tenant", "blue "), assert: matches(false)},
		{name: "an empty value matches a header sent empty", build: header("X-Empty", ""), req: emptyLine, assert: matches(true)},
		{name: "an empty value does not match an absent header", build: header("X-Empty", ""), req: requestFor(http.MethodGet, "/"), assert: matches(false)},
		{name: "an absent header matches no value", build: header("X-Tenant", "blue"), req: requestFor(http.MethodGet, "/"), assert: matches(false)},
	})
}

func TestRequestWithHeader_RefusesInvalidArguments(t *testing.T) {
	t.Parallel()

	build := func(name, value string) func() {
		return func() { _ = httpsec.RequestWithHeader(name, value) }
	}

	runPanicCases(t, []panicCase{
		{name: "name with a space", build: build("X Tenant", "blue"), assert: refused("RequestWithHeader")},
		{name: "empty name", build: build("", "blue"), assert: refused("RequestWithHeader")},
		{name: "value with CRLF", build: build("X-Tenant", "a\r\nSet-Cookie: x"), assert: refused("RequestWithHeader")},
		{name: "value with LF", build: build("X-Tenant", "a\nb"), assert: refused("RequestWithHeader")},
		{name: "value with NUL", build: build("X-Tenant", "a\x00b"), assert: refused("RequestWithHeader")},
		{name: "Host header", build: build("Host", "example.com"), assert: refused("RequestWithHost")},
		{name: "Host header in other case", build: build("hOsT", "example.com"), assert: refused("RequestWithHost")},
		{name: "Transfer-Encoding header", build: build("Transfer-Encoding", "chunked"), assert: refused("RequestWithHeader")},
		{name: "Transfer-Encoding in other case", build: build("transfer-encoding", "chunked"), assert: refused("RequestWithHeader")},
		{name: "value with leading space", build: build("X-Tenant", " blue"), assert: refused("RequestWithHeader")},
		{name: "value with trailing space", build: build("X-Tenant", "blue "), assert: refused("RequestWithHeader")},
		{name: "value with leading tab", build: build("X-Tenant", "\tblue"), assert: refused("RequestWithHeader")},
		{name: "value with trailing tab", build: build("X-Tenant", "blue\t"), assert: refused("RequestWithHeader")},
	})
}

// authorizedBy runs a GET for target through a chain with opts whose only
// rules are "refuse what SecureRequest does not match, permit the rest", from
// peer, optionally with a forwarded scheme. It returns the chain's error.
func authorizedBy(t *testing.T, peer, forwardedProto string, opts ...httpsec.Option) error {
	t.Helper()

	rules := []authorize.Rule[httpsec.Request]{
		{Match: httpsec.SecureRequest().Not(), Require: authorize.DenyAll()},
		{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
	}

	az := NewMockAuthorizer(gomock.NewController(t))

	chain, err := httpsec.New(append(opts, httpsec.EnableAuthorization(az, rules...))...)
	require.NoError(t, err)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.RemoteAddr = peer

	if forwardedProto != "" {
		req.Header.Set("X-Forwarded-Proto", forwardedProto)
	}

	run := chain.Assemble(func(*httpsec.Exchange) error { return nil }) //nolint:contextcheck // the exchange carries the request context
	ex := httpsec.NewExchange(req.Context(), httpsec.NewHTTPRequest(req), httpsec.NewHTTPResponseWriter(httptest.NewRecorder()))

	return run(ex)
}

func TestSecureRequest(t *testing.T) {
	t.Parallel()

	loopback := httpsec.EnableTrustedProxies(httpsec.TrustedProxies{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Headers:  httpsec.XForwarded(httpsec.ForwardedProto),
	})

	type testCase struct {
		name   string
		peer   string
		proto  string
		opts   []httpsec.Option
		assert func(t *testing.T, err error)
	}

	permitted := func(t *testing.T, err error) { require.NoError(t, err) }
	refusedAccess := func(t *testing.T, err error) { require.ErrorIs(t, err, authorize.ErrAccessDenied) }

	cases := []testCase{
		{name: "plain HTTP from an untrusted peer does not match", peer: "198.51.100.7:51000", assert: refusedAccess},
		{name: "a forwarded https from an untrusted peer is ignored", peer: "198.51.100.7:51000", proto: "https", opts: []httpsec.Option{loopback}, assert: refusedAccess},
		{name: "a trusted proxy forwarding https matches", peer: "127.0.0.1:51000", proto: "https", opts: []httpsec.Option{loopback}, assert: permitted},
		{name: "a trusted proxy forwarding http does not match", peer: "127.0.0.1:51000", proto: "http", opts: []httpsec.Option{loopback}, assert: refusedAccess},
		{name: "a declared HTTPS deployment matches a plain request", peer: "198.51.100.7:51000", opts: []httpsec.Option{httpsec.WithHTTPSDeployment()}, assert: permitted},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, authorizedBy(t, tc.peer, tc.proto, tc.opts...))
		})
	}
}

// builtinMatchers is one of each built-in, each with a request it accepts or
// refuses, for the tests that every built-in is pure.
func builtinMatchers() map[string]httpsec.RequestMatcher {
	return map[string]httpsec.RequestMatcher{
		"method":  httpsec.RequestWithMethod(http.MethodPost),
		"path":    httpsec.RequestWithPath("/orders"),
		"prefix":  httpsec.RequestWithPathPrefix("/api"),
		"pattern": httpsec.RequestWithPathPattern("/users/*/orders"),
		"host":    httpsec.RequestWithHost("example.com"),
		"header":  httpsec.RequestWithHeader("X-Tenant", "blue"),
		"secure":  httpsec.SecureRequest(),
		"any":     httpsec.AnyRequest(),
	}
}

// failOnRead is a body that fails the test when it is read.
type failOnRead struct{ t *testing.T }

func (f failOnRead) Read([]byte) (int, error) {
	f.t.Error("a built-in matcher read the request body")

	return 0, io.EOF
}

func TestRequestMatcher_ReadsNoBody(t *testing.T) {
	t.Parallel()

	for name, m := range builtinMatchers() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/orders", failOnRead{t: t})
			req.Host = "example.com"
			req.Header.Set("X-Tenant", "blue")

			_ = m(httpsec.NewHTTPRequest(req))
		})
	}

	t.Run("a composition of every built-in", func(t *testing.T) {
		t.Parallel()

		var composed httpsec.RequestMatcher

		for _, m := range builtinMatchers() {
			if composed == nil {
				composed = m

				continue
			}

			composed = composed.Or(m).And(httpsec.AnyRequest())
		}

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/orders", failOnRead{t: t})
		_ = composed(httpsec.NewHTTPRequest(req))
	})
}

func TestRequestMatcher_Concurrent(t *testing.T) {
	t.Parallel()

	composed := httpsec.RequestWithMethod(http.MethodPost).And(httpsec.RequestWithPath("/orders")).
		Or(httpsec.RequestWithPathPrefix("/api").And(httpsec.RequestWithHeader("X-Tenant", "blue"))).
		Or(httpsec.RequestWithPathPattern("/users/*/orders").And(httpsec.RequestWithHost("example.com"))).
		Or(httpsec.SecureRequest().And(httpsec.RequestWithMethod(http.MethodDelete)))

	// A Request wrapper is not safe for concurrent use, so each judgment
	// builds its own from the same description.
	type shape struct {
		method, target, host, tenant string
		tls                          bool
	}

	shapes := []shape{
		{method: http.MethodPost, target: "/orders"},
		{method: http.MethodGet, target: "/orders"},
		{method: http.MethodGet, target: "/api/x", tenant: "blue"},
		{method: http.MethodGet, target: "/api/x", tenant: "red"},
		{method: http.MethodGet, target: "/api/x"},
		{method: http.MethodGet, target: "/users/7/orders", host: "Example.com:8443"},
		{method: http.MethodGet, target: "/users/7/orders", host: "other.test"},
		{method: http.MethodGet, target: "/users/7/8/orders", host: "example.com"},
		{method: http.MethodDelete, target: "/anything", tls: true},
		{method: http.MethodDelete, target: "/anything"},
		{method: http.MethodPost, target: "/orders/1"},
		{method: http.MethodGet, target: "/apix", tenant: "blue"},
		{method: http.MethodPost, target: "/api", tenant: "blue", tls: true},
		{method: http.MethodPut, target: "/"},
		{method: http.MethodGet, target: "/users//orders", host: "example.com"},
		{method: http.MethodHead, target: "/api/", tenant: "blue", host: "example.com."},
	}

	build := func(s shape) httpsec.Request {
		target := s.target
		if s.tls {
			target = "https://example.com" + target
		}

		req := httptest.NewRequestWithContext(t.Context(), s.method, target, nil)
		if s.host != "" {
			req.Host = s.host
		}

		if s.tenant != "" {
			req.Header.Set("X-Tenant", s.tenant)
		}

		return httpsec.NewHTTPRequest(req)
	}

	want := make([]bool, len(shapes))
	for i, s := range shapes {
		want[i] = composed(build(s))
	}

	require.Contains(t, want, true)
	require.Contains(t, want, false)

	var mismatches atomic.Int64

	var g errgroup.Group

	for range 64 {
		g.Go(func() error {
			for i, s := range shapes {
				if composed(build(s)) != want[i] {
					mismatches.Add(1)
				}
			}

			return nil
		})
	}

	require.NoError(t, g.Wait())
	assert.Zero(t, mismatches.Load(), "a concurrent answer differed from the sequential one")
}
