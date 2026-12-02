package httpsec_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/kartaladev/scrty/httpsec"
)

// foldingRequest is a Request whose router declares the folding in caseFold
// and trailingSlash, standing in for an adapter such as fibersec's.
type foldingRequest struct {
	httpsec.Request

	caseFold, trailingSlash, decodedPath bool
}

func (r foldingRequest) FoldsRoutes() httpsec.RouteFold {
	return httpsec.RouteFold{Case: r.caseFold, TrailingSlash: r.trailingSlash, DecodedPath: r.decodedPath}
}

// caseFolded is a GET request for target whose router folds ASCII case only.
func caseFolded(target string) httpsec.Request {
	return foldingRequest{Request: requestFor(http.MethodGet, target), caseFold: true}
}

// decodedSlashFolded is a GET request for target whose router folds trailing
// slashes on the decoded path, as fiber does under UnescapePath.
func decodedSlashFolded(target string) httpsec.Request {
	return foldingRequest{Request: requestFor(http.MethodGet, target), trailingSlash: true, decodedPath: true}
}

// slashFolded is a GET request for target whose router folds trailing slashes
// only.
func slashFolded(target string) httpsec.Request {
	return foldingRequest{Request: requestFor(http.MethodGet, target), trailingSlash: true}
}

func exactPath(p string) func() httpsec.RequestMatcher {
	return func() httpsec.RequestMatcher { return httpsec.RequestWithPath(p) }
}

func pathPrefix(p string) func() httpsec.RequestMatcher {
	return func() httpsec.RequestMatcher { return httpsec.RequestWithPathPrefix(p) }
}

func pathPattern(p string) func() httpsec.RequestMatcher {
	return func() httpsec.RequestMatcher { return httpsec.RequestWithPathPattern(p) }
}

func TestPathMatchers_FollowDeclaredCaseFold(t *testing.T) {
	t.Parallel()

	runMatcherCases(t, []matcherCase{
		{name: "prefix covers a capitalised path", build: pathPrefix("/admin"), req: caseFolded("/ADMIN/users"), assert: matches(true)},
		{name: "prefix covers the capitalised prefix itself", build: pathPrefix("/admin"), req: caseFolded("/Admin"), assert: matches(true)},
		{name: "prefix still keeps whole segments", build: pathPrefix("/admin"), req: caseFolded("/ADMINX"), assert: matches(false)},
		{name: "exact argument written in capitals", build: exactPath("/Admin"), req: caseFolded("/admin"), assert: matches(true)},
		{name: "exact still refuses another path", build: exactPath("/admin"), req: caseFolded("/ADMINS"), assert: matches(false)},
		{name: "exact keeps a trailing slash significant", build: exactPath("/admin"), req: caseFolded("/ADMIN/"), assert: matches(false)},
		{name: "pattern literals fold around a star", build: pathPattern("/api/*/orders"), req: caseFolded("/API/v1/ORDERS"), assert: matches(true)},
		{name: "pattern star still needs one segment", build: pathPattern("/api/*/orders"), req: caseFolded("/API/ORDERS"), assert: matches(false)},
		{name: "capitalised pattern before a double star", build: pathPattern("/API/**"), req: caseFolded("/api/x/Y"), assert: matches(true)},
		{name: "percent-encoded capital is decoded then folded", build: pathPrefix("/admin"), req: caseFolded("/%41DMIN"), assert: matches(true)},
		{name: "not of a folded prefix refuses the capitalised path", build: func() httpsec.RequestMatcher { return httpsec.RequestWithPathPrefix("/admin").Not() }, req: caseFolded("/ADMIN"), assert: matches(false)},
		{name: "kelvin sign is not k", build: exactPath("/key"), req: caseFolded("/Key"), assert: matches(false)},
		{name: "kelvin sign is not k under a prefix", build: pathPrefix("/key"), req: caseFolded("/Key/x"), assert: matches(false)},
		{name: "kelvin sign is not k in a pattern", build: pathPattern("/key/*"), req: caseFolded("/Key/x"), assert: matches(false)},
		{name: "non-ASCII letters compare exactly", build: exactPath("/ä"), req: caseFolded("/Ä"), assert: matches(false)},
		{name: "non-ASCII letters compare exactly in a pattern", build: pathPattern("/ä/**"), req: caseFolded("/Ä/x"), assert: matches(false)},
		{name: "prefix covers a capitalised path with a trailing slash", build: pathPrefix("/admin"), req: caseFolded("/ADMIN/"), assert: matches(true)},
		{name: "prefix does not cover a capitalised longer name", build: pathPrefix("/admin"), req: caseFolded("/ADMINISTRATOR"), assert: matches(false)},
		{name: "pattern with both folds declared", build: pathPattern("/api/*/orders"), req: foldingRequest{Request: requestFor(http.MethodGet, "/API/v1/ORDERS/"), caseFold: true, trailingSlash: true}, assert: matches(true)},
		{name: "case fold alone keeps a trailing slash significant in a pattern", build: pathPattern("/admin"), req: caseFolded("/ADMIN/"), assert: matches(false)},
	})
}

func TestPathMatchers_FollowDeclaredTrailingSlashFold(t *testing.T) {
	t.Parallel()

	runMatcherCases(t, []matcherCase{
		{name: "exact ignores a trailing slash", build: exactPath("/admin/users"), req: slashFolded("/admin/users/"), assert: matches(true)},
		{name: "exact ignores every trailing slash", build: exactPath("/admin/users"), req: slashFolded("/admin/users//"), assert: matches(true)},
		{name: "exact argument with a trailing slash matches the bare path", build: exactPath("/admin/"), req: slashFolded("/admin"), assert: matches(true)},
		{name: "exact slash fold alone keeps case significant", build: exactPath("/admin"), req: slashFolded("/ADMIN/"), assert: matches(false)},
		{name: "exact root matches root", build: exactPath("/"), req: slashFolded("/"), assert: matches(true)},
		{name: "exact root does not match another path", build: exactPath("/"), req: slashFolded("/a/"), assert: matches(false)},
		{name: "exact non-root does not match root", build: exactPath("/admin"), req: slashFolded("/"), assert: matches(false)},
		{name: "pattern ignores a trailing slash", build: pathPattern("/admin"), req: slashFolded("/admin/"), assert: matches(true)},
		{name: "pattern star ignores a trailing slash", build: pathPattern("/admin/*"), req: slashFolded("/admin/users/"), assert: matches(true)},
		{name: "pattern argument with a trailing slash matches the bare path", build: pathPattern("/api/"), req: slashFolded("/api"), assert: matches(true)},
		{name: "pattern root matches root", build: pathPattern("/"), req: slashFolded("/"), assert: matches(true)},
		{name: "prefix is unchanged by slash fold", build: pathPrefix("/admin"), req: slashFolded("/admin//"), assert: matches(true)},
		{name: "both folds together", build: exactPath("/admin/users"), req: foldingRequest{Request: requestFor(http.MethodGet, "/ADMIN/Users/"), caseFold: true, trailingSlash: true}, assert: matches(true)},
		{name: "no fold declared keeps the trailing slash significant", build: exactPath("/admin"), req: requestFor(http.MethodGet, "/admin/"), assert: matches(false)},
		// Only slashes written literally are folded: fiber trims the raw path,
		// so an encoded slash stays part of the last segment and routes there.
		{name: "exact folds a literal trailing slash", build: exactPath("/public"), req: slashFolded("/public/"), assert: matches(true)},
		{name: "exact does not fold an encoded trailing slash", build: exactPath("/public"), req: slashFolded("/public%2F"), assert: matches(false)},
		{name: "exact does not fold a lower-case encoded trailing slash", build: exactPath("/public"), req: slashFolded("/public%2f"), assert: matches(false)},
		{name: "exact folds only the literal slash after an encoded one", build: exactPath("/public"), req: slashFolded("/public%2F/"), assert: matches(false)},
		{name: "exact folds nothing behind a trailing encoded slash", build: exactPath("/public"), req: slashFolded("/public/%2F"), assert: matches(false)},
		{name: "exact argument with a trailing slash does not match an encoded one", build: exactPath("/public/"), req: slashFolded("/public%2F"), assert: matches(false)},
		{name: "exact root does not match an encoded slash", build: exactPath("/"), req: slashFolded("/%2F"), assert: matches(false)},
		{name: "exact with both folds does not fold an encoded trailing slash", build: exactPath("/public"), req: foldingRequest{Request: requestFor(http.MethodGet, "/PUBLIC%2F"), caseFold: true, trailingSlash: true}, assert: matches(false)},
		{name: "pattern folds a literal trailing slash", build: pathPattern("/public"), req: slashFolded("/public/"), assert: matches(true)},
		{name: "pattern does not fold an encoded trailing slash", build: pathPattern("/public"), req: slashFolded("/public%2F"), assert: matches(false)},
		{name: "pattern folds only the literal slash after an encoded one", build: pathPattern("/public"), req: slashFolded("/public%2F/"), assert: matches(false)},
		// An encoded trailing slash belongs to the last segment, which a
		// trailing "*" matches whole: fiber routes "/files/a%2F" to
		// "/files/:name" with the name "a%2F".
		{name: "pattern star last folds an encoded trailing slash", build: pathPattern("/files/*"), req: slashFolded("/files/a%2F"), assert: matches(true)},
		{name: "pattern star last folds an encoded trailing slash under admin", build: pathPattern("/admin/*"), req: slashFolded("/admin/x%2F"), assert: matches(true)},
		{name: "pattern star last folds a lower-case encoded trailing slash", build: pathPattern("/admin/*"), req: slashFolded("/admin/x%2f"), assert: matches(true)},
		{name: "pattern star last folds encoded and literal slashes", build: pathPattern("/admin/*"), req: slashFolded("/admin/x%2F/"), assert: matches(true)},
		{name: "pattern root star folds an encoded trailing slash", build: pathPattern("/*"), req: slashFolded("/x%2F"), assert: matches(true)},
		{name: "pattern star last with both folds", build: pathPattern("/admin/*"), req: foldingRequest{Request: requestFor(http.MethodGet, "/ADMIN/x%2F"), caseFold: true, trailingSlash: true}, assert: matches(true)},
		{name: "pattern star last still needs one segment", build: pathPattern("/admin/*"), req: slashFolded("/admin%2F"), assert: matches(false)},
		{name: "pattern star last still refuses two segments", build: pathPattern("/admin/*"), req: slashFolded("/admin/x/y%2F"), assert: matches(false)},
		{name: "pattern star last without the slash fold keeps the encoded slash", build: pathPattern("/admin/*"), req: caseFolded("/admin/x%2F"), assert: matches(false)},
		{name: "pattern literal last does not fold an encoded trailing slash", build: pathPattern("/admin/x"), req: slashFolded("/admin/x%2F"), assert: matches(false)},
		{name: "pattern star in the middle, literal last, does not fold an encoded trailing slash", build: pathPattern("/a/*/b"), req: slashFolded("/a/x/b%2F"), assert: matches(false)},
		{name: "pattern double star last matches an encoded trailing slash", build: pathPattern("/files/**"), req: slashFolded("/files/a%2F"), assert: matches(true)},
		{name: "pattern star last on a decoded-path router folds an encoded trailing slash", build: pathPattern("/admin/*"), req: decodedSlashFolded("/admin/x%2F"), assert: matches(true)},
		// A router that decodes before it trims (fiber's UnescapePath) folds
		// an encoded trailing slash too.
		{name: "exact on a decoded-path router folds an encoded trailing slash", build: exactPath("/admin"), req: decodedSlashFolded("/admin%2F"), assert: matches(true)},
		{name: "exact on a decoded-path router folds a lower-case encoded trailing slash", build: exactPath("/admin"), req: decodedSlashFolded("/admin%2f"), assert: matches(true)},
		{name: "exact on a decoded-path router folds encoded and literal slashes", build: exactPath("/admin"), req: decodedSlashFolded("/admin%2F/"), assert: matches(true)},
		{name: "exact on a decoded-path router keeps root", build: exactPath("/"), req: decodedSlashFolded("/%2F"), assert: matches(true)},
		{name: "exact on a decoded-path router still refuses another path", build: exactPath("/admin"), req: decodedSlashFolded("/admins%2F"), assert: matches(false)},
		{name: "pattern on a decoded-path router folds an encoded trailing slash", build: pathPattern("/admin"), req: decodedSlashFolded("/admin%2F"), assert: matches(true)},
		{name: "exact with both folds on a decoded-path router", build: exactPath("/admin"), req: foldingRequest{Request: requestFor(http.MethodGet, "/ADMIN%2F"), caseFold: true, trailingSlash: true, decodedPath: true}, assert: matches(true)},
		{name: "decoded path without the slash fold keeps the slash significant", build: exactPath("/admin"), req: foldingRequest{Request: requestFor(http.MethodGet, "/admin%2F"), decodedPath: true}, assert: matches(false)},
	})
}

// TestPathMatchers_ExactWithoutDeclaration pins the default: a Request that
// does not implement RouteFolding, as NewHTTPRequest's does not, or one that
// declares neither fold, is matched case-sensitively with a trailing slash
// significant.
func TestPathMatchers_ExactWithoutDeclaration(t *testing.T) {
	t.Parallel()

	get := func(target string) httpsec.Request { return requestFor(http.MethodGet, target) }
	declaresNone := func(target string) httpsec.Request { return foldingRequest{Request: get(target)} }

	runMatcherCases(t, []matcherCase{
		{name: "prefix is case-sensitive", build: pathPrefix("/admin"), req: get("/ADMIN/users"), assert: matches(false)},
		{name: "exact argument in capitals", build: exactPath("/Admin"), req: get("/admin"), assert: matches(false)},
		{name: "exact keeps a trailing slash significant", build: exactPath("/admin/users"), req: get("/admin/users/"), assert: matches(false)},
		{name: "pattern literal is case-sensitive", build: pathPattern("/api/*/orders"), req: get("/API/v1/ORDERS"), assert: matches(false)},
		{name: "pattern keeps a trailing slash significant", build: pathPattern("/admin"), req: get("/admin/"), assert: matches(false)},
		{name: "percent-encoded capital stays a capital", build: pathPrefix("/admin"), req: get("/%41DMIN"), assert: matches(false)},
		{name: "declaring neither fold is exact on case", build: pathPrefix("/admin"), req: declaresNone("/ADMIN/users"), assert: matches(false)},
		{name: "declaring neither fold is exact on a trailing slash", build: exactPath("/admin/users"), req: declaresNone("/admin/users/"), assert: matches(false)},
		{name: "the same spelling still matches", build: exactPath("/admin/users"), req: get("/admin/users"), assert: matches(true)},
	})
}

// BenchmarkPathMatchers_Folded measures the three path matchers on a path
// holding capitals, with both folds declared and with none. The folded
// comparisons must allocate nothing per call.
func BenchmarkPathMatchers_Folded(b *testing.B) {
	const target = "/API/V1/Orders/42/"

	matchers := []struct {
		name string
		m    httpsec.RequestMatcher
	}{
		{name: "exact", m: httpsec.RequestWithPath("/api/v1/orders/42")},
		{name: "prefix", m: httpsec.RequestWithPathPrefix("/api/v1")},
		{name: "pattern", m: httpsec.RequestWithPathPattern("/api/*/orders/**")},
	}

	requests := []struct {
		name string
		req  httpsec.Request
	}{
		{name: "folded", req: foldingRequest{Request: requestFor(http.MethodGet, target), caseFold: true, trailingSlash: true}},
		{name: "exact", req: requestFor(http.MethodGet, target)},
	}

	for _, m := range matchers {
		for _, r := range requests {
			b.Run(m.name+"/"+r.name, func(b *testing.B) {
				b.ReportAllocs()

				var got bool

				for b.Loop() {
					got = m.m(r.req)
				}

				if r.name == "folded" && !got {
					b.Fatalf("the %s matcher did not match the folded request", m.name)
				}
			})
		}
	}
}

// TestPathMatchers_FoldedNoAlloc pins that a folded comparison allocates
// nothing per call: the request path is compared in place, never lowered into
// a copy. It is not parallel, because testing.AllocsPerRun refuses to run in a
// parallel test.
func TestPathMatchers_FoldedNoAlloc(t *testing.T) {
	type testCase struct {
		name   string
		build  func() httpsec.RequestMatcher
		assert func(t *testing.T, got bool, allocs float64)
	}

	noAlloc := func(t *testing.T, got bool, allocs float64) {
		t.Helper()

		assert.True(t, got)
		assert.Zero(t, allocs, "a folded match must not allocate")
	}

	cases := []testCase{
		{name: "exact", build: exactPath("/api/v1/orders/42"), assert: noAlloc},
		{name: "prefix", build: pathPrefix("/api/v1"), assert: noAlloc},
		{name: "pattern", build: pathPattern("/api/*/orders/**"), assert: noAlloc},
		{name: "pattern with a star last", build: pathPattern("/api/*/orders/*"), assert: noAlloc},
		{name: "pattern with a literal last", build: pathPattern("/api/*/orders/42"), assert: noAlloc},
	}

	var req httpsec.Request = foldingRequest{Request: requestFor(http.MethodGet, "/API/V1/Orders/42/"), caseFold: true, trailingSlash: true}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.build()

			var got bool

			allocs := testing.AllocsPerRun(100, func() { got = m(req) })
			tc.assert(t, got, allocs)
		})
	}
}
