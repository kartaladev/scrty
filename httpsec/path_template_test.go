package httpsec

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// archiveTemplate is the template most matcher rows are judged against.
const archiveTemplate = "/things/{id}/archive"

// templateMatchCase is one request path judged against a template, shared by
// TestTemplateMatch and TestTemplateMatchesAgrees so both forms of the matcher
// are held to the same rows.
type templateMatchCase struct {
	name   string
	tmpl   string
	path   string
	assert func(t *testing.T, values []string, ok bool, err error)
}

// matchesWith asserts a match carrying exactly values.
func matchesWith(values ...string) func(t *testing.T, got []string, ok bool, err error) {
	return func(t *testing.T, got []string, ok bool, err error) {
		t.Helper()
		require.NoError(t, err)
		assert.True(t, ok, "the path does not match")
		assert.Equal(t, values, got)
	}
}

// noMatch asserts neither a match nor an error.
func noMatch(t *testing.T, values []string, ok bool, err error) {
	t.Helper()
	require.NoError(t, err)
	assert.False(t, ok, "the path matches")
	assert.Nil(t, values)
}

// refusedMalformed asserts the request is refused as malformed.
func refusedMalformed(t *testing.T, values []string, ok bool, err error) {
	t.Helper()
	require.ErrorIs(t, err, ErrMalformedRequest)
	assert.False(t, ok, "a refused path is reported as a match")
	assert.Nil(t, values)
}

func templateMatchCases() []templateMatchCase {
	return []templateMatchCase{
		{"equal", archiveTemplate, "/things/42/archive", matchesWith("42")},
		{"deeper", archiveTemplate, "/things/42/archive/now", noMatch},
		{"shallower", archiveTemplate, "/things/archive", noMatch},
		{"first literal differs", archiveTemplate, "/thingz/42/archive", noMatch},
		{"literal differs in case", archiveTemplate, "/Things/42/archive", noMatch},
		{"last literal differs", archiveTemplate, "/things/42/archivE", noMatch},
		{"encoded letter in a literal", archiveTemplate, "/things/42/%61rchive", noMatch},
		{"encoded slash in a value", archiveTemplate, "/things/a%2Fb/archive", refusedMalformed},
		{"lower-case encoded slash in a value", archiveTemplate, "/things/a%2fb/archive", refusedMalformed},
		{"value that is only an encoded slash", archiveTemplate, "/things/%2F/archive", refusedMalformed},
		{"two encoded slashes in a value", archiveTemplate, "/things/a%2Fb%2Fc/archive", refusedMalformed},
		{"encoded slash reaching a literal", archiveTemplate, "/things/x%2Farchive", noMatch},
		{"value that is an encoded dot", archiveTemplate, "/things/%2E/archive", refusedMalformed},
		{"value that is two encoded dots", archiveTemplate, "/things/%2E%2E/archive", refusedMalformed},
		{"value that is two encoded dots in mixed case", archiveTemplate, "/things/%2e%2E/archive", refusedMalformed},
		{"value that is an encoded and a plain dot", archiveTemplate, "/things/%2E./archive", refusedMalformed},
		{"value that is a plain dot", archiveTemplate, "/things/./archive", refusedMalformed},
		{"value that is two plain dots", archiveTemplate, "/things/../archive", refusedMalformed},
		{"dot value in the second parameter", "/u/{a}/r/{b}/p", "/u/1/r/%2E%2E/p", refusedMalformed},
		{"dot value in a path of another shape", archiveTemplate, "/things/%2E%2E/archive/now", noMatch},
		{"value of three encoded dots", archiveTemplate, "/things/%2E%2E%2E/archive", matchesWith("...")},
		{"value of a dot and a letter", archiveTemplate, "/things/%2Ex/archive", matchesWith(".x")},
		{"encoded percent before a dot is not a dot segment", archiveTemplate, "/things/%252E/archive",
			matchesWith("%2E")},
		{"encoded space decoded", archiveTemplate, "/things/a%20b/archive", matchesWith("a b")},
		{"encoded percent decoded once", archiveTemplate, "/things/%25/archive", matchesWith("%")},
		{"double-encoded slash decoded once", archiveTemplate, "/things/a%252Fb/archive", matchesWith("a%2Fb")},
		{"undecodable value", archiveTemplate, "/things/%zz/archive", noMatch},
		{"truncated escape at the end of a value", archiveTemplate, "/things/42%/archive", noMatch},
		{"one-digit escape at the end of a value", archiveTemplate, "/things/42%2/archive", noMatch},
		{"empty value", archiveTemplate, "/things//archive", noMatch},
		{"trailing slash", archiveTemplate, "/things/42/archive/", noMatch},
		{"empty path", archiveTemplate, "", noMatch},
		{"root path", archiveTemplate, "/", noMatch},
		{"path without a leading slash", archiveTemplate, "things/42/archive", noMatch},
		{"two parameters", "/u/{a}/r/{b}/p", "/u/1/r/2/p", matchesWith("1", "2")},
		{"two parameters, encoded slash in the second", "/u/{a}/r/{b}/p", "/u/1/r/2%2F3/p", refusedMalformed},
		{"two parameters, second empty", "/u/{a}/r/{b}/p", "/u/1/r//p", noMatch},
		{"parameter last", "/things/{id}", "/things/42", matchesWith("42")},
		{"parameter last, deeper", "/things/{id}", "/things/42/archive", noMatch},
	}
}

func TestTemplateMatch(t *testing.T) {
	t.Parallel()

	for _, tc := range templateMatchCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			values, ok, err := templateMatch(tc.tmpl, tc.path)
			tc.assert(t, values, ok, err)
		})
	}
}

// TestTemplateMatchesAgrees holds the allocation-free form to the same rows:
// it reports a match exactly when templateMatch reports one with no error.
func TestTemplateMatchesAgrees(t *testing.T) {
	t.Parallel()

	for _, tc := range templateMatchCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, ok, err := templateMatch(tc.tmpl, tc.path)
			assert.Equal(t, ok && err == nil, templateMatches(tc.tmpl, tc.path))
		})
	}
}

// TestTemplateMatchesAllocatesNothing pins that the form every request may
// run allocates nothing, on a miss, on a match and on an encoded value.
func TestTemplateMatchesAllocatesNothing(t *testing.T) {
	paths := []string{
		"/thingz/42/archive",
		"/things/42/archive",
		"/things/a%20b/archive",
		"/things/a%2Fb/archive",
		"/things/x%2Farchive",
		"/things/%2E%2E/archive",
	}

	for _, p := range paths {
		allocs := testing.AllocsPerRun(100, func() {
			templateMatches(archiveTemplate, p)
		})
		assert.Zero(t, allocs, "templateMatches allocated on %q", p)
	}
}

func BenchmarkTemplateMatch(b *testing.B) {
	cases := []struct {
		name string
		path string
	}{
		{"first literal miss", "/thingz/42/archive"},
		{"full match", "/things/42/archive"},
		{"full match, encoded value", "/things/a%20b/archive"},
	}

	for _, bc := range cases {
		b.Run("templateMatch/"+bc.name, func(b *testing.B) {
			b.ReportAllocs()

			for b.Loop() {
				_, _, _ = templateMatch(archiveTemplate, bc.path)
			}
		})

		b.Run("templateMatches/"+bc.name, func(b *testing.B) {
			b.ReportAllocs()

			for b.Loop() {
				templateMatches(archiveTemplate, bc.path)
			}
		})
	}
}

func TestTemplateDecodedShapeBackstop(t *testing.T) {
	t.Parallel()

	const id = "scrty.test.archive"

	// open answers POST at the template with no requirement and passes every
	// other method through to the consumer; guarded answers
	// only POST, refuses other methods and requires authentication; segment is
	// a segment endpoint beside nothing else, which the backstop never judges.
	open := []Endpoint{templateEndpoint(id, archiveTemplate)}
	guarded := []Endpoint{declare("EnableTemplateTest", "WithTemplateTestPath", id, archiveTemplate, MatchTemplate,
		OtherMethodsRefused, RequiresAuthentication, http.MethodPost)}
	segment := []Endpoint{declare("EnableTemplateTest", "WithTemplateTestPath", "scrty.test.item", "/items/{id}",
		MatchSegment, OtherMethodsPassThrough, RequiresNothing, http.MethodPost)}

	type testCase struct {
		name   string
		eps    []Endpoint
		opts   []Option
		method string
		target string
		assert func(t *testing.T, got templateOutcome)
	}

	status := func(code int) func(t *testing.T, got templateOutcome) {
		return func(t *testing.T, got templateOutcome) {
			t.Helper()
			assert.Equal(t, code, got.status)
			assert.False(t, got.consumer, "the consumer's handler ran")
			assert.Empty(t, got.calls, "the built-in answered")
		}
	}

	cases := []testCase{
		{"encoded slash reaching a literal", open, nil, http.MethodPost, "/things/x%2Farchive", refusedBadRequest},
		{"lower-case encoded slash reaching a literal", open, nil, http.MethodPost, "/things/x%2farchive",
			refusedBadRequest},
		{"encoded letter in the last literal", open, nil, http.MethodPost, "/things/42/%61rchive", refusedBadRequest},
		{"encoded letter in the first literal", open, nil, http.MethodPost, "/%74hings/42/archive", refusedBadRequest},
		{"encoded slash in a value is refused for a method passed through", open, nil, http.MethodGet,
			"/things/a%2Fb/archive", refusedBadRequest},
		{"lookalike with a trailing slash", open, nil, http.MethodPost, "/things/x%2Farchive/", refusedBadRequest},
		// refuseDotSegments refuses these before the template backstop runs.
		{"encoded dot segment as a value", open, nil, http.MethodPost, "/things/%2E%2E/archive", refusedBadRequest},
		{"encoded dot segment as a value for a method passed through", open, nil, http.MethodGet,
			"/things/%2e%2E/archive", refusedBadRequest},
		{"encoded value with a trailing slash passes through", open, nil, http.MethodPost,
			"/things/a%20b/archive/", passedThrough},
		{"plain path with a trailing slash passes through", open, nil, http.MethodPost, "/things/42/archive/",
			passedThrough},
		{"encoded slash and letter together", open, nil, http.MethodPost, "/things/x%2F%61rchive", refusedBadRequest},
		{"encoded percent before an encoded slash is not decoded twice", open, nil, http.MethodPost,
			"/things/%25%2Farchive", refusedBadRequest},
		{"encoded slashes in a value, deeper once decoded", open, nil, http.MethodPost,
			"/things/a%2Fb%2Fc/archive", refusedBadRequest},
		// net/http drops URL.RawPath for a raw quote or a raw non-ASCII byte;
		// the chain must still see the path as sent, with its %2F.
		{"encoded slash after a raw quote", open, nil, http.MethodPost, "/things/x\"%2Farchive", refusedBadRequest},
		{"encoded slash after a raw UTF-8 byte", open, nil, http.MethodPost, "/things/x\xc3\xa9%2Farchive",
			refusedBadRequest},
		{"raw quote in a value is served", open, nil, http.MethodPost, "/things/x\"/archive", answeredWith(id, "x\"")},
		{"lookalike under the base path", open, []Option{WithBasePath("/auth")}, http.MethodPost,
			"/auth/things/x%2Farchive", refusedBadRequest},
		{"lookalike of the template without the base path passes through", open, []Option{WithBasePath("/auth")},
			http.MethodPost, "/things/x%2Farchive", passedThrough},
		{"encoded other character is served", open, nil, http.MethodPost, "/things/a%20b/archive",
			answeredWith(id, "a b")},
		{"encoded letter in a value is served", open, nil, http.MethodPost, "/things/%34%32/archive",
			answeredWith(id, "42")},
		{"plain path is served", open, nil, http.MethodPost, "/things/42/archive", answeredWith(id, "42")},
		{"encoded path of another shape passes through", open, nil, http.MethodPost, "/things/x%2Fy/archive/now",
			passedThrough},
		{"malformed before method and credentials", guarded, nil, http.MethodGet, "/things/x%2Farchive",
			refusedBadRequest},
		{"malformed before credentials", guarded, nil, http.MethodPost, "/things/x%2Farchive", refusedBadRequest},
		{"another method on the template is refused 405", guarded, nil, http.MethodGet, "/things/42/archive",
			status(http.StatusMethodNotAllowed)},
		{"no credentials on the template is refused 401", guarded, nil, http.MethodPost, "/things/42/archive",
			status(http.StatusUnauthorized)},
		{"encoded slash under a segment endpoint is unchanged", segment, nil, http.MethodPost, "/items/a%2Fb",
			passedThrough},
		{"encoded letter in a segment endpoint's prefix is unchanged", segment, nil, http.MethodPost, "/%69tems/abc",
			passedThrough},
		{"no template endpoint, the backstop refuses nothing", segment, nil, http.MethodPost, "/things/x%2Farchive",
			passedThrough},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, serveTemplate(t, &templateTestFeature{}, tc.eps, tc.opts, tc.method, tc.target))
		})
	}
}

// TestTemplateDecodedShapeBackstopRouteFolding judges the backstop for a
// request whose router declares RouteFolding, as fiber's does. It is a table
// of its own because every row serves through a request that declares a fold
// (serveTemplateFolded) rather than through Middleware.
func TestTemplateDecodedShapeBackstopRouteFolding(t *testing.T) {
	t.Parallel()

	const id = "scrty.test.archive"

	open := []Endpoint{templateEndpoint(id, archiveTemplate)}
	caseFold := RouteFold{Case: true}
	everyFold := RouteFold{Case: true, TrailingSlash: true, DecodedPath: true}
	slashFold := RouteFold{TrailingSlash: true, DecodedPath: true}

	type testCase struct {
		name   string
		opts   []Option
		fold   RouteFold
		method string
		target string
		assert func(t *testing.T, got templateOutcome)
	}

	cases := []testCase{
		{"case folded: upper-case lookalike", nil, caseFold, http.MethodPost, "/THINGS/x%2Farchive",
			refusedBadRequest},
		{"case folded: encoded slash in a value for a method passed through", nil, caseFold, http.MethodGet,
			"/Things/a%2Fb/archive", refusedBadRequest},
		{"case folded: encoded letter in an upper-case literal", nil, caseFold, http.MethodPost,
			"/THINGS/42/%41rchive", refusedBadRequest},
		{"case folded: lookalike with a trailing slash", nil, everyFold, http.MethodPost, "/THINGS/x%2Farchive/",
			refusedBadRequest},
		{"several trailing slashes, decoded, are an empty segment refused first", nil, everyFold, http.MethodPost,
			"/THINGS/x%2Farchive%2F%2F", refusedBadRequest},
		{"case folded behind the resolved-client wrapper", []Option{WithHTTPSDeployment()}, caseFold,
			http.MethodPost, "/THINGS/x%2Farchive", refusedBadRequest},
		{"case folded: encoded value in an upper-case path passes through", nil, caseFold, http.MethodPost,
			"/THINGS/a%20b/archive", passedThrough},
		{"case folded: plain upper-case path passes through", nil, caseFold, http.MethodPost,
			"/THINGS/42/archive", passedThrough},
		{"case folded: the built-in still answers its own spelling", nil, caseFold, http.MethodPost,
			"/things/a%20b/archive", answeredWith(id, "a b")},
		{"not folded: upper-case lookalike passes through", nil, RouteFold{}, http.MethodPost,
			"/THINGS/x%2Farchive", passedThrough},
		{"not folded: encoded slash in a value of a mixed-case path passes through", nil, RouteFold{},
			http.MethodGet, "/Things/a%2Fb/archive", passedThrough},
		{"not folded: encoded value in an upper-case path passes through", nil, RouteFold{}, http.MethodPost,
			"/THINGS/a%20b/archive", passedThrough},
		{"trailing slashes folded only: upper-case lookalike passes through", nil, slashFold, http.MethodPost,
			"/THINGS/x%2Farchive", passedThrough},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, serveTemplateFolded(t, &templateTestFeature{}, open, tc.opts, tc.fold, tc.method, tc.target))
		})
	}
}

// TestTemplateDecodedShapeBackstopBehindRewrite judges the backstop for a
// chain mounted behind a handler that rewrites the URL in front of it,
// http.StripPrefix by default. It is a table of its own because every row
// serves through that handler rather than through Middleware alone.
func TestTemplateDecodedShapeBackstopBehindRewrite(t *testing.T) {
	t.Parallel()

	const id = "scrty.test.archive"

	open := []Endpoint{templateEndpoint(id, archiveTemplate)}

	type testCase struct {
		name   string
		front  func(next http.Handler) http.Handler // nil means http.StripPrefix("/api", next)
		target string
		assert func(t *testing.T, got templateOutcome)
	}

	// rewrite is a handler in front of the chain that sets URL.Path to path
	// and, when keepRaw, URL.RawPath to raw; it drops RawPath otherwise.
	rewrite := func(path, raw string, keepRaw bool) func(next http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.URL.Path, r.URL.RawPath = path, ""
				if keepRaw {
					r.URL.RawPath = raw
				}

				next.ServeHTTP(w, r)
			})
		}
	}

	notFound := func(t *testing.T, got templateOutcome) {
		t.Helper()
		assert.Equal(t, http.StatusNotFound, got.status)
		assert.False(t, got.consumer, "the consumer's handler ran")
		assert.Empty(t, got.calls, "the built-in answered")
	}

	cases := []testCase{
		{"encoded slash after a raw quote", nil, "/api/things/x\"%2Farchive", refusedBadRequest},
		{"encoded slash after a raw UTF-8 byte", nil, "/api/things/x\xc3\xa9%2Farchive", refusedBadRequest},
		{"encoded slash reaching a literal", nil, "/api/things/x%2Farchive", refusedBadRequest},
		{"raw quote in a value is served", nil, "/api/things/x\"/archive", answeredWith(id, "x\"")},
		{"plain path is served", nil, "/api/things/42/archive", answeredWith(id, "42")},
		{"prefix stripped dropping RawPath, encoded slash after a raw quote",
			rewrite("/things/x\"/archive", "", false), "/api/things/x\"%2Farchive", refusedBadRequest},
		{"rewrite keeping RawPath, encoded slash after a raw quote",
			rewrite("/things/x\"/archive", "/things/x\"%2Farchive", true), "/THINGS/x\"%2Farchive",
			refusedBadRequest},
		// Accepted: a rewrite that is not a prefix strip and drops RawPath
		// leaves the chain the re-encoded path, which no longer holds %2F.
		{"rewrite dropping RawPath loses the encoded slash",
			rewrite("/things/x\"/archive", "", false), "/THINGS/x\"%2Farchive", answeredWith(id, "x\"")},
		// net/url keeps the sent spelling in RawPath, even one that is not a
		// valid encoding, and StripPrefix trims RawPath as well: an encoded
		// prefix does not strip, and the request never reaches the chain.
		{"encoded prefix is not stripped", nil, "/%61pi/things/x%2Farchive", notFound},
		{"encoded prefix is not stripped, raw quote", nil, "/%61pi/things/x\"%2Farchive", notFound},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := &templateTestFeature{}

			c, err := New(withTestFeature(OrderFormLogin, f, open...))
			require.NoError(t, err)

			var out templateOutcome

			front := tc.front
			if front == nil {
				front = func(next http.Handler) http.Handler { return http.StripPrefix("/api", next) }
			}

			h := front(c.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				out.consumer = true

				w.WriteHeader(http.StatusOK)
			})))

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, tc.target, nil))

			out.status = rec.Code
			out.calls = f.recorded()

			tc.assert(t, out)
		})
	}
}

func TestRefuseTemplateLookalike(t *testing.T) {
	t.Parallel()

	templates := []string{archiveTemplate, "/u/{a}/r/{b}/p"}

	type testCase struct {
		name      string
		templates []string
		path      string
		foldCase  bool
		assert    func(t *testing.T, err error)
	}

	refused := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, ErrMalformedRequest)
	}
	accepted := func(t *testing.T, err error) {
		t.Helper()
		require.NoError(t, err)
	}

	cases := []testCase{
		{"no template", nil, "/things/x%2Farchive", false, accepted},
		{"no percent", templates, "/things/42/archive", false, accepted},
		{"no percent, another shape", templates, "/things/x/y", false, accepted},
		{"encoded slash reaching a literal", templates, "/things/x%2Farchive", false, refused},
		{"encoded letter in a literal", templates, "/things/42/%61rchive", false, refused},
		{"lookalike of the second template", templates, "/u/1/r/2%2Fp", false, refused},
		{"encoded dot segment as a value, whatever the method", templates, "/things/%2E%2E/archive", false, refused},
		{"encoded single dot as a value", templates, "/things/%2e/archive", false, refused},
		{"case folded: encoded dot segment as a value", templates, "/THINGS/%2E%2E/archive", true, refused},
		{"encoded dot segment in a path of another shape", templates, "/other/%2E%2E/x", false, accepted},
		{"encoded value matching the template", templates, "/things/a%20b/archive", false, accepted},
		{"encoded slash inside a value, whatever the method", templates, "/things/a%2Fb/archive", false, refused},
		{"escaped trailing slash is dropped, lookalike", templates, "/things/x%2Farchive/", false, refused},
		{"escaped trailing slash is dropped, value served", templates, "/things/a%20b/archive/", false, accepted},
		{"trailing slash after an encoded slash in a value", templates, "/things/a%2Fb/archive/", false, refused},
		{"only one trailing slash is dropped", templates, "/things/x%2Farchive//", false, accepted},
		{"encoded percent before an encoded slash", templates, "/things/%25%2Farchive", false, refused},
		{"undecodable path", templates, "/things/%zz/archive", false, refused},
		{"another shape", templates, "/other/x%2Farchive", false, accepted},
		{"case folded: upper-case lookalike", templates, "/THINGS/x%2Farchive", true, refused},
		{"case folded: mixed-case lookalike of the second template", templates, "/U/1/R/2%2FP", true, refused},
		{"case folded: encoded slash in a value of a mixed-case path", templates, "/Things/a%2Fb/archive", true,
			refused},
		{"case folded: encoded letter in an upper-case literal", templates, "/THINGS/42/%41RCHIVE", true, refused},
		{"case folded: upper-case lookalike with a trailing slash", templates, "/THINGS/x%2Farchive/", true, refused},
		{"case folded: encoded value in an upper-case path", templates, "/THINGS/a%20b/archive", true, accepted},
		{"case folded: only ASCII letters fold", []string{"/kinds/{id}/p"}, "/%E2%84%AAinds/x%2Fp", true, accepted},
		{"not folded: upper-case lookalike", templates, "/THINGS/x%2Farchive", false, accepted},
		{"not folded: encoded slash in a value of a mixed-case path", templates, "/Things/a%2Fb/archive", false,
			accepted},
		{"not folded: encoded value in an upper-case path", templates, "/THINGS/a%20b/archive", false, accepted},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, refuseTemplateLookalike(tc.templates, tc.path, tc.foldCase))
		})
	}
}

// TestTemplateDecodedShapeBackstopAllocatesNothing pins that a request with
// no "%" pays nothing for the backstop, whatever templates the chain holds.
func TestTemplateDecodedShapeBackstopAllocatesNothing(t *testing.T) {
	templates := []string{archiveTemplate, "/u/{a}/r/{b}/p"}

	for _, foldCase := range []bool{false, true} {
		for _, p := range []string{"/things/42/archive", "/THINGS/42/archive", "/things/x/archive/now", "/"} {
			allocs := testing.AllocsPerRun(100, func() {
				_ = refuseTemplateLookalike(templates, p, foldCase)
			})
			assert.Zero(t, allocs, "the backstop allocated on %q (case folded %t)", p, foldCase)
		}
	}
}

// TestTemplateDecodedShapeBackstopAllocatesOnce pins that an encoded path
// pays one allocation at most, the decoded copy of the path.
func TestTemplateDecodedShapeBackstopAllocatesOnce(t *testing.T) {
	templates := []string{archiveTemplate, "/u/{a}/r/{b}/p"}

	for _, foldCase := range []bool{false, true} {
		for _, p := range []string{"/things/a%20b/archive", "/things/a%20b/archive/", "/THINGS/a%20b/ARCHIVE/"} {
			allocs := testing.AllocsPerRun(100, func() {
				_ = refuseTemplateLookalike(templates, p, foldCase)
			})
			assert.LessOrEqual(t, allocs, 1.0, "the backstop allocated more than once on %q (case folded %t)", p,
				foldCase)
		}
	}
}
