package httpsec

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// shared is e declared to share path with the operations of its feature that
// declare the same one.
func shared(e Endpoint, feature, path string) Endpoint {
	e.feature = feature
	e.SharesPath = path

	return e
}

// op is an operation of feature "EnableA" at path.
func op(id, path string, match PathMatch, other MethodPolicy, methods ...string) Endpoint {
	return declare("EnableA", "WithAPath", id, path, match, other, RequiresNothing, methods...)
}

// TestCheckCollisions_Pairs pins the pair predicate: which two operations
// collide, and the one exemption, which only operations of one feature that
// declare the same shared path get.
func TestCheckCollisions_Pairs(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		a, b   Endpoint
		assert func(t *testing.T, err error)
	}

	refused := func(t *testing.T, err error) {
		t.Helper()

		require.Error(t, err)
		assert.ErrorIs(t, err, ErrConfig)
	}
	allowed := func(t *testing.T, err error) {
		t.Helper()

		assert.NoError(t, err)
	}

	const path = "/shared"

	sharedOf := func(feature string, e Endpoint) Endpoint { return shared(e, feature, path) }

	exact := func(id string, methods ...string) Endpoint {
		return op(id, path, MatchExact, OtherMethodsPassThrough, methods...)
	}
	segment := func(id string, methods ...string) Endpoint {
		return op(id, path+"/{name}", MatchSegment, OtherMethodsPassThrough, methods...)
	}

	cases := []testCase{
		{
			name:   "one feature sharing a path, answering different methods",
			a:      sharedOf("EnableA", exact("scrty.a", http.MethodGet)),
			b:      sharedOf("EnableA", exact("scrty.b", http.MethodPost)),
			assert: allowed,
		},
		{
			name:   "one feature sharing a path, answering the same method on the same exact path",
			a:      sharedOf("EnableA", exact("scrty.a", http.MethodPost)),
			b:      sharedOf("EnableA", exact("scrty.b", http.MethodPost)),
			assert: refused,
		},
		{
			name:   "one feature sharing a path, an exact path beside one segment, the same method",
			a:      sharedOf("EnableA", exact("scrty.a", http.MethodPost)),
			b:      sharedOf("EnableA", segment("scrty.b", http.MethodPost)),
			assert: allowed,
		},
		{
			name:   "one feature sharing a path, one segment beside an exact path, the same method",
			a:      sharedOf("EnableA", segment("scrty.a", http.MethodPost)),
			b:      sharedOf("EnableA", exact("scrty.b", http.MethodPost)),
			assert: allowed,
		},
		{
			name: "one feature sharing a path, a subtree over an exact path, the same method",
			a:    sharedOf("EnableA", exact("scrty.a", http.MethodPost)),
			b: sharedOf("EnableA", op("scrty.b", path+"/{rest...}", MatchSubtree, OtherMethodsPassThrough,
				http.MethodPost)),
			assert: refused,
		},
		{
			name:   "one feature sharing a path, two segments, the same method",
			a:      sharedOf("EnableA", segment("scrty.a", http.MethodPost)),
			b:      sharedOf("EnableA", segment("scrty.b", http.MethodPost)),
			assert: refused,
		},
		{
			name:   "two features declaring the same shared path, answering different methods",
			a:      sharedOf("EnableA", exact("scrty.a", http.MethodGet)),
			b:      sharedOf("EnableB", exact("scrty.b", http.MethodPost)),
			assert: refused,
		},
		{
			name:   "two features declaring the same shared path, an exact path beside one segment",
			a:      sharedOf("EnableA", exact("scrty.a", http.MethodPost)),
			b:      sharedOf("EnableB", segment("scrty.b", http.MethodPost)),
			assert: refused,
		},
		{
			name:   "one feature, only one side declaring the shared path",
			a:      sharedOf("EnableA", exact("scrty.a", http.MethodGet)),
			b:      exact("scrty.b", http.MethodPost),
			assert: refused,
		},
		{
			name:   "one feature declaring two different shared paths",
			a:      shared(exact("scrty.a", http.MethodGet), "EnableA", "one"),
			b:      shared(exact("scrty.b", http.MethodPost), "EnableA", "two"),
			assert: refused,
		},
		{
			name:   "one feature, no declared sharing, different methods on one path",
			a:      exact("scrty.a", http.MethodGet),
			b:      exact("scrty.b", http.MethodPost),
			assert: refused,
		},
		{
			name:   "different paths and methods",
			a:      exact("scrty.a", http.MethodGet),
			b:      op("scrty.b", "/elsewhere", MatchExact, OtherMethodsPassThrough, http.MethodGet),
			assert: allowed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, checkCollisions([]Endpoint{tc.a, tc.b}))
		})
	}
}

// TestClaimsMeet pins which request paths two claims share, for each pair of
// match kinds, in either order.
func TestClaimsMeet(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		a, b   pathClaim
		assert func(t *testing.T, met bool)
	}

	exact := func(base string) pathClaim { return pathClaim{match: MatchExact, base: base} }
	segment := func(base string) pathClaim { return pathClaim{match: MatchSegment, base: base} }
	subtree := func(base string) pathClaim { return pathClaim{match: MatchSubtree, base: base} }

	cases := []testCase{
		{"equal exact paths", exact("/a"), exact("/a"), func(t *testing.T, met bool) { assert.True(t, met, "equal exact paths") }},
		{"different exact paths", exact("/a"), exact("/b"), func(t *testing.T, met bool) { assert.False(t, met, "different exact paths") }},
		{"an exact path one segment below a segment prefix", exact("/a/x"), segment("/a"), func(t *testing.T, met bool) { assert.True(t, met, "an exact path one segment below a segment prefix") }},
		{"an exact path two segments below a segment prefix", exact("/a/x/y"), segment("/a"), func(t *testing.T, met bool) {
			assert.False(t, met, "an exact path two segments below a segment prefix")
		}},
		{"an exact path equal to a segment prefix", exact("/a"), segment("/a"), func(t *testing.T, met bool) { assert.False(t, met, "an exact path equal to a segment prefix") }},
		{"an exact path under a subtree", exact("/a/x/y"), subtree("/a"), func(t *testing.T, met bool) { assert.True(t, met, "an exact path under a subtree") }},
		{"an exact path beside a subtree", exact("/ab"), subtree("/a"), func(t *testing.T, met bool) { assert.False(t, met, "an exact path beside a subtree") }},
		{"two segments on one prefix", segment("/a"), segment("/a"), func(t *testing.T, met bool) { assert.True(t, met, "two segments on one prefix") }},
		{"two segments on different prefixes", segment("/a"), segment("/a/b"), func(t *testing.T, met bool) { assert.False(t, met, "two segments on different prefixes") }},
		{"a segment under a subtree", segment("/a/b"), subtree("/a"), func(t *testing.T, met bool) { assert.True(t, met, "a segment under a subtree") }},
		{"a subtree rooted one segment below a segment prefix", segment("/a"), subtree("/a/x"), func(t *testing.T, met bool) {
			assert.True(t, met, "a subtree rooted one segment below a segment prefix")
		}},
		{"a subtree rooted two segments below a segment prefix", segment("/a"), subtree("/a/x/y"), func(t *testing.T, met bool) {
			assert.False(t, met, "a subtree rooted two segments below a segment prefix")
		}},
		{"a subtree rooted beside a segment prefix", segment("/a"), subtree("/b"), func(t *testing.T, met bool) { assert.False(t, met, "a subtree rooted beside a segment prefix") }},
		{"nested subtrees", subtree("/a"), subtree("/a/b"), func(t *testing.T, met bool) { assert.True(t, met, "nested subtrees") }},
		{"separate subtrees", subtree("/a"), subtree("/ab"), func(t *testing.T, met bool) { assert.False(t, met, "separate subtrees") }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, claimsMeet(tc.a, tc.b))
			tc.assert(t, claimsMeet(tc.b, tc.a))
		})
	}
}

// TestOneSegmentBelow pins the one-segment match every segment endpoint, the
// collision check and the stale-route check share: the prefix followed by
// exactly one non-empty segment, compared case-sensitively.
func TestOneSegmentBelow(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		path   string
		assert func(t *testing.T, segment string, ok bool)
	}

	refused := func(t *testing.T, segment string, ok bool) {
		t.Helper()
		assert.False(t, ok, "not one segment below the prefix")
		assert.Empty(t, segment)
	}

	cases := []testCase{
		{name: "the bare prefix", path: "/sessions", assert: refused},
		{name: "the prefix with a trailing slash", path: "/sessions/", assert: refused},
		{name: "an empty segment before another", path: "/sessions//x", assert: refused},
		{name: "a deeper path", path: "/sessions/a/b", assert: refused},
		{name: "one segment and a trailing slash", path: "/sessions/a/", assert: refused},
		{name: "a near-miss prefix", path: "/sessionsX/a", assert: refused},
		{name: "the prefix in another case", path: "/Sessions/a", assert: refused},
		{name: "an unrelated path", path: "/other/a", assert: refused},
		{name: "one segment", path: "/sessions/a", assert: func(t *testing.T, segment string, ok bool) {
			require.True(t, ok, "one segment below the prefix")
			assert.Equal(t, "a", segment)
		}},
		{name: "one segment keeps its case", path: "/sessions/A", assert: func(t *testing.T, segment string, ok bool) {
			require.True(t, ok, "one segment below the prefix")
			assert.Equal(t, "A", segment)
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			segment, ok := oneSegmentBelow(tc.path, "/sessions")
			tc.assert(t, segment, ok)
		})
	}
}

// The two test built-ins' features and the settings that place them, so a
// collision error can be checked for naming both.
const (
	testFeature  = "EnableTemplateTest"
	testSetting  = "WithTemplateTestPath"
	otherFeature = "EnableOtherTest"
	otherSetting = "WithOtherTestPath"
)

// testOp is an operation of the test built-in declared by feature and placed
// by setting, at path, answering methods and passing every other method on.
func testOp(feature, setting, id, path string, match PathMatch, methods ...string) Endpoint {
	return declare(feature, setting, id, path, match, OtherMethodsPassThrough, RequiresNothing, methods...)
}

// featureOp is an operation of the first test feature.
func featureOp(id, path string, match PathMatch, methods ...string) Endpoint {
	return testOp(testFeature, testSetting, id, path, match, methods...)
}

// otherFeatureOp is an operation of the second test feature.
func otherFeatureOp(id, path string, match PathMatch, methods ...string) Endpoint {
	return testOp(otherFeature, otherSetting, id, path, match, methods...)
}

// TestCollisionsTemplate pins how a chain judges template endpoints, every
// segment of their paths included, against each other and against the other
// kinds, under a base path and without one.
func TestCollisionsTemplate(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		basePath string
		eps      []Endpoint
		assert   func(t *testing.T, c *Chain, err error)
	}

	built := func(t *testing.T, c *Chain, err error) {
		t.Helper()

		require.NoError(t, err)
		assert.NotNil(t, c)
	}
	refused := func(parts ...string) func(*testing.T, *Chain, error) {
		return func(t *testing.T, c *Chain, err error) {
			t.Helper()

			require.ErrorIs(t, err, ErrConfig)
			assert.Nil(t, c)

			for _, p := range parts {
				assert.ErrorContains(t, err, p)
			}
		}
	}

	const (
		get  = http.MethodGet
		post = http.MethodPost
	)

	sharer := func(e Endpoint) Endpoint { return shared(e, testFeature, "/users/{id}") }

	cases := []testCase{
		// Operations on user ids, one feature's and across two, judged under /admin.
		{
			name:     "a template beside its parent, different segment counts",
			basePath: "/admin",
			eps: []Endpoint{
				featureOp("scrty.test.get", "/users/{id}", MatchTemplate, get),
				featureOp("scrty.test.deactivate", "/users/{id}/deactivate", MatchTemplate, post),
			},
			assert: built,
		},
		{
			name:     "one template shared by method within one feature",
			basePath: "/admin",
			eps: []Endpoint{
				sharer(featureOp("scrty.test.get", "/users/{id}", MatchTemplate, get)),
				sharer(featureOp("scrty.test.patch", "/users/{id}", MatchTemplate, http.MethodPatch)),
				sharer(featureOp("scrty.test.delete", "/users/{id}", MatchTemplate, http.MethodDelete)),
			},
			assert: built,
		},
		{
			name:     "a template beside a deeper template",
			basePath: "/admin",
			eps: []Endpoint{
				featureOp("scrty.test.roles", "/users/{id}/roles", MatchTemplate, get),
				featureOp("scrty.test.revoke", "/users/{id}/roles/{grantID}", MatchTemplate, http.MethodDelete),
			},
			assert: built,
		},
		{
			name:     "the same template shape in two features",
			basePath: "/admin",
			eps: []Endpoint{
				featureOp("scrty.test.primary", "/users/{id}/roles/{grantID}/primary", MatchTemplate, post),
				otherFeatureOp("scrty.other.primary", "/users/{id}/roles/{x}/primary", MatchTemplate, post),
			},
			assert: refused(testSetting, otherSetting, "scrty.test.primary", "scrty.other.primary",
				`"/admin/users/{id}/roles/{grantID}/primary"`, `"/admin/users/{id}/roles/{x}/primary"`),
		},
		{
			name:     "a template parameter against another feature's literal",
			basePath: "/admin",
			eps: []Endpoint{
				featureOp("scrty.test.deactivate", "/users/{id}/deactivate", MatchTemplate, post),
				otherFeatureOp("scrty.other.deactivate", "/users/me/deactivate", MatchExact, post),
			},
			assert: refused(testSetting, otherSetting, `"/admin/users/{id}/deactivate"`,
				`"/admin/users/me/deactivate"`, "would answer the other's requests"),
		},
		{
			name:     "a template under another feature's subtree",
			basePath: "/admin",
			eps: []Endpoint{
				featureOp("scrty.test.get", "/users/{id}", MatchTemplate, get),
				otherFeatureOp("scrty.other.all", "/users/{rest...}", MatchSubtree, get),
			},
			assert: refused(testSetting, otherSetting, `"/admin/users/{id}"`, `everything beneath "/admin/users"`),
		},

		// The spec's scenarios, without a base path.
		{
			name: "nested beside its parent",
			eps: []Endpoint{
				featureOp("scrty.test.get", "/things/{id}", MatchTemplate, get),
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, post),
			},
			assert: built,
		},
		{
			name: "same shape in two features",
			eps: []Endpoint{
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, post),
				otherFeatureOp("scrty.other.archive", "/things/{key}/archive", MatchTemplate, post),
			},
			assert: refused(testSetting, otherSetting, `"/things/{id}/archive"`, `"/things/{key}/archive"`),
		},
		{
			name: "literal against a parameter",
			eps: []Endpoint{
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, post),
				otherFeatureOp("scrty.other.archive", "/things/all/archive", MatchExact, post),
			},
			assert: refused(testSetting, otherSetting),
		},
		{
			name: "under another feature's subtree",
			eps: []Endpoint{
				otherFeatureOp("scrty.other.all", "/things/{rest...}", MatchSubtree, post),
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, post),
			},
			assert: refused(testSetting, otherSetting),
		},
		{
			name: "declared sharing by method",
			eps: []Endpoint{
				shared(featureOp("scrty.test.get", "/things/{id}", MatchTemplate, get), testFeature, "/things/{id}"),
				shared(
					featureOp("scrty.test.patch", "/things/{id}", MatchTemplate, http.MethodPatch),
					testFeature, "/things/{id}",
				),
				shared(
					featureOp("scrty.test.delete", "/things/{id}", MatchTemplate, http.MethodDelete),
					testFeature, "/things/{id}",
				),
			},
			assert: built,
		},

		// The edges around them.
		{
			name: "a template whose first segment is another feature's exact path",
			eps: []Endpoint{
				otherFeatureOp("scrty.other.things", "/things", MatchExact, post),
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, post),
			},
			assert: built,
		},
		{
			name: "one template shape without declared sharing, told apart only by method",
			eps: []Endpoint{
				featureOp("scrty.test.get", "/things/{id}", MatchTemplate, get),
				featureOp("scrty.test.patch", "/things/{id}", MatchTemplate, http.MethodPatch),
			},
			assert: refused("told apart only by method"),
		},
		{
			name: "one template shape in two features declaring the same shared path, different methods",
			eps: []Endpoint{
				shared(featureOp("scrty.test.get", "/things/{id}", MatchTemplate, get), testFeature, "/things/{id}"),
				shared(
					otherFeatureOp("scrty.other.patch", "/things/{id}", MatchTemplate, http.MethodPatch),
					otherFeature, "/things/{id}",
				),
			},
			assert: refused(testSetting, otherSetting, "told apart only by method"),
		},
		{
			name: "declared sharers of one template shape answering one method",
			eps: []Endpoint{
				shared(featureOp("scrty.test.a", "/things/{id}", MatchTemplate, post), testFeature, "/things/{id}"),
				shared(featureOp("scrty.test.b", "/things/{id}", MatchTemplate, post), testFeature, "/things/{id}"),
			},
			assert: refused("scrty.test.a", "scrty.test.b"),
		},
		{
			name: "a template of the same shape as another feature's segment, different methods",
			eps: []Endpoint{
				otherFeatureOp("scrty.other.one", "/things/{name}", MatchSegment, get),
				featureOp("scrty.test.one", "/things/{id}", MatchTemplate, post),
			},
			assert: refused(testSetting, otherSetting, "told apart only by method"),
		},
		{
			name: "a template against a literal, different methods",
			eps: []Endpoint{
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, post),
				otherFeatureOp("scrty.other.archive", "/things/all/archive", MatchExact, get),
			},
			assert: built,
		},
		{
			name: "a template refusing other methods against a literal, different methods",
			eps: []Endpoint{
				declare(testFeature, testSetting, "scrty.test.archive", "/things/{id}/archive", MatchTemplate,
					OtherMethodsRefused, RequiresNothing, post),
				otherFeatureOp("scrty.other.archive", "/things/all/archive", MatchExact, get),
			},
			assert: refused(testSetting, otherSetting, "answering 405"),
		},
		{
			name: "a template under another feature's subtree, different methods",
			eps: []Endpoint{
				featureOp("scrty.test.get", "/things/{id}", MatchTemplate, get),
				otherFeatureOp("scrty.other.all", "/things/{rest...}", MatchSubtree, post),
			},
			assert: refused(testSetting, otherSetting, `"/things/{id}"`, `everything beneath "/things"`,
				"told apart only by method"),
		},
		{
			name: "a deeper template under another feature's subtree, different methods",
			eps: []Endpoint{
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, get),
				otherFeatureOp("scrty.other.all", "/things/{rest...}", MatchSubtree, post),
			},
			assert: refused(testSetting, otherSetting, "told apart only by method"),
		},
		{
			name: "a template beside another feature's subtree, in the other order",
			eps: []Endpoint{
				otherFeatureOp("scrty.other.all", "/things/{rest...}", MatchSubtree, post),
				featureOp("scrty.test.get", "/things/{id}", MatchTemplate, get),
			},
			assert: refused(testSetting, otherSetting),
		},
		{
			name: "a template under its own feature's subtree, different methods",
			eps: []Endpoint{
				featureOp("scrty.test.get", "/things/{id}", MatchTemplate, get),
				featureOp("scrty.test.all", "/things/{rest...}", MatchSubtree, post),
			},
			assert: built,
		},
		{
			name: "a template against its own feature's segment, sharing the path, different methods",
			eps: []Endpoint{
				shared(featureOp("scrty.test.get", "/things/{id}", MatchTemplate, get), testFeature, "/things/{id}"),
				shared(featureOp("scrty.test.one", "/things/{x}", MatchSegment, post), testFeature, "/things/{id}"),
			},
			assert: built,
		},
		{
			name: "a template against another feature's segment, different methods",
			eps: []Endpoint{
				featureOp("scrty.test.get", "/things/{id}", MatchTemplate, get),
				otherFeatureOp("scrty.other.one", "/things/{x}", MatchSegment, post),
			},
			assert: refused(testSetting, otherSetting, "told apart only by method"),
		},
		{
			name: "a deeper template against another feature's segment, claims apart",
			eps: []Endpoint{
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, get),
				otherFeatureOp("scrty.other.one", "/things/{x}", MatchSegment, post),
			},
			assert: built,
		},
		{
			name: "a template against another feature's subtree rooted deeper, different methods",
			eps: []Endpoint{
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, get),
				otherFeatureOp("scrty.other.all", "/things/42/archive/x/{rest...}", MatchSubtree, post),
			},
			assert: built,
		},
		{
			name: "a template above another feature's deeper subtree",
			eps: []Endpoint{
				featureOp("scrty.test.get", "/things/{id}", MatchTemplate, get),
				otherFeatureOp("scrty.other.all", "/things/x/y/{rest...}", MatchSubtree, get),
			},
			assert: built,
		},
		{
			name: "a template whose path the subtree's root is",
			eps: []Endpoint{
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, get),
				otherFeatureOp("scrty.other.all", "/things/x/archive/{rest...}", MatchSubtree, get),
			},
			assert: refused(testSetting, otherSetting),
		},
		{
			name: "templates differing in a literal",
			eps: []Endpoint{
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, post),
				otherFeatureOp("scrty.other.restore", "/things/{id}/restore", MatchTemplate, post),
			},
			assert: built,
		},
		{
			name: "templates whose literals differ only in case",
			eps: []Endpoint{
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, post),
				otherFeatureOp("scrty.other.archive", "/things/{id}/Archive", MatchTemplate, post),
			},
			assert: built,
		},
		{
			name: "templates of different shapes whose paths meet",
			eps: []Endpoint{
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, post),
				otherFeatureOp("scrty.other.any", "/{kind}/{id}/archive", MatchTemplate, post),
			},
			assert: refused(testSetting, otherSetting, `"/things/{id}/archive"`, `"/{kind}/{id}/archive"`),
		},
		{
			name: "templates of different shapes whose paths meet, different methods",
			eps: []Endpoint{
				featureOp("scrty.test.archive", "/things/{id}/archive", MatchTemplate, post),
				otherFeatureOp("scrty.other.any", "/{kind}/{id}/archive", MatchTemplate, get),
			},
			assert: built,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var opts []Option
			if tc.basePath != "" {
				opts = append(opts, WithBasePath(tc.basePath))
			}

			c, err := New(append(opts, withTestEndpoints(tc.eps...))...)
			tc.assert(t, c, err)
		})
	}
}

// TestClaimsMeetEveryKindPair pins, for every pair of match kinds, a pair of
// paths that some request path matches both of and a pair that none does, in
// either order.
func TestClaimsMeetEveryKindPair(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		a, b   Endpoint
		assert func(t *testing.T, met bool)
	}

	at := func(path string, match PathMatch) Endpoint {
		return op("scrty.a", path, match, OtherMethodsPassThrough, http.MethodGet)
	}
	exact := func(p string) Endpoint { return at(p, MatchExact) }
	segment := func(p string) Endpoint { return at(p, MatchSegment) }
	subtree := func(p string) Endpoint { return at(p, MatchSubtree) }
	template := func(p string) Endpoint { return at(p, MatchTemplate) }

	meet := func(t *testing.T, met bool) {
		t.Helper()
		assert.True(t, met, "some request path matches both")
	}
	apart := func(t *testing.T, met bool) {
		t.Helper()
		assert.False(t, met, "no request path matches both")
	}

	cases := []testCase{
		{"exact and exact, equal", exact("/a/b"), exact("/a/b"), meet},
		{"exact and exact, different", exact("/a/b"), exact("/a/c"), apart},
		{"exact and segment, one below", exact("/a/x"), segment("/a/{n}"), meet},
		{"exact and segment, the prefix itself", exact("/a"), segment("/a/{n}"), apart},
		{"exact and segment, a trailing slash on the prefix", exact("/a/"), segment("/a/{n}"), apart},
		{"exact and subtree, beneath", exact("/a/x/y"), subtree("/a/{rest...}"), meet},
		{"exact and subtree, the root itself", exact("/a"), subtree("/a/{rest...}"), meet},
		{"exact and subtree, beside", exact("/ab"), subtree("/a/{rest...}"), apart},
		{"exact and template, a literal for the parameter", exact("/a/x/b"), template("/a/{id}/b"), meet},
		{"exact and template, a different literal", exact("/a/x/c"), template("/a/{id}/b"), apart},
		{"exact and template, an empty segment for the parameter", exact("/a/"), template("/a/{id}"), apart},
		{"exact and template, the template's first segment", exact("/things"), template("/things/{id}/archive"), apart},
		{
			"exact and template, fewer segments than the template",
			exact("/things/x"), template("/things/{id}/archive"), apart,
		},
		{"segment and segment, one prefix", segment("/a/{n}"), segment("/a/{m}"), meet},
		{"segment and segment, different prefixes", segment("/a/{n}"), segment("/a/b/{m}"), apart},
		{"segment and subtree, the segment beneath", segment("/a/b/{n}"), subtree("/a/{rest...}"), meet},
		{"segment and subtree, the root one below", segment("/a/{n}"), subtree("/a/x/{rest...}"), meet},
		{"segment and subtree, the root two below", segment("/a/{n}"), subtree("/a/x/y/{rest...}"), apart},
		{"segment and template, the same shape", segment("/a/{n}"), template("/a/{id}"), meet},
		{"segment and template, a parameter for the prefix", segment("/a/{n}"), template("/{x}/{id}"), meet},
		{"segment and template, different counts", segment("/a/{n}"), template("/a/{id}/b"), apart},
		{"subtree and subtree, nested", subtree("/a/{rest...}"), subtree("/a/b/{rest...}"), meet},
		{"subtree and subtree, separate", subtree("/a/{rest...}"), subtree("/ab/{rest...}"), apart},
		{"subtree and template, the template beneath", subtree("/a/{rest...}"), template("/a/{id}/b"), meet},
		{"subtree and template, the root everything", subtree("/{rest...}"), template("/a/{id}"), meet},
		{
			"subtree and template, the root the template's path",
			subtree("/a/x/b/{rest...}"), template("/a/{id}/b"), meet,
		},
		{
			"subtree and template, the root deeper than the template",
			subtree("/a/x/b/c/{rest...}"), template("/a/{id}/b"), apart,
		},
		{"subtree and template, the root beside", subtree("/b/{rest...}"), template("/a/{id}/b"), apart},
		{"template and template, the same shape", template("/a/{id}/b"), template("/a/{x}/b"), meet},
		{"template and template, a parameter for a literal", template("/a/{id}/b"), template("/{x}/{y}/b"), meet},
		{"template and template, different literals", template("/a/{id}/b"), template("/a/{id}/c"), apart},
		{"template and template, literals differing in case", template("/a/{id}/b"), template("/a/{id}/B"), apart},
		{"template and template, different counts", template("/a/{id}"), template("/a/{id}/b"), apart},
		{"exact root and template, the parameter is never empty", exact("/"), template("/{id}"), apart},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ca, cb := claimOf(tc.a), claimOf(tc.b)

			t.Run("a,b", func(t *testing.T) {
				t.Parallel()
				tc.assert(t, claimsMeet(ca, cb))
			})
			t.Run("b,a", func(t *testing.T) {
				t.Parallel()
				tc.assert(t, claimsMeet(cb, ca))
			})
		})
	}
}
