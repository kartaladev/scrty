package httpsec

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/kartaladev/scrty/session"
)

// TestExchange_MarkBearerSession pins the mark a built-in bearer leaves for
// the administration endpoints' session-bearer caller (Exchange.bearerSession):
// the session its resolution published, and nothing when the resolution handed
// a late credential on to the renewal endpoint and published none, a mark left
// earlier on the request included.
func TestExchange_MarkBearerSession(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// published is the request's Session once the bearer's resolution
		// returned; renewal the identifier it handed on, "" for none; earlier
		// a mark left before the bearer ran, nil for none.
		published, earlier *session.Session
		renewal            string

		// before is the renewal mark the request already carried when the
		// bearer's resolution began, "" for none: an enclosing run's.
		before string

		assert func(t *testing.T, mark, published *session.Session)
	}

	marksPublished := func(t *testing.T, mark, published *session.Session) {
		t.Helper()

		assert.Same(t, published, mark, "the session the bearer published is marked")
	}

	marksNothing := func(t *testing.T, mark, _ *session.Session) {
		t.Helper()

		assert.Nil(t, mark, "nothing is marked")
	}

	cases := []testCase{
		{name: "a published session", published: &session.Session{ID: "s-bearer"}, assert: marksPublished},
		{
			name: "a published session replaces an earlier mark", published: &session.Session{ID: "s-bearer"},
			earlier: &session.Session{ID: "s-earlier"}, assert: marksPublished,
		},
		{
			// An enclosing run left its own late credential on the request;
			// this resolution did not touch it and published a session.
			name: "a published session beside a renewal mark an enclosing run left", published: &session.Session{ID: "s-bearer"},
			renewal: "s-stale", before: "s-stale", assert: marksPublished,
		},
		{
			name: "a published session beside a stale renewal mark replaces an earlier mark", published: &session.Session{ID: "s-bearer"},
			earlier: &session.Session{ID: "s-earlier"}, renewal: "s-stale", before: "s-stale", assert: marksPublished,
		},
		{
			// The resolution handed on a different credential than the stale one.
			name: "a late credential handed on beside a stale renewal mark", published: &session.Session{ID: "s-earlier"},
			earlier: &session.Session{ID: "s-earlier-mark"}, renewal: "s-late", before: "s-stale", assert: marksNothing,
		},
		{name: "a late credential handed on to renewal", renewal: "s-late", assert: marksNothing},
		{
			// The session on the request is not the bearer's: an earlier
			// step's, which the deferred resolution left in place.
			name:      "a late credential handed on to renewal, beside an earlier session and mark",
			published: &session.Session{ID: "s-earlier"}, earlier: &session.Session{ID: "s-earlier-mark"},
			renewal: "s-late", assert: marksNothing,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ex := newScopeExchange(t)
			ex.Session = tc.published
			ex.bearerSession = tc.earlier
			ex.renewal = tc.renewal

			ex.markBearerSession(tc.before)

			tc.assert(t, ex.bearerSession, tc.published)
		})
	}
}
