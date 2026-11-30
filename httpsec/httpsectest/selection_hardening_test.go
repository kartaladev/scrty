package httpsectest

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
)

// undeclaredCase is one way a test selects a user its realm never declared.
// Each case names its own key, so the output of a child process shows which
// subtest raised which refusal.
type undeclaredCase struct {
	name string
	key  string
	// pick makes the bad selection on sub, the subtest's own testing.TB.
	pick func(sub testing.TB, realm *Realm, key string)
}

var undeclaredCases = []undeclaredCase{
	{
		name: "As",
		key:  "ghost-as",
		pick: func(sub testing.TB, realm *Realm, key string) {
			realm.As(sub, key, httptest.NewRequestWithContext(sub.Context(), http.MethodGet, mePath, nil))
		},
	},
	{
		name: "SelectionHeader",
		key:  "ghost-header",
		pick: func(sub testing.TB, realm *Realm, key string) { realm.SelectionHeader(sub, key) },
	},
	{
		name: "Context",
		key:  "ghost-context",
		pick: func(sub testing.TB, realm *Realm, key string) { realm.Context(sub, sub.Context(), key) },
	},
}

// parentMarker is what the child's parent test logs after its subtest, to show
// the parent went on running.
const parentMarker = "parent ran on after the subtest failed"

// TestRealm_UndeclaredSelectionFailsCallingTest pins spec "Selecting an
// undeclared user fails the calling test": the selection fails the subtest that
// made it, naming the key under that subtest's name, and the parent test is not
// stopped.
func TestRealm_UndeclaredSelectionFailsCallingTest(t *testing.T) {
	t.Parallel()

	type testCase struct {
		undeclaredCase
		assert func(t *testing.T, output string, failed bool)
	}

	cases := make([]testCase, 0, len(undeclaredCases))

	for _, uc := range undeclaredCases {
		cases = append(cases, testCase{
			undeclaredCase: uc,
			assert: func(t *testing.T, output string, failed bool) {
				assert.True(t, failed, "the child must fail, output:\n%s", output)

				// The refusal is logged under the failing subtest's own header,
				// and that subtest is the one reported failed.
				logged := regexp.MustCompile(`=== RUN +TestChild_UndeclaredSelection/` + uc.name +
					`\n[ \t]+[^\n]*` + regexp.QuoteMeta(uc.key))
				assert.Regexp(t, logged, output)
				assert.Contains(t, output, "--- FAIL: TestChild_UndeclaredSelection/"+uc.name)

				// FailNow ended the subtest, not the parent.
				assert.NotContains(t, output, "the subtest went on after its selection failed")
				assert.Contains(t, output, parentMarker)
			},
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			output, failed := runChild(t, "TestChild_UndeclaredSelection/"+tc.name)
			tc.assert(t, output, failed)
		})
	}
}

// TestChild_UndeclaredSelection is run by
// TestRealm_UndeclaredSelectionFailsCallingTest, once per case, each in a
// process of its own.
func TestChild_UndeclaredSelection(t *testing.T) {
	childOnly(t)

	realm := NewRealm(t, User("reader"))

	for _, tc := range undeclaredCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.pick(t, realm, tc.key)
			t.Log("the subtest went on after its selection failed")
		})
	}

	t.Log(parentMarker)
}

// TestRealm_ConcurrentSelections pins spec scenario "Concurrent selections do
// not leak": many goroutines select among a few users on one router, and each
// request runs as the user it selected, never as another request's.
func TestRealm_ConcurrentSelections(t *testing.T) {
	t.Parallel()

	users := []string{"ana", "ben", "cy"}

	realm := NewRealm(t, User(users[0]), User(users[1]), User(users[2]))
	router, _ := newGuardedRouter(t, realm)

	const requests = 200

	// The selections are made here, on the test goroutine, where a failure may
	// end the test.
	reqs := make([]*http.Request, requests)

	for i := range reqs {
		reqs[i] = realm.As(t, users[i%len(users)],
			httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil))
	}

	var wg sync.WaitGroup

	for i, req := range reqs {
		wg.Go(func() {
			key := users[i%len(users)]

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code, "request %d as %s", i, key)
			assert.Equal(t, key, rec.Header().Get(callerHeader), "request %d as %s saw another caller", i, key)
		})
	}

	wg.Wait()
}

// TestRealm_RefusalLogsNameNoSecret pins that a refusal by the realm leaks no
// selection token, credential or user key to what a consumer sees and logs: the
// surfaced error's text, the response body, and the log a consumer writes from
// that error.
func TestRealm_RefusalLogsNameNoSecret(t *testing.T) {
	t.Parallel()

	alice := &identity.Principal{ID: "alice", Username: "alice"}

	// refusal is a router, a request it refuses, the error the refusal must
	// be, and the secrets nothing a consumer sees may hold.
	type refusal struct {
		handler http.Handler
		req     *http.Request
		probe   *routeProbe
		want    error
		secrets []string
	}

	type testCase struct {
		name string
		// build returns what the realm refuses.
		build func(t *testing.T, logger *slog.Logger) refusal
	}

	// build wires a guarded router whose chain logs through logger.
	build := func(t *testing.T, logger *slog.Logger, realm *Realm, extra ...httpsec.Option) (http.Handler, *routeProbe) {
		return newGuardedRouter(t, realm, append(extra, httpsec.WithLogger(logger), httpsec.WithRefusalLogInterval(0))...)
	}

	cases := []testCase{
		{
			name: "closed",
			build: func(t *testing.T, logger *slog.Logger) refusal {
				var (
					handler http.Handler
					req     *http.Request
					probe   *routeProbe
					secrets []string
				)

				// The realm closes when its subtest ends; the request is sent after.
				t.Run("realm lives here", func(sub *testing.T) {
					realm := NewRealm(sub, User("zulu-closed"))
					handler, probe = build(sub, logger, realm)
					req = realm.As(sub, "zulu-closed",
						httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil))
					secrets = []string{realm.userTokens["zulu-closed"], "zulu-closed"}
				})

				return refusal{handler, req, probe, ErrRealmClosed, secrets}
			},
		},
		{
			name: "unknown",
			build: func(t *testing.T, logger *slog.Logger) refusal {
				realm := NewRealm(t, User("zulu-unknown"))
				other := NewRealm(t, User("zulu-other"))
				handler, probe := build(t, logger, realm)

				foreign := other.userTokens["zulu-other"]
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil)
				req.Header.Set(DefaultHeader, foreign)

				return refusal{handler, req, probe, ErrUnknownSelection,
					[]string{foreign, realm.userTokens["zulu-unknown"], "zulu-unknown", "zulu-other"}}
			},
		},
		{
			name: "conflict",
			build: func(t *testing.T, logger *slog.Logger) refusal {
				bearer, tok := bearerFor(t, alice)
				realm := NewRealm(t, User("zulu-conflict"))
				handler, probe := build(t, logger, realm, bearer)

				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, mePath, nil)
				req.Header.Set("Authorization", "Bearer "+tok)

				return refusal{handler, realm.As(t, "zulu-conflict", req), probe, ErrIdentityConflict,
					[]string{tok, realm.userTokens["zulu-conflict"], "zulu-conflict"}}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var buf bytes.Buffer

			logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

			got := tc.build(t, logger)

			rec := httptest.NewRecorder()
			got.handler.ServeHTTP(rec, got.req)

			require.Equal(t, http.StatusInternalServerError, rec.Code)
			require.ErrorIs(t, got.probe.surfaced(), got.want)

			// A consumer's error handler logs the error the chain surfaces; the
			// chain takes one handler and the probe holds it, so the same
			// logging is done here, from the error the probe recorded.
			logger.ErrorContext(t.Context(), "request refused", "error", got.probe.surfaced())

			// The refusal happened, and the log must hold it: an empty log would
			// pass the checks below for the wrong reason.
			require.NotEmpty(t, buf.String())

			// Uniform invariant: no secret in the surfaced error's text, the
			// response body, or the consumer's log of the refusal.
			for _, secret := range got.secrets {
				require.NotEmpty(t, secret)
				assert.NotContains(t, got.probe.surfaced().Error(), secret, "surfaced error")
				assert.NotContains(t, rec.Body.String(), secret, "response body")
				assert.NotContains(t, buf.String(), secret, "log")
			}
		})
	}
}

// TestWithHeader_RefusesEveryReservedName pins that every name on the reserved
// list fails construction, in its canonical and its lower-case spelling, with
// a message that names the header and says it is reserved and never carries a
// token.
func TestWithHeader_RefusesEveryReservedName(t *testing.T) {
	t.Parallel()

	// The names WithHeader documents as refused, written out here so that
	// dropping one from reservedHeaders fails this test instead of silently
	// shrinking it. A name added to reservedHeaders is covered too.
	documented := []string{
		"Authorization", "Proxy-Authorization", "Cookie",
		"Host", "Connection", "Content-Length", "Transfer-Encoding", "Te", "Trailer", "Upgrade", "Keep-Alive",
		"Forwarded",
	}

	names := slices.Clone(documented)

	for _, name := range reservedHeaders {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}

	type testCase struct {
		name   string
		header string
		// canonical is the name the refusal must carry.
		canonical string
	}

	// The forwarded family is matched by prefix, so it is written out by
	// example: any X-Forwarded-* name, in any case, is refused.
	cases := []testCase{
		{name: "X-Forwarded-Who", header: "X-Forwarded-Who", canonical: "X-Forwarded-Who"},
		{name: "x-forwarded-for in lower case", header: "x-forwarded-for", canonical: "X-Forwarded-For"},
		{name: "X-FORWARDED-HOST in upper case", header: "X-FORWARDED-HOST", canonical: "X-Forwarded-Host"},
		// Credentials the library itself reads: a DPoP proof and the default
		// CSRF token. The refusal names the canonical spelling.
		{name: "DPoP proof header", header: "DPoP", canonical: "Dpop"},
		{name: "dpop proof header in lower case", header: "dpop", canonical: "Dpop"},
		{name: "default CSRF token header", header: "X-CSRF-Token", canonical: "X-Csrf-Token"},
		{name: "x-csrf-token in lower case", header: "x-csrf-token", canonical: "X-Csrf-Token"},
	}

	for _, name := range names {
		cases = append(cases,
			testCase{name: name, header: name, canonical: name},
			testCase{name: strings.ToLower(name) + " in lower case", header: strings.ToLower(name), canonical: name},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := &survivingTB{}

			realm := NewRealm(rec, User("u"), WithHeader(tc.header))

			// Uniform invariant: construction fails, the realm is nil, and the
			// one failure names the header and says it is reserved.
			assert.Nil(t, realm)
			require.Len(t, rec.failures, 1)
			assert.Contains(t, rec.failures[0], `"`+tc.canonical+`"`)
			assert.Contains(t, rec.failures[0], "reserved")
		})
	}
}

// survivingTB is a recordingTB that also takes Cleanup, so a NewRealm that
// wrongly succeeds fails the assertions instead of panicking on the missing
// test it would register its cleanup with.
type survivingTB struct {
	recordingTB
}

func (*survivingTB) Cleanup(func()) {}
