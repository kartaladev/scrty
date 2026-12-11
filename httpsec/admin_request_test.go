//go:generate mockgen -destination=charger_mock_test.go -package=httpsec -typed github.com/kartaladev/scrty/ratelimit Charger

package httpsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/ratelimit"
)

// adminBodyDst is what the body rows decode into: the exact names of the
// fields it accepts are its JSON tags.
type adminBodyDst struct {
	Name       string            `json:"name"`
	Count      int8              `json:"count"`
	Flag       bool              `json:"flag"`
	Attributes map[string]any    `json:"attributes"`
	Labels     map[string]string `json:"labels"`
	Start      time.Time         `json:"start"`
	Hidden     string            `json:"hidden"`
}

var adminBodyAllowed = []string{"name", "count", "flag", "attributes", "labels", "start"}

// headerAdded is a request with one more line of a header.
type headerAdded struct {
	Request
	name, value string
}

func (h headerAdded) HeaderValues(name string) []string {
	values := h.Request.HeaderValues(name)
	if strings.EqualFold(name, h.name) {
		values = append(slices.Clone(values), h.value)
	}

	return values
}

// bodyOverrun is a request that breaks the Body contract: it answers body
// whatever limit it is asked for.
type bodyOverrun struct {
	Request
	body []byte
}

func (b bodyOverrun) Body(int64) ([]byte, error) { return b.body, nil }

// bodyFails is a request whose Body fails with err, the consumer's own
// integration of the Request port.
type bodyFails struct {
	Request
	err error
}

func (b bodyFails) Body(int64) ([]byte, error) { return nil, b.err }

// adminCycle contains itself through Unwrap, and quotes secret in its text.
type adminCycle struct{}

func (*adminCycle) Error() string { return "zz-hostile-secret" }

func (c *adminCycle) Unwrap() error { return c }

// adminIsPanics panics whenever it is asked whether it is some other error.
type adminIsPanics struct{}

func (adminIsPanics) Error() string { return "zz-hostile-secret" }

func (adminIsPanics) Is(error) bool { panic("zz-hostile-secret") }

// adminUnwrapPanics is a link whose Unwrap panics.
type adminUnwrapPanics struct{}

func (adminUnwrapPanics) Error() string { return "zz-hostile-secret" }

func (adminUnwrapPanics) Unwrap() error { panic("zz-hostile-secret") }

// adminCaseDst has a field whose tag differs from the allowed name only in case.
type adminCaseDst struct {
	In string `json:"in"`
}

// adminUnmarshalerDst takes over its own decoding.
type adminUnmarshalerDst struct{ Name string }

func (*adminUnmarshalerDst) UnmarshalJSON([]byte) error { return nil }

// adminTextDst decodes from text.
type adminTextDst struct{ Name string }

func (*adminTextDst) UnmarshalText([]byte) error { return nil }

func adminRequestExchange(t *testing.T, method, contentType string, body string, query string) *Exchange {
	t.Helper()

	target := "/admin/users"
	if query != "" {
		target += "?" + query
	}

	r := httptest.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}

	return NewExchange(t.Context(), NewHTTPRequest(r), nil)
}

func TestAdminRequestHelpers(t *testing.T) {
	t.Parallel()

	t.Run("parseIfMatch", func(t *testing.T) {
		t.Parallel()

		type testCase struct {
			name    string
			header  string
			current int64
			assert  func(t *testing.T, err error)
		}

		matches := func(t *testing.T, err error) {
			t.Helper()
			require.NoError(t, err)
		}

		is := func(want error) func(t *testing.T, err error) {
			return func(t *testing.T, err error) {
				t.Helper()
				require.ErrorIs(t, err, want)
			}
		}

		cases := []testCase{
			{name: "one strong tag that matches", header: `"3"`, current: 3, assert: matches},
			{name: "zero is a version", header: `"0"`, current: 0, assert: matches},
			{name: "the largest version", header: `"` + strconv.FormatInt(math.MaxInt64, 10) + `"`, current: math.MaxInt64, assert: matches},
			{name: "surrounding whitespace", header: " \t\"3\"\t ", current: 3, assert: matches},
			{name: "a list matches on any strong tag", header: `"1", "3", "5"`, current: 3, assert: matches},
			{name: "a list without optional whitespace", header: `"1","3"`, current: 3, assert: matches},
			{name: "review focus 1: a strong tag beside a weak one at the same version", header: `"3", W/"3"`, current: 3, assert: matches},
			{name: "the weak tag first", header: `W/"3", "3"`, current: 3, assert: matches},
			{name: "empty list elements are ignored", header: `, ,"3",,`, current: 3, assert: matches},
			{name: "a comma inside a tag is part of it, so it is not decimal", header: `"3,4"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a stale strong tag", header: `"2"`, current: 3, assert: is(admin.ErrStaleUpdate)},
			{name: "a list with no match", header: `"1", "2"`, current: 3, assert: is(admin.ErrStaleUpdate)},
			{name: "a weak tag never matches", header: `W/"3"`, current: 3, assert: is(admin.ErrStaleUpdate)},
			{name: "only weak tags never match", header: `W/"3", W/"4"`, current: 3, assert: is(admin.ErrStaleUpdate)},
			{name: "a tag beyond the current version", header: `"4"`, current: 3, assert: is(admin.ErrStaleUpdate)},
			{name: "missing", header: "", current: 3, assert: is(ErrAdminPreconditionRequired)},
			{name: "blank", header: " \t ", current: 3, assert: is(ErrAdminPreconditionRequired)},
			{name: "only empty list elements", header: " , ,", current: 3, assert: is(ErrAdminPreconditionRequired)},
			{name: "star", header: `*`, current: 3, assert: is(ErrAdminPreconditionRequired)},
			{name: "star with whitespace", header: " * ", current: 3, assert: is(ErrAdminPreconditionRequired)},
			{name: "star beside a tag is not valid syntax", header: `*, "3"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a tag that is not decimal", header: `"abc"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "an empty tag", header: `""`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a signed tag", header: `"-1"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a plus sign", header: `"+3"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a leading zero is not canonical", header: `"03"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a hexadecimal tag", header: `"0x3"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a tag with a space inside", header: `"3 "`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a decimal point", header: `"3.0"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "overflowing int64", header: `"9223372036854775808"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "far beyond int64", header: `"` + strings.Repeat("9", 400) + `"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a weak tag that is not decimal is still malformed", header: `W/"abc"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "the whole header is judged: a malformed tag after a match", header: `"3", "abc"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "unquoted", header: `3`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "an unterminated quote", header: `"3`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a lone quote", header: `"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "junk after a tag", header: `"3" x`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "no comma between tags", header: `"3" "3"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a lower-case weak marker is not one", header: `w/"3"`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a weak marker with no tag", header: `W/`, current: 3, assert: is(ErrAdminMalformed)},
			{name: "a control byte inside a tag", header: "\"3\x01\"", current: 3, assert: is(ErrAdminMalformed)},
			{name: "a NUL byte", header: "\"3\"\x00", current: 3, assert: is(ErrAdminMalformed)},
			{name: "a negative current version never matches", header: `"0"`, current: -1, assert: is(admin.ErrStaleUpdate)},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				tc.assert(t, parseIfMatch(tc.header, tc.current))
			})
		}
	})

	t.Run("adminIfMatch", func(t *testing.T) {
		t.Parallel()

		type testCase struct {
			name   string
			lines  []string
			assert func(t *testing.T, header string)
		}

		cases := []testCase{
			{name: "no line", assert: func(t *testing.T, h string) { assert.Empty(t, strings.TrimSpace(h)) }},
			{name: "one line", lines: []string{`"3"`}, assert: func(t *testing.T, h string) {
				assert.NoError(t, parseIfMatch(h, 3))
			}},
			{name: "lines are one list: a later line can match", lines: []string{`"1"`, `"3"`}, assert: func(t *testing.T, h string) {
				assert.NoError(t, parseIfMatch(h, 3))
			}},
			{name: "lines are one list: a malformed later line is malformed", lines: []string{`"3"`, `junk`}, assert: func(t *testing.T, h string) {
				assert.ErrorIs(t, parseIfMatch(h, 3), ErrAdminMalformed)
			}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				r := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/admin/users/1", nil)
				for _, l := range tc.lines {
					r.Header.Add("If-Match", l)
				}

				tc.assert(t, adminIfMatch(NewExchange(t.Context(), NewHTTPRequest(r), nil)))
			})
		}
	})

	t.Run("decodeAdminBody", func(t *testing.T) {
		t.Parallel()

		const bodyLimit = 1024

		type testCase struct {
			name        string
			contentType string
			// secondType is a second Content-Type line, when set.
			secondType string
			body       string
			limit      int64
			dst        any
			allowed    []string
			// exactLimit uses limit as given, zero included; otherwise a zero
			// limit stands for the default.
			exactLimit bool
			// wrap replaces the request, to break its contract.
			wrap   func(Request) Request
			assert func(t *testing.T, dst *adminBodyDst, err error)
		}

		decoded := func(check func(t *testing.T, dst *adminBodyDst)) func(t *testing.T, dst *adminBodyDst, err error) {
			return func(t *testing.T, dst *adminBodyDst, err error) {
				t.Helper()
				require.NoError(t, err)
				check(t, dst)
			}
		}

		is := func(want error) func(t *testing.T, dst *adminBodyDst, err error) {
			return func(t *testing.T, _ *adminBodyDst, err error) {
				t.Helper()
				require.ErrorIs(t, err, want)
			}
		}

		// refusedNaming asserts a 422 refusal whose message names field and
		// never carries secret, the value the request sent.
		refusedNaming := func(field, secret string) func(t *testing.T, dst *adminBodyDst, err error) {
			return func(t *testing.T, _ *adminBodyDst, err error) {
				t.Helper()
				require.ErrorIs(t, err, ErrAdminFieldRefused)
				assert.ErrorContains(t, err, field)

				if secret != "" {
					assert.NotContains(t, err.Error(), secret)
				}
			}
		}

		// failedRead asserts a body that could not be read: malformed, with
		// none of the port's text in the error.
		failedRead := func(t *testing.T, _ *adminBodyDst, err error) {
			t.Helper()
			require.ErrorIs(t, err, ErrAdminMalformed)
			assert.NotContains(t, err.Error(), "zz-hostile-secret")
			assert.NotErrorIs(t, err, ErrAdminBodyTooLarge)
		}

		// wiring asserts a mistake of the caller: an error that matches none
		// of the client's refusals and answers 500.
		wiring := func(t *testing.T, _ *adminBodyDst, err error) {
			t.Helper()
			require.ErrorIs(t, err, ErrConfig)
			assert.NotErrorIs(t, err, ErrAdminFieldRefused)
			assert.NotErrorIs(t, err, ErrAdminMalformed)
			assert.Equal(t, http.StatusInternalServerError, StatusForError(err))
		}

		const ct = "application/json"

		cases := []testCase{
			{
				name: "a plain object", contentType: ct, body: `{"name":"ada","count":3,"flag":true}`,
				assert: decoded(func(t *testing.T, d *adminBodyDst) {
					assert.Equal(t, "ada", d.Name)
					assert.Equal(t, int8(3), d.Count)
					assert.True(t, d.Flag)
				}),
			},
			{
				name: "an empty object", contentType: ct, body: `{}`,
				assert: decoded(func(t *testing.T, d *adminBodyDst) { assert.Equal(t, adminBodyDst{}, *d) }),
			},
			{
				name: "surrounding JSON whitespace", contentType: ct, body: " \r\n\t{\"name\":\"ada\"}\n ",
				assert: decoded(func(t *testing.T, d *adminBodyDst) { assert.Equal(t, "ada", d.Name) }),
			},
			{
				name: "a charset parameter", contentType: "application/json; charset=utf-8", body: `{"name":"ada"}`,
				assert: decoded(func(t *testing.T, d *adminBodyDst) { assert.Equal(t, "ada", d.Name) }),
			},
			{
				name: "the media type is case-insensitive", contentType: "Application/JSON", body: `{"name":"ada"}`,
				assert: decoded(func(t *testing.T, d *adminBodyDst) { assert.Equal(t, "ada", d.Name) }),
			},
			{
				name: "nested attributes are the consumer's and come back unchanged", contentType: ct,
				body: `{"attributes":{"a":{"b":[1,2,{"c":null}]},"Dup":1,"Dup ":2}}`,
				assert: decoded(func(t *testing.T, d *adminBodyDst) {
					assert.Equal(t, map[string]any{
						"a":    map[string]any{"b": []any{1.0, 2.0, map[string]any{"c": nil}}},
						"Dup":  1.0,
						"Dup ": 2.0,
					}, d.Attributes)
				}),
			},
			{
				name: "an escaped key is its decoded name", contentType: ct, body: `{"\u006eame":"ada"}`,
				assert: decoded(func(t *testing.T, d *adminBodyDst) { assert.Equal(t, "ada", d.Name) }),
			},
			{name: "a repeated content type line is ambiguous", contentType: ct, secondType: "text/plain", body: `{"name":"ada"}`, assert: is(ErrAdminMediaType)},
			{name: "no content type", body: `{"name":"ada"}`, assert: is(ErrAdminMediaType)},
			{name: "form content type", contentType: "application/x-www-form-urlencoded", body: `name=ada`, assert: is(ErrAdminMediaType)},
			{name: "text content type", contentType: "text/plain", body: `{"name":"ada"}`, assert: is(ErrAdminMediaType)},
			{name: "a suffix type is not application/json", contentType: "application/problem+json", body: `{"name":"ada"}`, assert: is(ErrAdminMediaType)},
			{name: "an unparseable content type", contentType: "application/json; charset", body: `{"name":"ada"}`, assert: is(ErrAdminMediaType)},
			{name: "a prefix of the right type", contentType: "application/jsonx", body: `{"name":"ada"}`, assert: is(ErrAdminMediaType)},
			{name: "the media type is judged before the body", contentType: "text/plain", body: strings.Repeat("x", bodyLimit+1), assert: is(ErrAdminMediaType)},
			{
				name: "a body over the limit", contentType: ct, limit: 16, body: `{"name":"` + strings.Repeat("a", 64) + `"}`,
				assert: is(ErrAdminBodyTooLarge),
			},
			{
				name: "a body exactly at the limit", contentType: ct, limit: int64(len(`{"name":"ada"}`)), body: `{"name":"ada"}`,
				assert: decoded(func(t *testing.T, d *adminBodyDst) { assert.Equal(t, "ada", d.Name) }),
			},
			{
				name: "a body one byte over the limit", contentType: ct, limit: int64(len(`{"name":"ada"}`)) - 1, body: `{"name":"ada"}`,
				assert: is(ErrAdminBodyTooLarge),
			},
			{name: "a zero limit refuses rather than reads", contentType: ct, limit: 0, exactLimit: true, body: `{}`, assert: is(ErrAdminBodyTooLarge)},
			{name: "a negative limit refuses rather than reads", contentType: ct, limit: -1, body: `{}`, assert: is(ErrAdminBodyTooLarge)},
			{
				name: "a request that returns more than the limit it was given is too large", contentType: ct, limit: 16, body: `{}`,
				wrap:   func(r Request) Request { return bodyOverrun{Request: r, body: []byte("{}" + strings.Repeat(" ", 15))} },
				assert: is(ErrAdminBodyTooLarge),
			},
			{
				name: "a body error whose Unwrap returns itself is a failed read, and never hangs", contentType: ct,
				wrap:   func(r Request) Request { return bodyFails{Request: r, err: &adminCycle{}} },
				assert: failedRead,
			},
			{
				// Accepted, as at every site that reads a body's error itself: an
				// Is that panics for ErrRequestTooLarge passes the walk and
				// panics at the check, for the chain's panic handling to
				// answer. It neither hangs nor is read as a refusal.
				name: "a body error whose Is panics is the accepted panic, never a hang", contentType: ct,
				wrap: func(r Request) Request { return bodyFails{Request: r, err: adminIsPanics{}} },
				assert: func(t *testing.T, _ *adminBodyDst, err error) {
					t.Helper()
					require.ErrorContains(t, err, "decodeAdminBody panicked")
				},
			},
			{
				name: "a body error whose Unwrap panics is a failed read", contentType: ct,
				wrap:   func(r Request) Request { return bodyFails{Request: r, err: adminUnwrapPanics{}} },
				assert: failedRead,
			},
			{
				name: "a plain body error is a failed read that carries none of its text", contentType: ct,
				wrap:   func(r Request) Request { return bodyFails{Request: r, err: errors.New("zz-hostile-secret")} },
				assert: failedRead,
			},
			{
				name: "a body error that is the library's too-large sentinel is too large", contentType: ct,
				wrap:   func(r Request) Request { return bodyFails{Request: r, err: ErrRequestTooLarge} },
				assert: is(ErrAdminBodyTooLarge),
			},
			{
				name: "an allowed name whose only field differs in case is a wiring error", contentType: ct, body: `{"in":"x"}`,
				dst: &adminCaseDst{}, allowed: []string{"IN"},
				assert: wiring,
			},
			{
				name: "an allowed name that no field is tagged with is a wiring error", contentType: ct, body: `{"name":"x"}`,
				allowed: []string{"name", "nowhere"},
				assert:  wiring,
			},
			{
				name: "a field tagged -, or unexported, cannot be allowed", contentType: ct, body: `{"hidden":"x"}`,
				dst: &struct {
					Hidden string `json:"-"`
					hidden string //nolint:unused // the field under test
				}{}, allowed: []string{"hidden", "-"},
				assert: wiring,
			},
			{
				name: "an allowed name matching a tag exactly decodes, options after the comma ignored", contentType: ct, body: `{"in":"x"}`,
				dst: &struct {
					In string `json:"in,omitempty"`
				}{}, allowed: []string{"in"},
				assert: func(t *testing.T, _ *adminBodyDst, err error) { require.NoError(t, err) },
			},
			{
				name: "a dst with its own UnmarshalJSON is a wiring error", contentType: ct, body: `{"name":"x"}`,
				dst: &adminUnmarshalerDst{}, allowed: []string{"name"},
				assert: wiring,
			},
			{
				name: "a dst with UnmarshalText is a wiring error", contentType: ct, body: `{"name":"x"}`,
				dst: &adminTextDst{}, allowed: []string{"name"},
				assert: wiring,
			},
			{name: "an empty body", contentType: ct, body: ``, assert: is(ErrAdminMalformed)},
			{name: "a blank body", contentType: ct, body: " \n ", assert: is(ErrAdminMalformed)},
			{name: "a byte-order mark", contentType: ct, body: "\xef\xbb\xbf{\"name\":\"ada\"}", assert: is(ErrAdminMalformed)},
			{name: "an array", contentType: ct, body: `[{"name":"ada"}]`, assert: is(ErrAdminMalformed)},
			{name: "a string", contentType: ct, body: `"ada"`, assert: is(ErrAdminMalformed)},
			{name: "a number", contentType: ct, body: `3`, assert: is(ErrAdminMalformed)},
			{name: "null", contentType: ct, body: `null`, assert: is(ErrAdminMalformed)},
			{name: "a boolean", contentType: ct, body: `true`, assert: is(ErrAdminMalformed)},
			{name: "trailing junk", contentType: ct, body: `{"name":"ada"} x`, assert: is(ErrAdminMalformed)},
			{name: "a second object", contentType: ct, body: `{"name":"ada"}{"name":"eve"}`, assert: is(ErrAdminMalformed)},
			{name: "trailing comma", contentType: ct, body: `{"name":"ada",}`, assert: is(ErrAdminMalformed)},
			{name: "truncated", contentType: ct, body: `{"name":"ada"`, assert: is(ErrAdminMalformed)},
			{name: "single quotes", contentType: ct, body: `{'name':'ada'}`, assert: is(ErrAdminMalformed)},
			{name: "invalid UTF-8 in a value", contentType: ct, body: "{\"name\":\"a\xffb\"}", assert: is(ErrAdminMalformed)},
			{name: "invalid UTF-8 in a key", contentType: ct, body: "{\"na\xffme\":1}", assert: is(ErrAdminMalformed)},
			{
				name: "nesting at the bound", contentType: ct,
				body:   `{"attributes":` + strings.Repeat(`{"a":`, adminBodyMaxDepth-1) + `1` + strings.Repeat(`}`, adminBodyMaxDepth-1) + `}`,
				assert: decoded(func(t *testing.T, d *adminBodyDst) { assert.NotEmpty(t, d.Attributes) }),
			},
			{
				name: "nesting beyond the bound", contentType: ct, limit: 16384,
				body:   `{"attributes":` + strings.Repeat(`[`, 5000) + strings.Repeat(`]`, 5000) + `}`,
				assert: is(ErrAdminMalformed),
			},
			{
				name: "nesting beyond the bound by one", contentType: ct,
				body:   `{"attributes":` + strings.Repeat(`{"a":`, adminBodyMaxDepth) + `1` + strings.Repeat(`}`, adminBodyMaxDepth) + `}`,
				assert: is(ErrAdminMalformed),
			},
			{name: "an unknown field", contentType: ct, body: `{"nme":"ada"}`, assert: refusedNaming("nme", "")},
			{name: "a field the struct has but the endpoint does not accept", contentType: ct, body: `{"hidden":"zzz-secret"}`, assert: refusedNaming("hidden", "zzz-secret")},
			{name: "the value of a refused field is never named", contentType: ct, body: `{"password":"hunter2"}`, assert: refusedNaming("password", "hunter2")},
			{name: "a key given twice", contentType: ct, body: `{"name":"ada","name":"eve"}`, assert: refusedNaming("name", "eve")},
			{name: "a key given twice, second spelled by escape", contentType: ct, body: `{"name":"ada","\u006eame":"eve"}`, assert: refusedNaming("name", "eve")},
			{name: "a refused key given twice is refused", contentType: ct, body: `{"id":1,"id":2}`, assert: refusedNaming("id", "")},
			{
				name: "a key given twice inside attributes names attributes", contentType: ct,
				body: `{"attributes":{"tier":"basic","tier":"gold"}}`, assert: refusedNaming("attributes", "tier"),
			},
			{
				name: "a nested key given twice, second spelled by escape", contentType: ct,
				body: `{"attributes":{"tier":"basic","ti\u0065r":"gold"}}`, assert: refusedNaming("attributes", "tier"),
			},
			{
				name: "a key given twice in an object inside an array", contentType: ct,
				body: `{"attributes":{"rows":[{"a":1},{"k":1,"k":2}]}}`, assert: refusedNaming("attributes", "\"k\""),
			},
			{
				name: "a key given twice at depth three", contentType: ct,
				body: `{"attributes":{"x":{"y":{"z":1,"z":2}}}}`, assert: refusedNaming("attributes", "\"z\""),
			},
			{
				name: "the same key in sibling objects is not a repeat", contentType: ct,
				body: `{"attributes":{"a":{"k":1},"b":{"k":2},"rows":[{"k":1},{"k":2}]}}`,
				assert: decoded(func(t *testing.T, d *adminBodyDst) {
					assert.Contains(t, d.Attributes, "rows")
				}),
			},
			{
				name: "keys that differ only in case are two keys", contentType: ct,
				body: `{"attributes":{"tier":"basic","Tier":"gold"}}`,
				assert: decoded(func(t *testing.T, d *adminBodyDst) {
					assert.Equal(t, map[string]any{"tier": "basic", "Tier": "gold"}, d.Attributes)
				}),
			},
			{
				name: "review focus 2: keys differing in case name the unknown one", contentType: ct, body: `{"name":1,"Name":2}`,
				assert: func(t *testing.T, _ *adminBodyDst, err error) {
					t.Helper()
					require.ErrorIs(t, err, ErrAdminFieldRefused)
					assert.ErrorContains(t, err, `"Name"`)
					assert.NotContains(t, err.Error(), `"name"`)
				},
			},
			{name: "a key in another case alone is unknown", contentType: ct, body: `{"NAME":"ada"}`, assert: refusedNaming("NAME", "ada")},
			{name: "a mistyped value", contentType: ct, body: `{"name":42}`, assert: refusedNaming("name", "42")},
			{name: "a mistyped object for a scalar", contentType: ct, body: `{"flag":{"x":"zzz-secret"}}`, assert: refusedNaming("flag", "zzz-secret")},
			{name: "a value out of range", contentType: ct, body: `{"count":300}`, assert: refusedNaming("count", "300")},
			{name: "a fractional value for an integer", contentType: ct, body: `{"count":1.5}`, assert: refusedNaming("count", "1.5")},
			{name: "a string for a number", contentType: ct, body: `{"count":"zzz-secret"}`, assert: refusedNaming("count", "zzz-secret")},
			{name: "an integer beyond float range", contentType: ct, body: `{"count":1e400}`, assert: refusedNaming("count", "1e400")},
			{
				name: "an integer of four hundred digits", contentType: ct, body: `{"count":` + strings.Repeat("9", 400) + `}`,
				assert: refusedNaming("count", strings.Repeat("9", 20)),
			},
			{
				name: "a number beyond float range inside attributes names attributes only", contentType: ct,
				body: `{"attributes":{"zzz-nested-key":1e400}}`, assert: refusedNaming("attributes", "zzz-nested-key"),
			},
			{
				name: "a value its own type refuses names the field, never the value", contentType: ct, body: `{"start":"zzz-secret"}`,
				assert: refusedNaming("start", "zzz-secret"),
			},
			{
				name: "a nested key of a mistyped value is never named", contentType: ct, body: `{"labels":{"sk_live_SECRETKEY":1}}`,
				assert: refusedNaming("labels", "sk_live_SECRETKEY"),
			},
			{
				name: "a hostile field name is quoted and cut", contentType: ct, limit: 16384,
				body: `{"` + strings.Repeat("A", 5000) + "\\n\\u001b[31mforged" + `":1}`,
				assert: func(t *testing.T, _ *adminBodyDst, err error) {
					t.Helper()
					require.ErrorIs(t, err, ErrAdminFieldRefused)
					assert.Less(t, len(err.Error()), 400)
					assert.NotContains(t, err.Error(), "\n")
					assert.NotContains(t, err.Error(), "\x1b")
				},
			},
			{
				name: "an allowed name the struct lacks is a wiring error, not dropped", contentType: ct, body: `{"ghost":1}`,
				allowed: []string{"ghost"}, assert: wiring,
			},
			{
				name: "an empty allowlist refuses every field", contentType: ct, body: `{"name":"ada"}`,
				allowed: []string{}, assert: refusedNaming("name", "ada"),
			},
			{
				name: "a nil destination is a wiring error, not a request refusal", contentType: ct, body: `{}`,
				dst: (*adminBodyDst)(nil),
				assert: func(t *testing.T, _ *adminBodyDst, err error) {
					t.Helper()
					require.Error(t, err)
					assert.NotErrorIs(t, err, ErrAdminMalformed)
					assert.NotErrorIs(t, err, ErrAdminFieldRefused)
				},
			},
			{
				name: "a destination that is not a pointer to a struct is a wiring error", contentType: ct, body: `{}`,
				dst: new(int),
				assert: func(t *testing.T, _ *adminBodyDst, err error) {
					t.Helper()
					require.Error(t, err)
					assert.NotErrorIs(t, err, ErrAdminMalformed)
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				limit := tc.limit
				if limit == 0 && !tc.exactLimit {
					limit = bodyLimit
				}

				allowed := tc.allowed
				if allowed == nil {
					allowed = adminBodyAllowed
				}

				var dst adminBodyDst

				var target any = &dst
				if tc.dst != nil {
					target = tc.dst
				}

				ex := adminRequestExchange(t, http.MethodPost, tc.contentType, tc.body, "")
				if tc.wrap != nil {
					ex.Request = tc.wrap(ex.Request)
				}

				if tc.secondType != "" {
					ex.Request = headerAdded{Request: ex.Request, name: "Content-Type", value: tc.secondType}
				}

				// A hostile body error must not hang the read: the call is
				// guarded by a timeout of its own.
				done := make(chan error, 1)

				go func() {
					defer func() {
						if r := recover(); r != nil {
							done <- fmt.Errorf("decodeAdminBody panicked: %v", r)
						}
					}()

					done <- decodeAdminBody(ex, limit, target, allowed)
				}()

				select {
				case err := <-done:
					tc.assert(t, &dst, err)
				case <-time.After(3 * time.Second):
					require.FailNow(t, "decodeAdminBody hung")
				}
			})
		}
	})

	t.Run("chargeList", func(t *testing.T) {
		t.Parallel()

		// The charger is a strict double: a call a row does not expect, a
		// Refund above all, which the list budget must never make, fails the
		// row.
		type testCase struct {
			name   string
			actor  string
			noList bool
			window time.Duration
			expect func(m *MockCharger)
			ctx    func(ctx context.Context) context.Context
			assert func(t *testing.T, err error)
		}

		charges := func(exceeded bool, err error) func(m *MockCharger) {
			return func(m *MockCharger) {
				m.EXPECT().Charge(gomock.Any(), "adm-1").Return(ratelimit.Receipt{}, exceeded, err).Times(1)
			}
		}

		// unavailable asserts the fail-closed refusal: 503 through the
		// administration's own sentinel, never another feature's, and none of
		// the charger's text.
		unavailable := func(t *testing.T, err error) {
			t.Helper()
			require.ErrorIs(t, err, ErrAdminListUnavailable)
			assert.Equal(t, http.StatusServiceUnavailable, StatusForError(err))
			assert.NotErrorIs(t, err, ErrAdminListThrottled)
			assert.NotErrorIs(t, err, authenticate.ErrVerificationBusy, "the refusal names no other feature's sentinel")
			assert.NotContains(t, err.Error(), "10.0.0.7", "the backend's text stays out of the error")
		}

		cases := []testCase{
			{
				name: "within the budget", actor: "adm-1", window: time.Minute, expect: charges(false, nil),
				assert: func(t *testing.T, err error) { require.NoError(t, err) },
			},
			{
				name: "the budget is off", actor: "adm-1", noList: true,
				assert: func(t *testing.T, err error) { require.NoError(t, err) },
			},
			{
				name: "spent answers 429 carrying the window", actor: "adm-1", window: 90 * time.Second, expect: charges(true, nil),
				assert: func(t *testing.T, err error) {
					require.ErrorIs(t, err, ErrAdminListThrottled)
					assert.NotErrorIs(t, err, ErrAdminListUnavailable)
					assert.Equal(t, http.StatusTooManyRequests, StatusForError(err))

					value, ok := adminRetryAfter(err)
					require.True(t, ok)
					assert.Equal(t, "90", value)
					assert.NotContains(t, err.Error(), "adm-1")
				},
			},
			{
				name: "a charger that cannot decide fails closed with 503", actor: "adm-1", window: time.Minute,
				expect: charges(true, errors.New("dial tcp 10.0.0.7:6379: connection refused")),
				assert: unavailable,
			},
			{
				name: "an error with exceeded false still fails closed", actor: "adm-1", window: time.Minute,
				expect: charges(false, errors.New("boom")), assert: unavailable,
			},
			{
				name: "a backend outage reported through the limiter's sentinel is 503 too", actor: "adm-1", window: time.Minute,
				expect: charges(true, ratelimit.ErrBackendUnavailable), assert: unavailable,
			},
			{
				name: "a cancelled context is an undecided budget", actor: "adm-1", window: time.Minute,
				ctx: func(ctx context.Context) context.Context {
					cctx, cancel := context.WithCancel(ctx)
					cancel()

					return cctx
				},
				expect: func(m *MockCharger) {
					m.EXPECT().Charge(gomock.Any(), "adm-1").DoAndReturn(
						func(ctx context.Context, _ string) (ratelimit.Receipt, bool, error) {
							return ratelimit.Receipt{}, true, ctx.Err()
						}).Times(1)
				},
				assert: unavailable,
			},
			{
				name: "no actor is refused and nothing is charged to a shared key", actor: "", window: time.Minute,
				assert: func(t *testing.T, err error) { require.ErrorIs(t, err, admin.ErrNoActor) },
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				m := NewMockCharger(gomock.NewController(t))
				if tc.expect != nil {
					tc.expect(m)
				}

				a := &adminFeature{cfg: adminConfig{listWindow: tc.window}}
				if !tc.noList {
					a.list = m
				}

				ctx := t.Context()
				if tc.ctx != nil {
					ctx = tc.ctx(ctx)
				}

				ex := NewExchange(ctx, NewHTTPRequest(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/admin/users", nil)), nil)

				tc.assert(t, a.chargeList(ex, tc.actor))
			})
		}
	})

	t.Run("chargeList logs an undecided budget once per window", func(t *testing.T) {
		t.Parallel()

		type testCase struct {
			name string
			// advances is the time moved on before each failing listing.
			advances []time.Duration
			assert   func(t *testing.T, records []map[string]any)
		}

		cases := []testCase{
			{
				name: "one failure writes one record", advances: []time.Duration{0},
				assert: func(t *testing.T, records []map[string]any) {
					require.Len(t, records, 1)
					assert.NotContains(t, records[0], "suppressed")
				},
			},
			{
				name: "two failures within the window write one record", advances: []time.Duration{0, time.Second},
				assert: func(t *testing.T, records []map[string]any) { assert.Len(t, records, 1) },
			},
			{
				name: "a burst within the window writes one record", advances: []time.Duration{0, time.Second, time.Second, time.Second},
				assert: func(t *testing.T, records []map[string]any) { assert.Len(t, records, 1) },
			},
			{
				name:     "a failure after the window writes another carrying the count held back",
				advances: []time.Duration{0, time.Second, time.Minute},
				assert: func(t *testing.T, records []map[string]any) {
					require.Len(t, records, 2)
					assert.EqualValues(t, 1, records[1]["suppressed"])
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				var out bytes.Buffer

				fc := clockwork.NewFakeClock()

				chain, err := New(WithLogger(slog.New(slog.NewJSONHandler(&out, nil))), WithClock(fc))
				require.NoError(t, err)

				m := NewMockCharger(gomock.NewController(t))
				m.EXPECT().Charge(gomock.Any(), "adm-1").
					Return(ratelimit.Receipt{}, true, errors.New("dial tcp 10.0.0.7:6379: connection refused")).
					Times(len(tc.advances))

				a := &adminFeature{list: m, cfg: adminConfig{listWindow: time.Minute}}

				var got error

				run := chain.Assemble(func(ex *Exchange) error {
					got = a.chargeList(ex, "adm-1")

					return nil
				})

				for _, d := range tc.advances {
					fc.Advance(d)

					ex := NewExchange(t.Context(), NewHTTPRequest(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/admin/users", nil)), nil)
					require.NoError(t, run(ex))
					require.ErrorIs(t, got, ErrAdminListUnavailable)
				}

				var records []map[string]any

				for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
					var rec map[string]any
					if err := json.Unmarshal([]byte(line), &rec); err != nil {
						continue
					}

					if rec["msg"] == msgAdminListUndecided {
						records = append(records, rec)
					}
				}

				assert.NotContains(t, out.String(), "10.0.0.7", "the backend's text stays out of the log")
				assert.NotContains(t, out.String(), "adm-1", "the record names no administrator")
				tc.assert(t, records)
			})
		}
	})

	t.Run("parseForce", func(t *testing.T) {
		t.Parallel()

		type testCase struct {
			name   string
			values []string
			assert func(t *testing.T, force bool, err error)
		}

		is := func(want bool) func(t *testing.T, force bool, err error) {
			return func(t *testing.T, force bool, err error) {
				t.Helper()
				require.NoError(t, err)
				assert.Equal(t, want, force)
			}
		}

		refused := func(t *testing.T, force bool, err error) {
			t.Helper()
			require.ErrorIs(t, err, ErrAdminFieldRefused)
			assert.ErrorContains(t, err, "force")
			assert.False(t, force, "a refused value never forces")
		}

		cases := []testCase{
			{name: "absent (nil)", values: nil, assert: is(false)},
			{name: "absent (empty)", values: []string{}, assert: is(false)},
			{name: "true", values: []string{"true"}, assert: is(true)},
			{name: "false", values: []string{"false"}, assert: is(false)},
			{name: "empty value", values: []string{""}, assert: refused},
			{name: "one", values: []string{"1"}, assert: refused},
			{name: "zero", values: []string{"0"}, assert: refused},
			{name: "upper case", values: []string{"TRUE"}, assert: refused},
			{name: "capitalised", values: []string{"False"}, assert: refused},
			{name: "yes", values: []string{"yes"}, assert: refused},
			{name: "padded", values: []string{" true"}, assert: refused},
			{name: "repeated, same", values: []string{"true", "true"}, assert: refused},
			{name: "repeated, true then false", values: []string{"true", "false"}, assert: refused},
			{name: "repeated, false then true", values: []string{"false", "true"}, assert: refused},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				force, err := parseForce(tc.values)
				tc.assert(t, force, err)
			})
		}
	})
}
