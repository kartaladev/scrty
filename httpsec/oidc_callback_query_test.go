package httpsec

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseCallbackQuery(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		raw    string
		assert func(t *testing.T, values url.Values, err error)
	}

	// refused asserts the fixed refusal. Its text must quote no part of the
	// query, which holds the code and state, so it is pinned to the sentinel's
	// own text: anything a wrap added from the input, down to the offending
	// escape, would show. The raw input as a whole is checked too.
	refused := func(raw string) func(t *testing.T, values url.Values, err error) {
		return func(t *testing.T, values url.Values, err error) {
			t.Helper()
			require.ErrorIs(t, err, errMalformedCallbackQuery)
			assert.Equal(t, errMalformedCallbackQuery.Error(), err.Error(), "the refusal quotes no part of the query")
			assert.NotContains(t, err.Error(), raw)
			assert.Nil(t, values, "a malformed query yields no values to read past it")
		}
	}

	cases := []testCase{
		{
			name: "plain pairs are read",
			raw:  "code=c&state=s",
			assert: func(t *testing.T, values url.Values, err error) {
				require.NoError(t, err)
				assert.Equal(t, url.Values{"code": {"c"}, "state": {"s"}}, values)
			},
		},
		{
			name:   "a semicolon separator is refused",
			raw:    "a=1;b=2",
			assert: refused("a=1;b=2"),
		},
		{
			name:   "a semicolon inside a value is refused",
			raw:    "code=c&iss=https://evil.example;x",
			assert: refused("code=c&iss=https://evil.example;x"),
		},
		{
			name:   "a lone semicolon pair is refused",
			raw:    "code=c&;",
			assert: refused("code=c&;"),
		},
		{
			name:   "a raw hash is refused",
			raw:    "code=c&x=#&iss=https://evil.example",
			assert: refused("code=c&x=#&iss=https://evil.example"),
		},
		{
			name:   "a raw hash inside a value is refused",
			raw:    "state=a#b",
			assert: refused("state=a#b"),
		},
		{
			name: "an encoded hash is data, not a fragment",
			raw:  "state=a%23b",
			assert: func(t *testing.T, values url.Values, err error) {
				require.NoError(t, err)
				assert.Equal(t, []string{"a#b"}, values["state"])
			},
		},
		{
			name:   "an undecodable value is refused",
			raw:    "iss=%zz",
			assert: refused("iss=%zz"),
		},
		{
			name:   "an undecodable key is refused",
			raw:    "%zz=1",
			assert: refused("%zz=1"),
		},
		{
			name:   "a truncated escape is refused",
			raw:    "state=abc%2",
			assert: refused("state=abc%2"),
		},
		{
			name:   "a malformed pair after a valid repeated key is refused",
			raw:    "iss=https://a.example&iss=%zz",
			assert: refused("iss=https://a.example&iss=%zz"),
		},
		{
			name: "an empty query gives no values",
			raw:  "",
			assert: func(t *testing.T, values url.Values, err error) {
				require.NoError(t, err)
				assert.Empty(t, values)
			},
		},
		{
			name: "plus and percent-twenty both decode to a space",
			raw:  "state=a+b%20c",
			assert: func(t *testing.T, values url.Values, err error) {
				require.NoError(t, err)
				assert.Equal(t, []string{"a b c"}, values["state"])
			},
		},
		{
			name: "an encoded key name is read decoded",
			raw:  "i%73s=x",
			assert: func(t *testing.T, values url.Values, err error) {
				require.NoError(t, err)
				assert.Equal(t, []string{"x"}, values["iss"])
			},
		},
		{
			name: "an encoded semicolon is data, not a separator",
			raw:  "state=a%3Bb",
			assert: func(t *testing.T, values url.Values, err error) {
				require.NoError(t, err)
				assert.Equal(t, []string{"a;b"}, values["state"])
			},
		},
		{
			name: "a repeated key keeps every value in order",
			raw:  "iss=a&iss=b",
			assert: func(t *testing.T, values url.Values, err error) {
				require.NoError(t, err)
				assert.Equal(t, []string{"a", "b"}, values["iss"])
			},
		},
		{
			name: "empty pairs are skipped",
			raw:  "&a=1&&b=2&",
			assert: func(t *testing.T, values url.Values, err error) {
				require.NoError(t, err)
				assert.Equal(t, url.Values{"a": {"1"}, "b": {"2"}}, values)
			},
		},
		{
			name: "a bare key is present with an empty value",
			raw:  "code=c&iss",
			assert: func(t *testing.T, values url.Values, err error) {
				require.NoError(t, err)
				v, ok := values["iss"]
				require.True(t, ok, "a bare key is present")
				assert.Equal(t, []string{""}, v)
			},
		},
		{
			name: "only the first equals sign splits key from value",
			raw:  "state=a=b",
			assert: func(t *testing.T, values url.Values, err error) {
				require.NoError(t, err)
				assert.Equal(t, []string{"a=b"}, values["state"])
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			values, err := parseCallbackQuery(tc.raw)
			tc.assert(t, values, err)
		})
	}
}
