package magiclink

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeBaseURL(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		raw    string
		assert func(t *testing.T, got string, err error)
	}

	same := func(want string) func(t *testing.T, got string, err error) {
		return func(t *testing.T, got string, err error) {
			require.NoError(t, err)
			assert.Equal(t, want, got)
		}
	}

	cases := []testCase{
		{name: "IPv6 loopback with a port", raw: "http://[::1]:8080", assert: same("http://[::1]:8080")},
		{name: "IPv6 loopback without a port", raw: "http://[::1]", assert: same("http://[::1]")},
		{name: "IPv4 loopback with a port", raw: "http://127.0.0.1:8080", assert: same("http://127.0.0.1:8080")},
		{name: "named host with a port", raw: "https://example.com:8443", assert: same("https://example.com:8443")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := normalizeBaseURL(tc.raw)
			tc.assert(t, got, err)
		})
	}
}
