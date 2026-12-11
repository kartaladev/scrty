package httpsec

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
)

// TestSignInMetadata_KeepsACopy pins that the user agent a sign-in records is
// the chain's own copy: a framework may hand the header as a string that
// shares the request buffer, and the buffer is reused once the request ends.
func TestSignInMetadata_KeepsACopy(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		ua     string
		assert func(t *testing.T, stored string, buf []byte)
	}

	cases := []testCase{
		{
			name: "the source bytes are overwritten after the call",
			ua:   "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0",
			assert: func(t *testing.T, stored string, _ []byte) {
				assert.Equal(t, "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0", stored)
			},
		},
		{
			name: "an empty user agent stays empty",
			ua:   "",
			assert: func(t *testing.T, stored string, _ []byte) {
				assert.Empty(t, stored)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			buf := []byte(tc.ua)
			var shared string
			if len(buf) > 0 {
				// A string over the buffer's own memory, as a framework's
				// zero-copy header accessor returns one.
				shared = unsafe.String(&buf[0], len(buf)) //nolint:gosec // the point of the test: a string that aliases mutable bytes
			}

			ctx := withSignInUserAgent(t.Context(), shared)

			for i := range buf {
				buf[i] = 'X'
			}

			stored, _ := ctx.Value(signInUserAgentKey{}).(string)
			tc.assert(t, stored, buf)
		})
	}
}
