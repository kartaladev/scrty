package httpsec

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestIsDefaultPathEncodingAgreesWithNetURL pins pathByteEscaped and
// isDefaultPathEncoding to net/url: for every byte, the path net/url writes
// for "/" and that byte is the one isDefaultPathEncoding takes for the
// default encoding. Should net/url change which bytes it escapes in a path,
// isUntouched would stop recognising a request-target net/http left as is.
func TestIsDefaultPathEncodingAgreesWithNetURL(t *testing.T) {
	t.Parallel()

	// Every byte is held to the same invariant; only the byte differs.
	for b := range 256 {
		path := "/" + string([]byte{byte(b)})
		escaped := (&url.URL{Path: path}).EscapedPath()

		assert.True(t, isDefaultPathEncoding(escaped, path),
			"net/url writes %q for byte %#02x, which isDefaultPathEncoding does not take for its default encoding",
			escaped, b)
	}
}
