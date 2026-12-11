package jose_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/jose"
)

func TestCanonicalSegment(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		seg    string
		assert func(t *testing.T, seg string, canonical bool)
	}

	// canonical rows are also exactly what the strict standard decoder
	// re-encodes them to, so the verdict is the RFC's and not this package's.
	canonical := func(t *testing.T, seg string, got bool) {
		t.Helper()

		assert.True(t, got)
		raw, err := base64.RawURLEncoding.Strict().DecodeString(seg)
		require.NoError(t, err)
		assert.Equal(t, seg, base64.RawURLEncoding.EncodeToString(raw))
	}
	refused := func(t *testing.T, _ string, got bool) {
		t.Helper()

		assert.False(t, got)
	}
	// outsideAlphabet rows must be refused for a byte, not their length: at a
	// multiple of 4 the length rule and the unused bits accept any sextets,
	// so only the alphabet check can refuse them.
	outsideAlphabet := func(t *testing.T, seg string, got bool) {
		t.Helper()

		require.Zero(t, len(seg)%4, "the row's length would refuse it before its bytes are judged")
		assert.False(t, got)
	}

	cases := []testCase{
		{name: "the empty segment encodes zero bytes", seg: "", assert: canonical},
		{name: "length 2, low 4 bits clear", seg: "QQ", assert: canonical},
		{name: "length 3, low 2 bits clear", seg: "QUI", assert: canonical},
		{name: "length 4, no unused bits", seg: "QUJD", assert: canonical},
		{name: "length 6, low 4 bits clear", seg: "QUJDRA", assert: canonical},
		{name: "length 7, low 2 bits clear", seg: "QUJDREU", assert: canonical},
		{name: "every alphabet character in a length 4 multiple", seg: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", assert: canonical},
		{name: "a 342-character RS256 signature length", seg: base64.RawURLEncoding.EncodeToString(make([]byte, 256)), assert: canonical},

		{name: "length 1 decodes to nothing", seg: "Q", assert: refused},
		{name: "length 5 decodes to nothing", seg: "QUJDR", assert: refused},
		{name: "length 2, lowest unused bit set", seg: "QR", assert: refused},
		{name: "length 2, highest unused bit set", seg: "QY", assert: refused},
		{name: "length 2, every unused bit set", seg: "Q_", assert: refused},
		{name: "length 3, lowest unused bit set", seg: "QUJ", assert: refused},
		{name: "length 3, highest unused bit set", seg: "QUK", assert: refused},
		{name: "length 6, lowest unused bit set", seg: "QUJDRB", assert: refused},
		{name: "length 7, lowest unused bit set", seg: "QUJDREV", assert: refused},
		{name: "padding", seg: "QQ==", assert: outsideAlphabet},
		{name: "a single padding character", seg: "QUI=", assert: outsideAlphabet},
		{name: "the standard alphabet's plus", seg: "QU+D", assert: outsideAlphabet},
		{name: "the standard alphabet's slash", seg: "QU/D", assert: outsideAlphabet},
		{name: "a leading space", seg: " QUJ", assert: outsideAlphabet},
		{name: "a trailing newline", seg: "QUJ\n", assert: outsideAlphabet},
		{name: "an interior carriage return", seg: "QU\rJ", assert: outsideAlphabet},
		{name: "a dot", seg: "QU.D", assert: outsideAlphabet},
		{name: "a no-break space, two bytes", seg: "QU\u00a0", assert: outsideAlphabet},
		{name: "a NUL byte", seg: "QUJ\x00", assert: outsideAlphabet},
		{name: "a high byte that is not UTF-8", seg: "QUJ\xff", assert: outsideAlphabet},
		{name: "a long segment with one bad byte at the end", seg: strings.Repeat("A", 4095) + "*", assert: outsideAlphabet},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.seg, jose.CanonicalSegment(tc.seg))
		})
	}
}

// TestCanonicalSegmentAgreesWithStrictDecoding checks every last character at
// every residue against the standard library's strict decoder, so no unused
// bit pattern is left to a hand-picked row.
// Standalone: it sweeps the alphabet rather than listing rows.
func TestCanonicalSegmentAgreesWithStrictDecoding(t *testing.T) {
	t.Parallel()

	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for _, prefix := range []string{"", "Q", "QU", "QUJ"} {
		for i := range len(alphabet) {
			seg := prefix + string(alphabet[i])
			_, err := base64.RawURLEncoding.Strict().DecodeString(seg)
			assert.Equal(t, err == nil, jose.CanonicalSegment(seg), "segment %q", seg)
		}
	}
}

// TestCanonicalSegmentAllocatesNothing pins that the check costs an
// unauthenticated request no allocation. Not parallel: AllocsPerRun measures
// the whole process.
func TestCanonicalSegmentAllocatesNothing(t *testing.T) {
	seg := base64.RawURLEncoding.EncodeToString(make([]byte, 256))
	allocs := testing.AllocsPerRun(100, func() { _ = jose.CanonicalSegment(seg) })
	assert.Zero(t, allocs)
}
