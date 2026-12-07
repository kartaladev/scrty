package httpsec

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
)

// distinctTags is an If-Match list of n distinct strong tags, "1" to "n".
func distinctTags(n int) string {
	var b strings.Builder

	for i := 1; i <= n; i++ {
		if i > 1 {
			b.WriteString(", ")
		}

		b.WriteString(`"` + strconv.Itoa(i) + `"`)
	}

	return b.String()
}

// TestAdminStrongVersions pins what writeVersion needs of an If-Match list:
// none, one, or more than one distinct strong version, and the answer in time
// linear in the header however many distinct tags it holds.
func TestAdminStrongVersions(t *testing.T) {
	t.Parallel()

	// The header limit is ~1 MiB: a megabyte of distinct tags is the worst
	// case an administrator can send. The returned length is the deterministic
	// check that the scan stops at the second distinct version; the ceiling
	// only catches a gross regression, generous enough for -race on a loaded
	// machine.
	const (
		manyTags = 150_000
		ceiling  = 2 * time.Second
	)

	type testCase struct {
		name   string
		header string
		assert func(t *testing.T, versions []int64, err error)
	}

	cases := []testCase{
		{
			name:   "one strong tag is that version",
			header: `"3"`,
			assert: func(t *testing.T, versions []int64, err error) {
				require.NoError(t, err)
				assert.Equal(t, []int64{3}, versions)
			},
		},
		{
			name:   "the same version twice, strong or weak or below one, is still one",
			header: `"3", "3", W/"4", "0"`,
			assert: func(t *testing.T, versions []int64, err error) {
				require.NoError(t, err)
				assert.Equal(t, []int64{3}, versions)
			},
		},
		{
			name:   "weak tags and version zero name no version",
			header: `W/"3", "0"`,
			assert: func(t *testing.T, versions []int64, err error) {
				require.NoError(t, err)
				assert.Empty(t, versions)
			},
		},
		{
			name:   "two distinct strong versions are more than one",
			header: `"1", "2"`,
			assert: func(t *testing.T, versions []int64, err error) {
				require.NoError(t, err)
				assert.Equal(t, []int64{1, 2}, versions)
			},
		},
		{
			name:   "an element that is not a quoted version is malformed",
			header: `"1", three`,
			assert: func(t *testing.T, versions []int64, err error) {
				require.ErrorIs(t, err, ErrAdminMalformed)
				assert.Empty(t, versions)
			},
		},
		{
			name:   "many distinct strong tags stop at the second and cost a linear pass",
			header: distinctTags(manyTags),
			assert: func(t *testing.T, versions []int64, err error) {
				require.NoError(t, err)
				assert.Equal(t, 2, len(versions), "the scan has seen all it needs at the second distinct version") //nolint:testifylint // Len would print every version
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			start := time.Now()
			versions, err := strongVersions(tc.header)
			elapsed := time.Since(start)

			tc.assert(t, versions, err)
			assert.Less(t, elapsed, ceiling, "the scan is linear in the header")
		})
	}
}

// TestAdminIfMatchManyTags pins that judging a list of many distinct
// strong tags against the record's version is one linear pass.
func TestAdminIfMatchManyTags(t *testing.T) {
	t.Parallel()

	const (
		manyTags = 150_000
		ceiling  = 2 * time.Second
	)

	header := distinctTags(manyTags)

	start := time.Now()
	given := requireIfMatch(header)
	matched := parseIfMatch(header, manyTags)
	missed := parseIfMatch(header, manyTags+1)
	elapsed := time.Since(start)

	require.NoError(t, given)
	require.NoError(t, matched)
	require.ErrorIs(t, missed, admin.ErrStaleUpdate)
	assert.Less(t, elapsed, ceiling, "the header is judged in linear time")
}
