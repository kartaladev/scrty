package pgschema

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLastHolderLockClass pins the protected-privilege lock to the two-key
// form, under a class of its own that the import lock does not share.
func TestLastHolderLockClass(t *testing.T) {
	t.Parallel()

	assert.Equal(t, fmt.Sprintf("%d::int4", lastHolderLockClass), lastHolderLockClassSQL)
	assert.NotEqual(t, ImportLockClass, lastHolderLockClass)
	assert.Contains(t, LockProtectedPrivilege,
		fmt.Sprintf("pg_advisory_xact_lock(%d::int4, hashtext($1::text))", lastHolderLockClass))
}

// TestUnicodeSpaceMatchesTrimSpace pins unicodeSpace to exactly the runes
// strings.TrimSpace trims, which the default authorizer judges a role name
// blank by.
func TestUnicodeSpaceMatchesTrimSpace(t *testing.T) {
	t.Parallel()

	got := map[rune]bool{' ': true, '\t': true, '\n': true, '\f': true, '\r': true, '\v': true}
	require.Contains(t, unicodeSpace, asciiSpace)
	for _, m := range regexp.MustCompile(`\\u([0-9A-Fa-f]{4})`).FindAllStringSubmatch(unicodeSpace, -1) {
		v, err := strconv.ParseInt(m[1], 16, 32)
		require.NoError(t, err)
		got[rune(v)] = true
	}

	want := map[rune]bool{}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if unicode.IsSpace(r) {
			want[r] = true
			assert.Empty(t, strings.TrimSpace(string(r)), "%U", r)
		}
	}
	assert.Equal(t, want, got)
}
