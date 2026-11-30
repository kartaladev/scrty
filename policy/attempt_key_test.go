package policy_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/policy"
)

// isAccount asserts that k names the account id and no identifier.
func isAccount(t *testing.T, k policy.AttemptKey, id identity.UserID) {
	t.Helper()

	got, ok := k.Account()
	require.True(t, ok, "the key names an account")
	assert.Equal(t, id, got)
	_, isIdent := k.Identifier()
	assert.False(t, isIdent, "an account key names no identifier")
	assert.False(t, k.IsZero())
}

// isIdentifier asserts that k names the identifier s and no account.
func isIdentifier(t *testing.T, k policy.AttemptKey, s string) {
	t.Helper()

	got, ok := k.Identifier()
	require.True(t, ok, "the key names an identifier")
	assert.Equal(t, s, got)
	_, isAcct := k.Account()
	assert.False(t, isAcct, "an identifier key names no account")
	assert.False(t, k.IsZero())
}

// isZero asserts that k is no key at all.
func isZero(t *testing.T, k policy.AttemptKey) {
	t.Helper()

	assert.True(t, k.IsZero())
	assert.Equal(t, policy.AttemptKey{}, k)
	assert.Empty(t, k.String())
	_, isAcct := k.Account()
	assert.False(t, isAcct)
	_, isIdent := k.Identifier()
	assert.False(t, isIdent)
}

func TestAttemptKey(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		key    func() policy.AttemptKey
		assert func(t *testing.T, k policy.AttemptKey)
	}

	// roundTrips asserts that k's text parses back to k.
	roundTrips := func(t *testing.T, k policy.AttemptKey) {
		t.Helper()

		parsed, ok := policy.ParseAttemptKey(k.String())
		require.True(t, ok, "a key's text parses")
		assert.Equal(t, k, parsed)
		assert.True(t, parsed == k, "keys compare with ==")
	}

	cases := []testCase{
		{
			name: "account key names the account and round trips",
			key:  func() policy.AttemptKey { return policy.AccountKey("u-1") },
			assert: func(t *testing.T, k policy.AttemptKey) {
				isAccount(t, k, "u-1")
				assert.Equal(t, policy.AccountKeyPrefix+"u-1", k.String())
				assert.Equal(t, "user:u-1", k.String())
				roundTrips(t, k)
			},
		},
		{
			name: "identifier key names the identifier as given and round trips",
			key:  func() policy.AttemptKey { return policy.IdentifierKey("Ada@Example.com") },
			assert: func(t *testing.T, k policy.AttemptKey) {
				isIdentifier(t, k, "Ada@Example.com")
				assert.Equal(t, "name:Ada@Example.com", k.String(), "never folded")
				roundTrips(t, k)
			},
		},
		{
			name: "empty account is the zero key",
			key:  func() policy.AttemptKey { return policy.AccountKey("") },
			assert: func(t *testing.T, k policy.AttemptKey) {
				isZero(t, k)
			},
		},
		{
			name: "zero value is no key",
			key:  func() policy.AttemptKey { return policy.AttemptKey{} },
			assert: func(t *testing.T, k policy.AttemptKey) {
				isZero(t, k)
			},
		},
		{
			name: "empty identifier is a key of its own",
			key:  func() policy.AttemptKey { return policy.IdentifierKey("") },
			assert: func(t *testing.T, k policy.AttemptKey) {
				isIdentifier(t, k, "")
				assert.Equal(t, policy.IdentifierKeyPrefix, k.String())
				roundTrips(t, k)
			},
		},
		{
			name: "identifier shaped like an account key stays an identifier",
			key:  func() policy.AttemptKey { return policy.IdentifierKey("user:x") },
			assert: func(t *testing.T, k policy.AttemptKey) {
				isIdentifier(t, k, "user:x")
				assert.Equal(t, "name:user:x", k.String())
				assert.NotEqual(t, policy.AccountKey("x"), k)
				roundTrips(t, k)
			},
		},
		{
			name: "account and identifier of the same text differ",
			key:  func() policy.AttemptKey { return policy.AccountKey("ada") },
			assert: func(t *testing.T, k policy.AttemptKey) {
				assert.NotEqual(t, policy.IdentifierKey("ada"), k)
				assert.NotEqual(t, policy.IdentifierKey("ada").String(), k.String())
			},
		},
		{
			name: "keys work as map keys",
			key:  func() policy.AttemptKey { return policy.AccountKey("u-1") },
			assert: func(t *testing.T, k policy.AttemptKey) {
				m := map[policy.AttemptKey]int{k: 1, policy.IdentifierKey("u-1"): 2}
				assert.Equal(t, 1, m[policy.AccountKey("u-1")])
				assert.Equal(t, 2, m[policy.IdentifierKey("u-1")])
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.key())
		})
	}
}

func TestParseAttemptKey(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		text   string
		assert func(t *testing.T, k policy.AttemptKey, ok bool)
	}

	refused := func(t *testing.T, k policy.AttemptKey, ok bool) {
		t.Helper()

		assert.False(t, ok)
		isZero(t, k)
	}

	cases := []testCase{
		{
			name: "account text",
			text: "user:u-1",
			assert: func(t *testing.T, k policy.AttemptKey, ok bool) {
				require.True(t, ok)
				isAccount(t, k, "u-1")
			},
		},
		{
			name: "identifier text",
			text: "name:ada",
			assert: func(t *testing.T, k policy.AttemptKey, ok bool) {
				require.True(t, ok)
				isIdentifier(t, k, "ada")
			},
		},
		{
			name: "identifier text carrying the account prefix",
			text: "name:user:u-1",
			assert: func(t *testing.T, k policy.AttemptKey, ok bool) {
				require.True(t, ok)
				isIdentifier(t, k, "user:u-1")
			},
		},
		{
			name: "empty identifier",
			text: "name:",
			assert: func(t *testing.T, k policy.AttemptKey, ok bool) {
				require.True(t, ok)
				isIdentifier(t, k, "")
			},
		},
		{name: "bare username", text: "ada", assert: refused},
		{name: "empty string", text: "", assert: refused},
		{name: "unknown prefix", text: "email:ada@example.com", assert: refused},
		{name: "account prefix with no account", text: "user:", assert: refused},
		{name: "prefix differing in case", text: "USER:u-1", assert: refused},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			k, ok := policy.ParseAttemptKey(tc.text)
			tc.assert(t, k, ok)
		})
	}
}

func TestInput_AttemptKey(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		in     policy.Input
		assert func(t *testing.T, k policy.AttemptKey)
	}

	cases := []testCase{
		{
			name: "account set gives the account key",
			in:   policy.Input{Account: "u-1", Username: "ada"},
			assert: func(t *testing.T, k policy.AttemptKey) {
				assert.Equal(t, policy.AccountKey("u-1"), k)
			},
		},
		{
			name: "no account gives the identifier key of the username",
			in:   policy.Input{Username: "ada"},
			assert: func(t *testing.T, k policy.AttemptKey) {
				assert.Equal(t, policy.IdentifierKey("ada"), k)
			},
		},
		{
			name: "no account and an empty username gives the empty identifier key",
			in:   policy.Input{},
			assert: func(t *testing.T, k policy.AttemptKey) {
				assert.Equal(t, policy.IdentifierKey(""), k)
				assert.False(t, k.IsZero())
			},
		},
		{
			name: "username shaped like an account key stays an identifier",
			in:   policy.Input{Username: "user:u-1"},
			assert: func(t *testing.T, k policy.AttemptKey) {
				assert.Equal(t, policy.IdentifierKey("user:u-1"), k)
				assert.NotEqual(t, policy.AccountKey("u-1"), k)
			},
		},
		{
			name: "authenticated user does not stand in for the account",
			in:   policy.Input{User: "u-1", Username: "ada"},
			assert: func(t *testing.T, k policy.AttemptKey) {
				assert.Equal(t, policy.IdentifierKey("ada"), k)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.in.AttemptKey())
		})
	}
}
