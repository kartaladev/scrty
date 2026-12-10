package storekit_test

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/internal/storekit"
)

func TestHandoffBindingColumns(t *testing.T) {
	t.Parallel()

	digest := bytes.Repeat([]byte{0xab}, sha256.Size)

	type testCase struct {
		name    string
		binding oidc.HandoffBinding
		assert  func(t *testing.T, kind string, stored []byte, err error)
	}

	unbound := func(t *testing.T, kind string, stored []byte, err error) {
		t.Helper()
		require.ErrorIs(t, err, oidc.ErrHandoffUnbound)
		assert.Empty(t, kind)
		assert.Nil(t, stored)
	}

	cases := []testCase{
		{
			name:    "a cookie binding is stored as cookie and its own copy of the digest",
			binding: oidc.HandoffBinding{Kind: oidc.BindingCookie, Digest: digest},
			assert: func(t *testing.T, kind string, stored []byte, err error) {
				require.NoError(t, err)
				assert.Equal(t, "cookie", kind)
				require.Equal(t, digest, stored)
				assert.NotSame(t, &digest[0], &stored[0], "the column value must not alias the caller's digest")
			},
		},
		{
			name:    "a verifier binding is stored as verifier",
			binding: oidc.HandoffBinding{Kind: oidc.BindingVerifier, Digest: digest},
			assert: func(t *testing.T, kind string, stored []byte, err error) {
				require.NoError(t, err)
				assert.Equal(t, "verifier", kind)
				assert.Equal(t, digest, stored)
			},
		},
		{name: "the zero binding is unbound", binding: oidc.HandoffBinding{}, assert: unbound},
		{
			name:    "an unknown kind is unbound",
			binding: oidc.HandoffBinding{Kind: oidc.BindingVerifier + 1, Digest: digest}, assert: unbound,
		},
		{
			name:    "a 31-byte digest is unbound",
			binding: oidc.HandoffBinding{Kind: oidc.BindingCookie, Digest: digest[:sha256.Size-1]}, assert: unbound,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kind, stored, err := storekit.HandoffBindingColumns(tc.binding)
			tc.assert(t, kind, stored, err)
		})
	}
}

func TestHandoffBindingFromColumns(t *testing.T) {
	t.Parallel()

	digest := bytes.Repeat([]byte{0xcd}, sha256.Size)
	text := func(s string) *string { return &s }

	type testCase struct {
		name   string
		kind   *string
		digest []byte
		assert func(t *testing.T, got oidc.HandoffBinding)
	}

	cases := []testCase{
		{
			name: "cookie reads back as a cookie binding with its own copy of the digest",
			kind: text("cookie"), digest: digest,
			assert: func(t *testing.T, got oidc.HandoffBinding) {
				assert.Equal(t, oidc.BindingCookie, got.Kind)
				require.Equal(t, digest, got.Digest)
				assert.NotSame(t, &digest[0], &got.Digest[0], "the binding must not alias the scanned column")
				assert.True(t, got.Valid())
			},
		},
		{
			name: "verifier reads back as a verifier binding",
			kind: text("verifier"), digest: digest,
			assert: func(t *testing.T, got oidc.HandoffBinding) {
				assert.Equal(t, oidc.BindingVerifier, got.Kind)
				assert.True(t, got.Valid())
			},
		},
		{
			name: "a row stored before bindings existed reads back unbound",
			assert: func(t *testing.T, got oidc.HandoffBinding) {
				assert.Equal(t, oidc.HandoffBinding{}, got)
				assert.False(t, got.Valid())
			},
		},
		{
			name: "a kind this library never writes reads back unbound",
			kind: text("bearer"), digest: digest,
			assert: func(t *testing.T, got oidc.HandoffBinding) {
				assert.Equal(t, oidc.HandoffBinding{}, got)
			},
		},
		{
			name: "a short digest reads back as stored and is not Valid",
			kind: text("cookie"), digest: digest[:5],
			assert: func(t *testing.T, got oidc.HandoffBinding) {
				assert.Equal(t, oidc.BindingCookie, got.Kind)
				assert.False(t, got.Valid(), "redemption refuses it")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, storekit.HandoffBindingFromColumns(tc.kind, tc.digest))
		})
	}
}
