package password_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/scrypt"

	"github.com/kartaladev/scrty/authenticate/password"
)

func TestMatch_ShortDerivedKeyRecordIsNotAVerifier(t *testing.T) {
	t.Parallel()

	const secret = "correct horse"

	argonEnc, err := password.NewArgon2idEncoder()
	require.NoError(t, err)

	scryptEnc, err := password.NewScryptEncoder()
	require.NoError(t, err)

	scryptRecord := func(t *testing.T, salt []byte, keyLen int) []byte {
		t.Helper()

		key, err := scrypt.Key([]byte(secret), salt, 1024, 1, 1, keyLen)
		require.NoError(t, err)

		return fmt.Appendf(nil, "scrypt$1024$1$1$%s$%s", rawB64(salt), rawB64(key))
	}

	argonRecord := func(salt []byte, keyLen uint32) []byte {
		key := argon2.IDKey([]byte(secret), salt, 1, 8, 1, keyLen)

		return fmt.Appendf(nil, "argon2id$8$1$1$%s$%s", rawB64(salt), rawB64(key))
	}

	type testCase struct {
		name   string
		enc    password.Encoder
		record func(t *testing.T) []byte
		assert func(t *testing.T, enc password.Encoder, record []byte)
	}

	refused := func(t *testing.T, enc password.Encoder, record []byte) {
		t.Helper()

		assert.False(t, enc.Recognizes(record), "a record below the floor is not recognised")
		assert.False(t, enc.Match(secret, record), "the password the record was derived from must not match")

		hits := 0

		for i := range 2000 {
			if enc.Match(fmt.Sprintf("wrong-%d", i), record) {
				hits++
			}
		}

		assert.Zero(t, hits, "a 1-byte key would let about 1 in 256 wrong passwords through")
	}

	salt16 := []byte("0123456789abcdef")

	cases := []testCase{
		{
			name:   "argon2id with a 1-byte key",
			enc:    argonEnc,
			record: func(*testing.T) []byte { return argonRecord(salt16, 1) },
			assert: refused,
		},
		{
			name:   "argon2id with a 4-byte salt",
			enc:    argonEnc,
			record: func(*testing.T) []byte { return argonRecord([]byte("abcd"), 32) },
			assert: refused,
		},
		{
			name:   "scrypt with a 1-byte key",
			enc:    scryptEnc,
			record: func(t *testing.T) []byte { return scryptRecord(t, salt16, 1) },
			assert: refused,
		},
		{
			name:   "scrypt with a 4-byte salt",
			enc:    scryptEnc,
			record: func(t *testing.T) []byte { return scryptRecord(t, []byte("abcd"), 32) },
			assert: refused,
		},
		{
			name:   "scrypt at the floor, a 16-byte key and an 8-byte salt, still verifies",
			enc:    scryptEnc,
			record: func(t *testing.T) []byte { return scryptRecord(t, []byte("01234567"), 16) },
			assert: func(t *testing.T, enc password.Encoder, record []byte) {
				assert.True(t, enc.Recognizes(record))
				assert.True(t, enc.Match(secret, record))
				assert.False(t, enc.Match("wrong", record))
			},
		},
		{
			name:   "argon2id at the floor, a 16-byte key and an 8-byte salt, verifies",
			enc:    argonEnc,
			record: func(*testing.T) []byte { return argonRecord(saltOf(8), 16) },
			assert: func(t *testing.T, enc password.Encoder, record []byte) {
				assert.True(t, enc.Recognizes(record))
				assert.True(t, enc.Match(secret, record))
				assert.False(t, enc.Match("wrong", record))
			},
		},
		{
			name:   "argon2id with a 15-byte key",
			enc:    argonEnc,
			record: func(*testing.T) []byte { return argonRecord(saltOf(16), 15) },
			assert: refused,
		},
		{
			name:   "argon2id with a 7-byte salt",
			enc:    argonEnc,
			record: func(*testing.T) []byte { return argonRecord(saltOf(7), 32) },
			assert: refused,
		},
		{
			name:   "argon2id at the ceiling, a 64-byte key and a 64-byte salt, verifies",
			enc:    argonEnc,
			record: func(*testing.T) []byte { return argonRecord(saltOf(64), 64) },
			assert: func(t *testing.T, enc password.Encoder, record []byte) {
				assert.True(t, enc.Recognizes(record))
				assert.True(t, enc.Match(secret, record))
				assert.False(t, enc.Match("wrong", record))
			},
		},
		{
			name:   "argon2id with a 65-byte key",
			enc:    argonEnc,
			record: func(*testing.T) []byte { return argonRecord(saltOf(16), 65) },
			assert: refused,
		},
		{
			name:   "argon2id with a 65-byte salt",
			enc:    argonEnc,
			record: func(*testing.T) []byte { return argonRecord(saltOf(65), 32) },
			assert: refused,
		},
		{
			name:   "scrypt with a 15-byte key",
			enc:    scryptEnc,
			record: func(t *testing.T) []byte { return scryptRecord(t, saltOf(16), 15) },
			assert: refused,
		},
		{
			name:   "scrypt with a 7-byte salt",
			enc:    scryptEnc,
			record: func(t *testing.T) []byte { return scryptRecord(t, saltOf(7), 32) },
			assert: refused,
		},
		{
			name:   "scrypt at the ceiling, a 64-byte key and a 64-byte salt, verifies",
			enc:    scryptEnc,
			record: func(t *testing.T) []byte { return scryptRecord(t, saltOf(64), 64) },
			assert: func(t *testing.T, enc password.Encoder, record []byte) {
				assert.True(t, enc.Recognizes(record))
				assert.True(t, enc.Match(secret, record))
				assert.False(t, enc.Match("wrong", record))
			},
		},
		{
			name:   "scrypt with a 65-byte key",
			enc:    scryptEnc,
			record: func(t *testing.T) []byte { return scryptRecord(t, saltOf(16), 65) },
			assert: refused,
		},
		{
			name:   "scrypt with a 65-byte salt",
			enc:    scryptEnc,
			record: func(t *testing.T) []byte { return scryptRecord(t, saltOf(65), 32) },
			assert: refused,
		},
		{
			name: "scrypt with a 1 MiB key is refused without deriving",
			enc:  scryptEnc,
			record: func(*testing.T) []byte {
				return fmt.Appendf(nil, "scrypt$1024$1$1$%s$%s", rawB64(salt16), rawB64(make([]byte, 1<<20)))
			},
			assert: func(t *testing.T, enc password.Encoder, record []byte) {
				start := time.Now()
				matched := enc.Match(secret, record)

				assert.False(t, matched)
				assert.False(t, enc.Recognizes(record))
				assert.Less(t, time.Since(start), 50*time.Millisecond, "the ceiling refuses before any derivation")
			},
		},
		{
			name: "scrypt with a 1 MiB salt is refused without deriving",
			enc:  scryptEnc,
			record: func(*testing.T) []byte {
				return fmt.Appendf(nil, "scrypt$1024$1$1$%s$%s", rawB64(make([]byte, 1<<20)), rawB64(make([]byte, 32)))
			},
			assert: func(t *testing.T, enc password.Encoder, record []byte) {
				assert.False(t, enc.Recognizes(record))
				assert.False(t, enc.Match(secret, record))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.enc, tc.record(t))
		})
	}
}

func rawB64(b []byte) string { return base64.RawStdEncoding.EncodeToString(b) }

func saltOf(n int) []byte { return bytes.Repeat([]byte{0x5a}, n) }
