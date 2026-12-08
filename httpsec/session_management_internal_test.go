package httpsec

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/session"
)

// TestSignInDocuments pins the document builder both sign-in views share: the
// self-service view writes "current" on every entry, false included, exactly
// as before the builder was shared, and the administration view never writes
// it; every other member is the same in both, in the same order. The
// administration view writes both times in UTC; the self-service view writes
// them in the offset the store holds them in.
func TestSignInDocuments(t *testing.T) {
	t.Parallel()

	at := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	newer := id.MustParse("0190f0a0-0000-7000-8000-000000000001")
	older := id.MustParse("0190f0a0-0000-7000-8000-000000000002")

	list := func() []session.SignIn {
		return []session.SignIn{
			{Handle: older, CreatedAt: at, LastUsedAt: at, FirstFactor: factor.Password, Pending: session.MFAPending},
			{
				Handle: newer, CreatedAt: at, LastUsedAt: at.Add(time.Minute), FirstFactor: factor.Password,
				ClientIP: "203.0.113.5", UserAgent: "Laptop/2.0", Current: true,
			},
		}
	}

	// wib is a zone with an offset of its own: the times a store may hold.
	wib := time.FixedZone("WIB", 7*60*60)

	inWIB := func() []session.SignIn {
		return []session.SignIn{{
			Handle: newer, CreatedAt: at.In(wib), LastUsedAt: at.Add(time.Minute).In(wib), FirstFactor: factor.Password,
		}}
	}

	type testCase struct {
		name string
		// list, when set, is the sign-ins handed to the builder instead of list().
		list        func() []session.SignIn
		withCurrent bool
		assert      func(t *testing.T, encoded string)
	}

	cases := []testCase{
		{
			name:        "self-service: times stored in another zone keep their offset",
			list:        inWIB,
			withCurrent: true,
			assert: func(t *testing.T, encoded string) {
				t.Helper()

				assert.Contains(t, encoded, `"created_at":"2026-12-07T16:00:00+07:00"`)
				assert.Contains(t, encoded, `"last_used_at":"2026-12-07T16:01:00+07:00"`)
			},
		},
		{
			name: "administration: times stored in another zone are written in UTC",
			list: inWIB,
			assert: func(t *testing.T, encoded string) {
				t.Helper()

				assert.Contains(t, encoded, `"created_at":"2026-12-07T09:00:00Z"`)
				assert.Contains(t, encoded, `"last_used_at":"2026-12-07T09:01:00Z"`)
				assert.NotContains(t, encoded, "+07:00")
			},
		},
		{
			name:        "self-service: current on every entry, false included",
			withCurrent: true,
			assert: func(t *testing.T, encoded string) {
				t.Helper()

				assert.JSONEq(t, `[`+
					`{"handle":"`+newer.String()+`","created_at":"2026-12-07T09:00:00Z","last_used_at":"2026-12-07T09:01:00Z",`+
					`"first_factor":"password","pending":null,"current":true,"client_ip":"203.0.113.5","user_agent":"Laptop/2.0"},`+
					`{"handle":"`+older.String()+`","created_at":"2026-12-07T09:00:00Z","last_used_at":"2026-12-07T09:00:00Z",`+
					`"first_factor":"password","pending":"`+session.MFAPending.String()+`","current":false,"client_ip":"","user_agent":""}`+
					`]`, encoded)
			},
		},
		{
			name: "administration: no current member, the rest unchanged",
			assert: func(t *testing.T, encoded string) {
				t.Helper()

				assert.JSONEq(t, `[`+
					`{"handle":"`+newer.String()+`","created_at":"2026-12-07T09:00:00Z","last_used_at":"2026-12-07T09:01:00Z",`+
					`"first_factor":"password","pending":null,"client_ip":"203.0.113.5","user_agent":"Laptop/2.0"},`+
					`{"handle":"`+older.String()+`","created_at":"2026-12-07T09:00:00Z","last_used_at":"2026-12-07T09:00:00Z",`+
					`"first_factor":"password","pending":"`+session.MFAPending.String()+`","client_ip":"","user_agent":""}`+
					`]`, encoded)
				assert.NotContains(t, encoded, "current")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := list
			if tc.list != nil {
				in = tc.list
			}

			encoded, err := json.Marshal(signInDocuments(in(), tc.withCurrent))
			require.NoError(t, err)

			tc.assert(t, string(encoded))
		})
	}
}
