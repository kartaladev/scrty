package mfamethodtest_test

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/test/mfamethodtest"
)

// TestTOTPMethod holds scrty's own TOTP method to the suite, over the memory
// store. It is the load-bearing run: the guard proves the suite can fail, this
// proves a correct method passes.
func TestTOTPMethod(t *testing.T) {
	t.Parallel()

	mfamethodtest.Run(t, mfamethodtest.Harness{
		New: func(t *testing.T) mfa.Method {
			m, err := mfa.NewTOTP(mfa.NewMemoryEnrolmentStore(), "mfamethodtest")
			require.NoError(t, err)

			return m
		},
		Enrol: func(t *testing.T, m mfa.Method, user identity.UserID) {
			totpMethod, ok := m.(*mfa.TOTP)
			require.True(t, ok, "the harness builds a *mfa.TOTP")

			prov, err := totpMethod.BeginEnrolment(t.Context(), user, "user@example.com")
			require.NoError(t, err)

			code, err := totp.GenerateCode(prov.Secret, time.Now())
			require.NoError(t, err)
			require.NoError(t, totpMethod.ConfirmEnrolment(t.Context(), user, code))
		},
	})
}
