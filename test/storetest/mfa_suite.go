package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/id"
)

// mfaUser is the user most enrolment cases enrol. Its case and trailing space
// catch a store that folds or trims the reference.
const mfaUser identity.UserID = "Alice@Example.COM "

// pendingEnrolment returns the nth pending enrolment for user, carrying secret
// and begun on the enrolment generation suiteID(n).
func pendingEnrolment(user identity.UserID, secret string, n int) mfa.Enrolment {
	return mfa.Enrolment{
		User:       user,
		Secret:     []byte(secret),
		CreatedAt:  suiteStart.Add(time.Duration(n) * time.Minute),
		Generation: suiteID(n),
	}
}

// pendingOn returns the nth pending enrolment for user, carrying secret and
// begun on the enrolment generation gen.
func pendingOn(user identity.UserID, secret string, n int, gen id.ID) mfa.Enrolment {
	e := pendingEnrolment(user, secret, n)
	e.Generation = gen
	return e
}

// assertEnrolment requires the user's stored enrolment to be present and to
// equal want in every field: the ones mfa.EnrolmentStore writes, and the
// enrolment path's, which ProveDevice and Complete write and PutPending clears.
// An emailed code of nil and one of no bytes are both none.
func assertEnrolment(ctx context.Context, t *testing.T, s mfa.EnrolmentStore, want mfa.Enrolment) {
	t.Helper()

	got, ok, err := s.Get(ctx, want.User)
	require.NoError(t, err)
	require.True(t, ok, "the enrolment of %q must be present", want.User)
	assert.Equal(t, want.User, got.User, "the user reference must round-trip byte for byte")
	assert.Equal(t, want.Secret, got.Secret)
	assertTimeEqual(t, want.ConfirmedAt, got.ConfirmedAt, "ConfirmedAt")
	assert.Equal(t, want.LastStep, got.LastStep, "LastStep")
	assertTimeEqual(t, want.CreatedAt, got.CreatedAt, "CreatedAt")
	assert.Equal(t, want.Generation, got.Generation, "Generation")
	assertTimeEqual(t, want.DeviceProvenAt, got.DeviceProvenAt, "DeviceProvenAt")
	if len(want.EmailCode) == 0 {
		assert.Empty(t, got.EmailCode, "EmailCode must be none")
	} else {
		assert.Equal(t, want.EmailCode, got.EmailCode, "EmailCode")
	}
	assertTimeEqual(t, want.EmailCodeUntil, got.EmailCodeUntil, "EmailCodeUntil")
	assert.Equal(t, want.EmailCodeAttempts, got.EmailCodeAttempts, "EmailCodeAttempts")
	assert.Equal(t, want.VerifyAttempts, got.VerifyAttempts, "VerifyAttempts")
	assertTimeEqual(t, want.VerifyWindowUntil, got.VerifyWindowUntil, "VerifyWindowUntil")
}

// The charging window the verification-attempt cases use: the default limit
// and window, so a case reads as the TOTP method charges.
const (
	verifyLimit  = 5
	verifyWindow = 15 * time.Minute
)

// chargeVerify charges one TOTP verification attempt for mfaUser at at with
// the cases' limit and window, requires it to succeed, and returns the end of
// the window it was charged in.
func chargeVerify(ctx context.Context, t *testing.T, s mfa.EnrolmentStore, at time.Time) time.Time {
	t.Helper()

	until, ok, err := s.ChargeVerifyAttempt(ctx, mfaUser, at, verifyLimit, verifyWindow)
	require.NoError(t, err)
	require.True(t, ok, "a charge at %v must succeed", at)
	return until
}

// verifyAttemptCases are the enrolment suite's cases for charging and giving
// back TOTP verification attempts, each named after the scenario it proves.
func verifyAttemptCases() []suiteCase[mfa.EnrolmentStore] {
	return []suiteCase[mfa.EnrolmentStore]{
		{
			name: "The window ends at its end instant",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				confirmEnrolment(ctx, t, s, mfaUser, 1000)
				for range verifyLimit {
					until := chargeVerify(ctx, t, s, suiteStart)
					assertTimeEqual(t, suiteStart.Add(verifyWindow), until, "window end")
				}
				_, ok, err := s.ChargeVerifyAttempt(ctx, mfaUser, suiteStart.Add(14*time.Minute), verifyLimit, verifyWindow)
				require.NoError(t, err)
				assert.False(t, ok, "a sixth charge inside the window must be refused")

				until, ok, err := s.ChargeVerifyAttempt(ctx, mfaUser, suiteStart.Add(verifyWindow), verifyLimit, verifyWindow)
				require.NoError(t, err)
				require.True(t, ok, "a charge at the window's end instant opens a new window")
				assertTimeEqual(t, suiteStart.Add(2*verifyWindow), until, "new window end")

				got, _, err := s.Get(ctx, mfaUser)
				require.NoError(t, err)
				assert.Equal(t, 1, got.VerifyAttempts, "the new window counts one")
				assertTimeEqual(t, suiteStart.Add(2*verifyWindow), got.VerifyWindowUntil, "VerifyWindowUntil")
			},
		},
		{
			name: "A charge after an idle gap opens a window from the charge",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				confirmEnrolment(ctx, t, s, mfaUser, 1000)
				chargeVerify(ctx, t, s, suiteStart)

				at := suiteStart.Add(verifyWindow + 7*time.Minute)
				until := chargeVerify(ctx, t, s, at)
				assertTimeEqual(t, at.Add(verifyWindow), until, "window end")

				got, _, err := s.Get(ctx, mfaUser)
				require.NoError(t, err)
				assert.Equal(t, 1, got.VerifyAttempts, "the new window counts one")
				assertTimeEqual(t, at.Add(verifyWindow), got.VerifyWindowUntil, "VerifyWindowUntil")
			},
		},
		{
			name: "Pending enrolment is not charged",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				e := pendingEnrolment(mfaUser, "secret", 0)
				require.NoError(t, s.PutPending(ctx, e))

				_, ok, err := s.ChargeVerifyAttempt(ctx, mfaUser, suiteStart, verifyLimit, verifyWindow)
				require.NoError(t, err)
				assert.False(t, ok, "a pending enrolment is not charged")
				assertEnrolment(ctx, t, s, e)

				_, ok, err = s.ChargeVerifyAttempt(ctx, "nobody", suiteStart, verifyLimit, verifyWindow)
				require.NoError(t, err)
				assert.False(t, ok, "an absent enrolment is not charged")
				assertNotEnrolled(ctx, t, s, "nobody")
			},
		},
		{
			name: "The window end a charge returns is the one a give-back matches",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				confirmEnrolment(ctx, t, s, mfaUser, 1000)
				until := chargeVerify(ctx, t, s, preciseStart)
				assert.True(t, until.Equal(preciseStart.Add(verifyWindow).Truncate(time.Microsecond)),
					"window end is %v, want the charge instant plus the window, truncated to the microsecond", until)

				got, _, err := s.Get(ctx, mfaUser)
				require.NoError(t, err)
				assertTimeEqual(t, until, got.VerifyWindowUntil, "VerifyWindowUntil is the end the charge returned")
				assert.Equal(t, 1, got.VerifyAttempts)

				ok, err := s.RefundVerifyAttempt(ctx, mfaUser, until)
				require.NoError(t, err)
				assert.True(t, ok, "a give-back naming the returned window end must match")

				got, _, err = s.Get(ctx, mfaUser)
				require.NoError(t, err)
				assert.Zero(t, got.VerifyAttempts, "the give-back restores the count")
			},
		},
		{
			name: "Give-back in the window it was charged in",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				confirmEnrolment(ctx, t, s, mfaUser, 1000)
				until := chargeVerify(ctx, t, s, suiteStart)
				chargeVerify(ctx, t, s, suiteStart.Add(time.Minute))

				ok, err := s.RefundVerifyAttempt(ctx, mfaUser, until)
				require.NoError(t, err)
				assert.True(t, ok, "a give-back naming the current window must succeed")

				got, _, err := s.Get(ctx, mfaUser)
				require.NoError(t, err)
				assert.Equal(t, 1, got.VerifyAttempts, "the give-back lowers the count by one")
				assertTimeEqual(t, until, got.VerifyWindowUntil, "a give-back keeps the window")
			},
		},
		{
			name: "Give-back after the window was replaced",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				confirmEnrolment(ctx, t, s, mfaUser, 1000)
				first := chargeVerify(ctx, t, s, suiteStart)
				second := chargeVerify(ctx, t, s, suiteStart.Add(verifyWindow))

				ok, err := s.RefundVerifyAttempt(ctx, mfaUser, first)
				require.NoError(t, err)
				assert.False(t, ok, "a give-back naming a replaced window must be refused")

				got, _, err := s.Get(ctx, mfaUser)
				require.NoError(t, err)
				assert.Equal(t, 1, got.VerifyAttempts, "a refused give-back leaves the count")
				assertTimeEqual(t, second, got.VerifyWindowUntil, "a refused give-back leaves the window")
			},
		},
		{
			name: "Give-back at zero",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				confirmEnrolment(ctx, t, s, mfaUser, 1000)
				until := chargeVerify(ctx, t, s, suiteStart)
				ok, err := s.RefundVerifyAttempt(ctx, mfaUser, until)
				require.NoError(t, err)
				require.True(t, ok, "the charge must be given back once")

				ok, err = s.RefundVerifyAttempt(ctx, mfaUser, until)
				require.NoError(t, err)
				assert.False(t, ok, "a give-back with nothing charged must be refused")

				got, _, err := s.Get(ctx, mfaUser)
				require.NoError(t, err)
				assert.Zero(t, got.VerifyAttempts, "the count stays zero")
			},
		},
		{
			name: "A new begin clears the count",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				confirmEnrolment(ctx, t, s, mfaUser, 1000)
				for range 3 {
					chargeVerify(ctx, t, s, suiteStart)
				}
				require.NoError(t, s.Delete(ctx, mfaUser))

				// The begin is handed a count and a window, as a caller
				// replaying a read enrolment would, and keeps neither.
				given := pendingEnrolment(mfaUser, "secret-2", 2)
				given.VerifyAttempts = 3
				given.VerifyWindowUntil = suiteStart.Add(verifyWindow)
				require.NoError(t, s.PutPending(ctx, given))
				assertEnrolment(ctx, t, s, pendingEnrolment(mfaUser, "secret-2", 2))
			},
		},
	}
}

// assertNotEnrolled requires the store to hold no enrolment for user.
func assertNotEnrolled(ctx context.Context, t *testing.T, s mfa.EnrolmentStore, user identity.UserID) {
	t.Helper()

	got, ok, err := s.Get(ctx, user)
	require.NoError(t, err)
	assert.False(t, ok, "%q must not be enrolled", user)
	assert.Zero(t, got, "an absent enrolment is the zero value")
}

// confirmEnrolment begins and confirms an enrolment for user at step, and
// returns what the store should then hold.
func confirmEnrolment(
	ctx context.Context, t *testing.T, s mfa.EnrolmentStore, user identity.UserID, step int64,
) mfa.Enrolment {
	t.Helper()

	e := pendingEnrolment(user, "secret-of-"+string(user), 1)
	require.NoError(t, s.PutPending(ctx, e))
	at := suiteStart.Add(time.Hour)
	confirmed, err := s.Confirm(ctx, user, e.Generation, step, at)
	require.NoError(t, err)
	require.True(t, confirmed, "a pending enrolment must confirm")

	e.ConfirmedAt = at
	e.LastStep = step
	return e
}

// The instants and the code the device-proof cases write: a device proven at
// provenAt issues emailCode, good until codeUntil, and a charge at chargeAt
// finds it outstanding.
var (
	provenAt  = suiteStart.Add(time.Minute)
	chargeAt  = suiteStart.Add(2 * time.Minute)
	codeUntil = suiteStart.Add(10 * time.Minute)
	emailCode = []byte("314159")
)

// begunOn begins mfaUser's enrolment on generation gen and returns what the
// store should then hold.
func begunOn(ctx context.Context, t *testing.T, s mfa.EnrolmentStore, gen id.ID) mfa.Enrolment {
	t.Helper()

	e := pendingOn(mfaUser, "secret-1", 1, gen)
	require.NoError(t, s.PutPending(ctx, e))
	return e
}

// proveDevice proves the device of mfaUser's enrolment, begun by begunOn on
// gen, at step issuing code, requires the proof to succeed, and returns what
// the store should then hold. A nil code issues none, and no expiry with it.
func proveDevice(
	ctx context.Context, t *testing.T, s mfa.EnrolmentStore, gen id.ID, step int64, code []byte,
) mfa.Enrolment {
	t.Helper()

	var until time.Time
	if code != nil {
		until = codeUntil
	}
	proven, err := s.ProveDevice(ctx, mfaUser, gen, step, code, until, provenAt)
	require.NoError(t, err)
	require.True(t, proven, "the device of a pending enrolment on generation %v must prove", gen)

	e := pendingOn(mfaUser, "secret-1", 1, gen)
	e.LastStep, e.DeviceProvenAt = step, provenAt
	e.EmailCode, e.EmailCodeUntil = code, until
	return e
}

// refuseProof requires a device proof of mfaUser's enrolment on gen at step
// to be refused, naming the case.
func refuseProof(ctx context.Context, t *testing.T, s mfa.EnrolmentStore, gen id.ID, step int64, row string) {
	t.Helper()

	proven, err := s.ProveDevice(ctx, mfaUser, gen, step, []byte("999999"), codeUntil, provenAt)
	require.NoError(t, err)
	assert.False(t, proven, "%s: ProveDevice must report false", row)
}

// refuseCompletion requires a completion of mfaUser's enrolment on gen to be
// refused, naming the case.
func refuseCompletion(ctx context.Context, t *testing.T, s mfa.EnrolmentStore, gen id.ID, row string) {
	t.Helper()

	completed, err := s.Complete(ctx, mfaUser, gen, chargeAt)
	require.NoError(t, err)
	assert.False(t, completed, "%s: Complete must report false", row)
}

// refuseCharge requires a charge against mfaUser's emailed code on gen at at
// to be refused with a count of 0, naming the case.
func refuseCharge(ctx context.Context, t *testing.T, s mfa.EnrolmentStore, gen id.ID, at time.Time, row string) {
	t.Helper()

	count, charged, err := s.ChargeEmailCode(ctx, mfaUser, gen, at)
	require.NoError(t, err)
	assert.False(t, charged, "%s: ChargeEmailCode must report false", row)
	assert.Zero(t, count, "%s: a refused charge reports a count of 0", row)
}

// deviceProofCases hold a store to the security-state-stores requirement
// "Enrolment device proof, completion and emailed-code attempts are decided by
// the write": a device proof records its step, time, code and expiry only on
// the pending enrolment's current generation, once, at a later step; a
// completion confirms only a proven enrolment on its generation, once, clearing
// the code and keeping its expiry; a charge counts an attempt only against an
// outstanding, unexpired code on its generation, at most
// mfa.MaxEmailCodeAttempts times; and the nil generation matches nothing, even
// an enrolment stored without one. Every refused write changes nothing. The
// cases are sequential; RunCompleteRace, RunChargeRace and RunConfirmProofRace
// hold the same writes under contention.
func deviceProofCases() []suiteCase[mfa.EnrolmentStore] {
	g1, g2 := suiteID(1), suiteID(2)

	return []suiteCase[mfa.EnrolmentStore]{
		{
			name: "a proof on the current generation records its step, time, code and expiry, with no attempt charged",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begunOn(ctx, t, s, g1)
				e := proveDevice(ctx, t, s, g1, 1000, emailCode)

				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			name: "Device proof on a stale generation",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begunOn(ctx, t, s, g1)
				e := pendingOn(mfaUser, "secret-2", 2, g2)
				require.NoError(t, s.PutPending(ctx, e))

				refuseProof(ctx, t, s, g1, 1000, "Device proof on a stale generation")

				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			name: "Device proven twice",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begunOn(ctx, t, s, g1)
				e := proveDevice(ctx, t, s, g1, 1000, emailCode)

				refuseProof(ctx, t, s, g1, 1001, "Device proven twice")

				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			// A begin records no step, so the recorded step is 0: a proof at
			// 0 is at it, not after it.
			name: "a proof at a step not later than the recorded one is refused",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				e := begunOn(ctx, t, s, g1)

				refuseProof(ctx, t, s, g1, 0, "a proof at a step not later than the recorded one")

				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			name: "a proof on a confirmed enrolment is refused",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				e := begunOn(ctx, t, s, g1)
				at := suiteStart.Add(time.Hour)
				confirmed, err := s.Confirm(ctx, mfaUser, g1, 1000, at)
				require.NoError(t, err)
				require.True(t, confirmed)

				refuseProof(ctx, t, s, g1, 1001, "a proof on a confirmed enrolment")

				e.ConfirmedAt, e.LastStep = at, 1000
				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			// The zero identifier is what an enrolment begun outside the
			// enrolment path carries, and what a caller passes when it has
			// no generation. A durable store that writes it as a value (the
			// all-zero UUID) and compares it as one matches the two, and lets
			// such an enrolment be proven, completed and charged.
			//
			// Only the proof is really exercised here: the enrolment is
			// never proven, so Complete and ChargeEmailCode would refuse it
			// as unproven even on a store that matches the nil generation,
			// and their two refusals below pin only that nothing changes.
			// An adapter wanting them held to the nil generation too can
			// seed a proven enrolment with no generation through its
			// harness's Raw and complete and charge it with id.Nil.
			name: "nil generation",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				e := begunOn(ctx, t, s, id.Nil)

				refuseProof(ctx, t, s, id.Nil, 1000, "nil generation")
				assertEnrolment(ctx, t, s, e)
				refuseCompletion(ctx, t, s, id.Nil, "nil generation")
				assertEnrolment(ctx, t, s, e)
				refuseCharge(ctx, t, s, id.Nil, chargeAt, "nil generation")
				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			name: "Completion before device proof",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				e := begunOn(ctx, t, s, g1)

				refuseCompletion(ctx, t, s, g1, "Completion before device proof")

				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			name: "A newer begin invalidates an earlier proof",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begunOn(ctx, t, s, g1)
				proveDevice(ctx, t, s, g1, 1000, emailCode)
				e := pendingOn(mfaUser, "secret-2", 2, g2)
				require.NoError(t, s.PutPending(ctx, e))

				refuseCompletion(ctx, t, s, g1, "A newer begin invalidates an earlier proof")

				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			// The newer generation is proven here, so only the generation
			// named keeps the completion from confirming it.
			name: "a completion naming an earlier generation of a proven enrolment is refused",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begunOn(ctx, t, s, g1)
				require.NoError(t, s.PutPending(ctx, pendingOn(mfaUser, "secret-1", 1, g2)))
				e := proveDevice(ctx, t, s, g2, 1000, emailCode)

				refuseCompletion(ctx, t, s, g1, "a completion naming an earlier generation")

				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			name: "a completion on the proven generation confirms it once, clears the code and keeps its expiry",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begunOn(ctx, t, s, g1)
				e := proveDevice(ctx, t, s, g1, 1000, emailCode)

				completed, err := s.Complete(ctx, mfaUser, g1, chargeAt)
				require.NoError(t, err)
				require.True(t, completed, "a proven enrolment must complete on its generation")

				e.ConfirmedAt, e.EmailCode = chargeAt, nil
				assertEnrolment(ctx, t, s, e)

				refuseCompletion(ctx, t, s, g1, "a second completion")
				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			// "Concurrent charges against one code", one charge after another.
			name: "charges against one code count up to the cap and are then refused, the code kept",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begunOn(ctx, t, s, g1)
				e := proveDevice(ctx, t, s, g1, 1000, emailCode)

				for want := 1; want <= mfa.MaxEmailCodeAttempts; want++ {
					count, charged, err := s.ChargeEmailCode(ctx, mfaUser, g1, chargeAt)
					require.NoError(t, err)
					assert.True(t, charged, "charge %d of %d must succeed", want, mfa.MaxEmailCodeAttempts)
					assert.Equal(t, want, count, "the count after charge %d", want)
				}

				refuseCharge(ctx, t, s, g1, chargeAt, "a charge past the cap")

				e.EmailCodeAttempts = mfa.MaxEmailCodeAttempts
				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			name: "Expired code is not charged",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begunOn(ctx, t, s, g1)
				e := proveDevice(ctx, t, s, g1, 1000, emailCode)

				refuseCharge(ctx, t, s, g1, codeUntil.Add(time.Minute), "Expired code is not charged")

				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			// A code stops being accepted at its expiry, not after it.
			name: "Code charged at its expiry instant",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begunOn(ctx, t, s, g1)
				e := proveDevice(ctx, t, s, g1, 1000, emailCode)

				refuseCharge(ctx, t, s, g1, codeUntil, "Code charged at its expiry instant")

				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			name: "a charge with no code issued is refused",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begunOn(ctx, t, s, g1)
				e := proveDevice(ctx, t, s, g1, 1000, nil)

				refuseCharge(ctx, t, s, g1, chargeAt, "a charge with no code issued")

				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			// proveDevice leaves EmailCodeUntil at the zero time when code is
			// nil, so a charge refused there could be caught by the expiry
			// condition alone. Proving with an expiry that is still open at
			// chargeAt isolates the missing code: only "email_code IS NOT
			// NULL" can be refusing the charge below.
			name: "a charge after a proof that issued no code is refused",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begunOn(ctx, t, s, g1)
				proven, err := s.ProveDevice(ctx, mfaUser, g1, 1000, nil, codeUntil, provenAt)
				require.NoError(t, err)
				require.True(t, proven, "a proof issuing no code must still record the device proof")

				e := pendingOn(mfaUser, "secret-1", 1, g1)
				e.LastStep, e.DeviceProvenAt = 1000, provenAt
				e.EmailCodeUntil = codeUntil

				refuseCharge(ctx, t, s, g1, chargeAt, "a charge after a proof that issued no code")

				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			name: "a charge before device proof, or naming another generation, is refused",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				e := begunOn(ctx, t, s, g1)
				refuseCharge(ctx, t, s, g1, chargeAt, "a charge before device proof")
				assertEnrolment(ctx, t, s, e)

				e = proveDevice(ctx, t, s, g1, 1000, emailCode)
				refuseCharge(ctx, t, s, g2, chargeAt, "a charge naming another generation")
				assertEnrolment(ctx, t, s, e)
			},
		},
		{
			name: "a charge after completion is refused",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begunOn(ctx, t, s, g1)
				e := proveDevice(ctx, t, s, g1, 1000, emailCode)
				completed, err := s.Complete(ctx, mfaUser, g1, chargeAt)
				require.NoError(t, err)
				require.True(t, completed)

				refuseCharge(ctx, t, s, g1, chargeAt, "a charge after completion")

				e.ConfirmedAt, e.EmailCode = chargeAt, nil
				assertEnrolment(ctx, t, s, e)
			},
		},
	}
}

// The enrolment suite's cases that hold the begin and the confirmation to the
// enrolment path, seeding with ProveDevice.
const (
	newGenerationCase        = "A new pending enrolment starts a new generation"
	confirmKeepsStepCase     = "Confirmation keeps a later device-proof step"
	confirmRefusedNoCodeCase = "Confirmation refused after a device proof with no emailed code"
	confirmRefusedDeadCase   = "Confirmation refused when the emailed code has expired or run out of attempts"
	proofOnConfirmedCase     = "Device proof on a confirmed enrolment"
)

// assertNewGeneration is the case newGenerationCase: a begin over a proven
// enrolment whose code took a charge reads back on the new generation with no
// device proof, no code, no expiry and no attempts.
//
//nolint:revive // context-as-argument: the table-test assert signature puts t before ctx.
func assertNewGeneration(
	t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock,
) {
	begunOn(ctx, t, s, suiteID(1))
	proveDevice(ctx, t, s, suiteID(1), 1000, emailCode)
	_, charged, err := s.ChargeEmailCode(ctx, mfaUser, suiteID(1), chargeAt)
	require.NoError(t, err)
	require.True(t, charged, "the proven code must take a charge")

	next := pendingOn(mfaUser, "secret-2", 2, suiteID(2))
	require.NoError(t, s.PutPending(ctx, next))

	assertEnrolment(ctx, t, s, next)
}

// refuseConfirmation requires a confirmation of mfaUser's enrolment on gen, at
// step and at, to be refused, naming the case.
func refuseConfirmation(
	ctx context.Context, t *testing.T, s mfa.EnrolmentStore, gen id.ID, step int64, at time.Time, row string,
) {
	t.Helper()

	confirmed, err := s.Confirm(ctx, mfaUser, gen, step, at)
	require.NoError(t, err)
	assert.False(t, confirmed, "%s: Confirm must report false", row)
}

// assertConfirmKeepsStep is the case confirmKeepsStepCase: a confirmation at a
// step earlier than the device proof's is refused while the emailed code is
// live and after it expires, changing nothing, so the proof's step, time and
// code stay as they were. Completing the path leaves that step spent.
//
//nolint:revive // context-as-argument: the table-test assert signature puts t before ctx.
func assertConfirmKeepsStep(
	t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock,
) {
	begunOn(ctx, t, s, suiteID(1))
	e := proveDevice(ctx, t, s, suiteID(1), 1001, emailCode)

	for _, at := range []time.Time{chargeAt, codeUntil.Add(time.Minute)} {
		refuseConfirmation(ctx, t, s, suiteID(1), 1000, at, confirmKeepsStepCase)
		assertEnrolment(ctx, t, s, e)
	}

	completed, err := s.Complete(ctx, mfaUser, suiteID(1), chargeAt)
	require.NoError(t, err)
	require.True(t, completed, "the refused confirmation must leave the proof completable")

	accepted, err := s.AcceptStep(ctx, mfaUser, suiteID(1), 1001)
	require.NoError(t, err)
	assert.False(t, accepted, "the device-proof step 1001 is spent and must not be accepted again")
}

// assertConfirmRefusedNoCode is the case confirmRefusedNoCodeCase: a proof with
// email confirmation off blocks a confirmation as one that issued a code does.
//
//nolint:revive // context-as-argument: the table-test assert signature puts t before ctx.
func assertConfirmRefusedNoCode(
	t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock,
) {
	begunOn(ctx, t, s, suiteID(1))
	e := proveDevice(ctx, t, s, suiteID(1), 1001, nil)

	refuseConfirmation(ctx, t, s, suiteID(1), 1002, chargeAt, confirmRefusedNoCodeCase)

	assertEnrolment(ctx, t, s, e)
}

// assertConfirmRefusedDeadCode is the case confirmRefusedDeadCase: a code that
// can no longer be redeemed still blocks a confirmation, or a stale read would
// walk round the mailbox proof by waiting for the code to die. The code dies by
// its attempts, by both, and by its expiry alone.
//
//nolint:revive // context-as-argument: the table-test assert signature puts t before ctx.
func assertConfirmRefusedDeadCode(
	t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock,
) {
	afterExpiry := codeUntil.Add(time.Minute)

	begunOn(ctx, t, s, suiteID(1))
	spent := proveDevice(ctx, t, s, suiteID(1), 1001, emailCode)
	for range mfa.MaxEmailCodeAttempts {
		_, charged, err := s.ChargeEmailCode(ctx, mfaUser, suiteID(1), chargeAt)
		require.NoError(t, err)
		require.True(t, charged, "the code must take every attempt it allows")
	}
	spent.EmailCodeAttempts = mfa.MaxEmailCodeAttempts

	refuseConfirmation(ctx, t, s, suiteID(1), 1002, chargeAt, "out of attempts, unexpired")
	assertEnrolment(ctx, t, s, spent)

	refuseConfirmation(ctx, t, s, suiteID(1), 1002, afterExpiry, "out of attempts and expired")
	assertEnrolment(ctx, t, s, spent)

	begunOn(ctx, t, s, suiteID(2))
	expired := proveDevice(ctx, t, s, suiteID(2), 1001, emailCode)

	refuseConfirmation(ctx, t, s, suiteID(2), 1002, afterExpiry, "expired, with attempts left")
	assertEnrolment(ctx, t, s, expired)
}

// assertProofOnConfirmed is the case proofOnConfirmedCase: the other order of
// the confirmation and the proof, where the proof is the write refused, leaving
// no proof and no code on the confirmed enrolment.
//
//nolint:revive // context-as-argument: the table-test assert signature puts t before ctx.
func assertProofOnConfirmed(
	t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock,
) {
	confirmed := confirmEnrolment(ctx, t, s, mfaUser, 1000)

	refuseProof(ctx, t, s, confirmed.Generation, 1001, proofOnConfirmedCase)

	assertEnrolment(ctx, t, s, confirmed)
}

// RunEnrolmentStoreSuite checks an mfa.EnrolmentStore against the contract
// the TOTP method relies on: an absent enrolment is reported as absent, never
// as an error; a begin is stored pending with no step spent, whatever it is
// given; a pending enrolment is replaced by the next begin, and a
// confirmed one is never replaced; Confirm succeeds once and records its time
// and step; AcceptStep succeeds only on a confirmed enrolment and only for a
// step strictly after the recorded one; Confirm and AcceptStep write only on
// the generation they name, so neither lands on an enrolment a later begin or
// a re-enrolment replaced, and naming no generation writes nothing; users are
// matched byte for byte; and
// deleting is not an error when there is nothing to delete.
//
// It also holds the store to charging TOTP verification attempts: only a
// confirmed enrolment is charged; a window ends at its end instant, and a
// charge then opens a new one counting one; a give-back lowers the count only
// in the window it names and never below zero; and a begin starts with no
// count and no window. That at most the limit of concurrent charges succeed
// is RunVerifyChargeRace's to prove.
//
// It holds the store to the enrolment path too: a begin starts a new
// generation and clears the device proof, the emailed code, its expiry and its
// attempts; a confirmation of a proven enrolment is refused and changes
// nothing, whether the proof issued a code or not and whatever became of that
// code; a proof of a confirmed enrolment is refused; and ProveDevice, Complete
// and ChargeEmailCode each decide by their write (deviceProofCases). Every
// case runs on every store.
//
// newStore is called once per case and must return an empty store. The store
// takes every instant from its caller, so it needs no clock.
func RunEnrolmentStoreSuite(t *testing.T, newStore func(t *testing.T) mfa.EnrolmentStore) {
	t.Helper()

	cases := []suiteCase[mfa.EnrolmentStore]{
		{
			name: "a user with no enrolment is absent, without an error",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				assertNotEnrolled(ctx, t, s, mfaUser)
			},
		},
		{
			// A begin starts unconfirmed with no step spent whatever it is
			// handed, so a caller cannot begin an enrolment already confirmed.
			name: "a begin is stored pending with no step spent, whatever confirmation and step it is given",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				given := pendingEnrolment(mfaUser, "secret-1", 1)
				given.ConfirmedAt = suiteStart.Add(time.Hour)
				given.LastStep = 1000
				require.NoError(t, s.PutPending(ctx, given))

				assertEnrolment(ctx, t, s, pendingEnrolment(mfaUser, "secret-1", 1))
			},
		},
		{
			// Replacing a pending enrolment is a store's other write path, and
			// it starts afresh as a first begin does.
			name: "a second begin while pending replaces it, pending with no step spent whatever it is given",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				require.NoError(t, s.PutPending(ctx, pendingEnrolment(mfaUser, "secret-1", 1)))

				given := pendingEnrolment(mfaUser, "secret-2", 2)
				given.ConfirmedAt = suiteStart.Add(time.Hour)
				given.LastStep = 1000
				require.NoError(t, s.PutPending(ctx, given))

				assertEnrolment(ctx, t, s, pendingEnrolment(mfaUser, "secret-2", 2))
			},
		},
		{
			name: "a begin over a confirmed enrolment is refused and leaves it unchanged",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				confirmed := confirmEnrolment(ctx, t, s, mfaUser, 1000)

				err := s.PutPending(ctx, pendingEnrolment(mfaUser, "attacker-secret", 2))
				require.ErrorIs(t, err, mfa.ErrAlreadyEnrolled)

				assertEnrolment(ctx, t, s, confirmed)
			},
		},
		{
			name: "confirming records its time and step, and a second confirm is refused",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				confirmed := confirmEnrolment(ctx, t, s, mfaUser, 1000)
				assertEnrolment(ctx, t, s, confirmed)

				again, err := s.Confirm(ctx, mfaUser, confirmed.Generation, 2000, suiteStart.Add(2*time.Hour))
				require.NoError(t, err)
				assert.False(t, again, "a confirmed enrolment has nothing pending to confirm")

				assertEnrolment(ctx, t, s, confirmed)
			},
		},
		{
			name: "confirming with no enrolment is refused and enrols no one",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				confirmed, err := s.Confirm(ctx, mfaUser, suiteID(1), 1000, suiteStart)
				require.NoError(t, err)
				assert.False(t, confirmed)

				assertNotEnrolled(ctx, t, s, mfaUser)
			},
		},
		{
			name: "a step is not accepted for a pending or absent enrolment",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				e := pendingEnrolment(mfaUser, "secret-1", 1)
				require.NoError(t, s.PutPending(ctx, e))

				for _, user := range []identity.UserID{mfaUser, "nobody"} {
					accepted, err := s.AcceptStep(ctx, user, e.Generation, 1001)
					require.NoError(t, err)
					assert.False(t, accepted, "no confirmed enrolment for %q", user)
				}

				assertEnrolment(ctx, t, s, e)
				assertNotEnrolled(ctx, t, s, "nobody")
			},
		},
		{
			name: "a step is accepted only when it is after the recorded one",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				e := confirmEnrolment(ctx, t, s, mfaUser, 1000)

				// A refused step records nothing: the recorded step after each
				// call is the highest accepted so far, so a refused earlier
				// step can never reopen a spent later one.
				for _, call := range []struct {
					step     int64
					want     bool
					recorded int64
				}{
					{1001, true, 1001},
					{1001, false, 1001},
					{1000, false, 1001},
					{1001, false, 1001},
					{1002, true, 1002},
				} {
					accepted, err := s.AcceptStep(ctx, mfaUser, e.Generation, call.step)
					require.NoError(t, err)
					assert.Equal(t, call.want, accepted, "step %d", call.step)

					e.LastStep = call.recorded
					assertEnrolment(ctx, t, s, e)
				}
			},
		},
		{
			name: "enrolment times keep at least microsecond precision",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				begun := pendingEnrolment(mfaUser, "secret-1", 0)
				begun.CreatedAt = preciseStart
				require.NoError(t, s.PutPending(ctx, begun))
				at := preciseStart.Add(time.Minute)
				confirmed, err := s.Confirm(ctx, mfaUser, begun.Generation, 1000, at)
				require.NoError(t, err)
				require.True(t, confirmed)

				got, ok, err := s.Get(ctx, mfaUser)
				require.NoError(t, err)
				require.True(t, ok)
				assertTimeMicro(t, begun.CreatedAt, got.CreatedAt, "CreatedAt")
				assertTimeMicro(t, at, got.ConfirmedAt, "ConfirmedAt")
			},
		},
		{
			name: "users differing only in case are enrolled separately",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				confirmed := confirmEnrolment(ctx, t, s, mfaUser, 1000)
				folded := pendingEnrolment("alice@example.com", "secret-of-folded", 2)
				require.NoError(t, s.PutPending(ctx, folded), "another user's enrolment is not this user's")

				assertEnrolment(ctx, t, s, confirmed)
				assertEnrolment(ctx, t, s, folded)
			},
		},
		{
			name: "deleting removes that user's enrolment, and deleting an absent one is not an error",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				confirmEnrolment(ctx, t, s, mfaUser, 1000)
				other := pendingEnrolment("bob", "secret-of-bob", 1)
				require.NoError(t, s.PutPending(ctx, other))

				require.NoError(t, s.Delete(ctx, mfaUser))
				require.NoError(t, s.Delete(ctx, mfaUser))
				require.NoError(t, s.Delete(ctx, "nobody"))

				assertNotEnrolled(ctx, t, s, mfaUser)
				assertEnrolment(ctx, t, s, other)
				require.NoError(t, s.PutPending(ctx, pendingEnrolment(mfaUser, "secret-3", 3)),
					"a deleted enrolment no longer blocks a begin")
			},
		},
		{
			name: "confirm naming a replaced generation is refused",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				require.NoError(t, s.PutPending(ctx, pendingEnrolment(mfaUser, "secret-1", 1)))
				next := pendingEnrolment(mfaUser, "secret-2", 2)
				require.NoError(t, s.PutPending(ctx, next))

				confirmed, err := s.Confirm(ctx, mfaUser, suiteID(1), 1000, suiteStart.Add(time.Hour))
				require.NoError(t, err)
				assert.False(t, confirmed, "a confirmation naming the replaced generation confirms nothing")

				assertEnrolment(ctx, t, s, next)
			},
		},
		{
			name: "accept naming a removed generation is refused",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				removed := confirmEnrolment(ctx, t, s, mfaUser, 1000)
				require.NoError(t, s.Delete(ctx, mfaUser))

				renewed := pendingEnrolment(mfaUser, "secret-2", 2)
				require.NoError(t, s.PutPending(ctx, renewed))
				at := suiteStart.Add(2 * time.Hour)
				confirmed, err := s.Confirm(ctx, mfaUser, renewed.Generation, 999, at)
				require.NoError(t, err)
				require.True(t, confirmed, "the re-enrolment must confirm on its own generation")

				accepted, err := s.AcceptStep(ctx, mfaUser, removed.Generation, 1001)
				require.NoError(t, err)
				assert.False(t, accepted, "a step checked against the removed generation must not be accepted")

				renewed.ConfirmedAt, renewed.LastStep = at, 999
				assertEnrolment(ctx, t, s, renewed)
			},
		},
		{
			name: "a zero generation writes nothing",
			assert: func(t *testing.T, ctx context.Context, s mfa.EnrolmentStore, _ *clockwork.FakeClock) {
				// Naming no generation confirms no pending enrolment, whether
				// it is on a generation or on none.
				onNone := pendingOn("bob", "secret-of-bob", 1, id.Nil)
				require.NoError(t, s.PutPending(ctx, onNone))
				e := pendingEnrolment(mfaUser, "secret-1", 1)
				require.NoError(t, s.PutPending(ctx, e))

				for _, user := range []identity.UserID{"bob", mfaUser} {
					confirmed, err := s.Confirm(ctx, user, id.Nil, 1000, suiteStart.Add(time.Hour))
					require.NoError(t, err)
					assert.False(t, confirmed, "a confirmation of %q naming no generation confirms nothing", user)
				}
				assertEnrolment(ctx, t, s, onNone)
				assertEnrolment(ctx, t, s, e)

				// Naming no generation accepts no step on a confirmed one.
				require.NoError(t, s.Delete(ctx, mfaUser))
				confirmed := confirmEnrolment(ctx, t, s, mfaUser, 1000)
				accepted, err := s.AcceptStep(ctx, mfaUser, id.Nil, 1001)
				require.NoError(t, err)
				assert.False(t, accepted, "a step naming no generation is not accepted")
				assertEnrolment(ctx, t, s, confirmed)
			},
		},
		{name: newGenerationCase, assert: assertNewGeneration},
		{name: confirmKeepsStepCase, assert: assertConfirmKeepsStep},
		{name: confirmRefusedNoCodeCase, assert: assertConfirmRefusedNoCode},
		{name: confirmRefusedDeadCase, assert: assertConfirmRefusedDeadCode},
		{name: proofOnConfirmedCase, assert: assertProofOnConfirmed},
	}
	cases = append(cases, deviceProofCases()...)
	cases = append(cases, verifyAttemptCases()...)

	runSuite(t, cases, withoutClock(newStore))
}
