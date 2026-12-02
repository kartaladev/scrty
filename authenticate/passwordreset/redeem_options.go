package passwordreset

//go:generate mockgen -destination=slots_mock_test.go -package=passwordreset_test -typed github.com/kartaladev/scrty/authenticate VerificationSlots

import "github.com/kartaladev/scrty/authenticate"

// RedeemOption customises one call to Resets.Redeem. A nil option is ignored.
//
// The default, with no option, is that Redeem takes no verification slot and
// its password derivations are not bounded. The only option is
// WithVerificationSlots, which a caller passes to bound them.
type RedeemOption func(*redeemConfig)

// redeemConfig collects what the redeem options set, for one call.
type redeemConfig struct {
	slots authenticate.VerificationSlots
}

// WithVerificationSlots bounds the password derivations of one redemption by
// slots, typically the form-login authenticator's (the HTTP chain passes
// them). The default, with no option, is no bound. A nil slots, a typed-nil
// value included, is ignored, and leaves the redemption unbounded as well.
//
// Redeem takes one slot once the token is found to be live, and before the
// token's user is loaded: a malformed, unknown, expired or spent token is
// refused without one. It holds the slot through the policy's checks (the
// reuse rule derives one key per remembered password), the consume and the
// password change, and releases it as soon as the change returns, before the
// user's sign-ins are ended and the notice is sent. It releases it on every
// earlier exit too, a panic in a consumer's check included, and calls the
// release slots returns at most once.
//
// When no slot can be taken, Redeem returns before the token is consumed, so
// the same token redeems later. The error matches
// authenticate.ErrVerificationBusy, joined with the context's error when the
// caller's context ended the wait. An error of the port's own is never passed
// on: it is logged, and answered as busy.
func WithVerificationSlots(slots authenticate.VerificationSlots) RedeemOption {
	return func(c *redeemConfig) { c.slots = slots }
}

// redeemOptions applies opts, skipping nil ones.
func redeemOptions(opts []RedeemOption) redeemConfig {
	var c redeemConfig

	for _, opt := range opts {
		if opt != nil {
			opt(&c)
		}
	}

	return c
}
