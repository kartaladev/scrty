package passwordreset

import (
	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/token/onetime"
)

// ExpiryTasks returns the tasks that delete the expired tokens of resets, one
// per purpose: "password-reset-tokens" for reset tokens,
// "password-invitation-tokens" for invitation tokens, and
// "password-reset-admin-tokens" for resets an administrator triggered.
//
// None of them sets an Interval, because only the deployment knows its
// cadence, and none deletes a token still inside the issuance window, expired
// or not, so a sweep cannot free issuance quota. A token store that cannot purge yields
// an error matching expiry.ErrPurgeUnsupported.
func ExpiryTasks(resets *Resets) []expiry.Task {
	return []expiry.Task{
		onetime.ExpiryTaskNamed("password-reset-tokens", resets.resets),
		onetime.ExpiryTaskNamed("password-invitation-tokens", resets.invitations),
		onetime.ExpiryTaskNamed("password-reset-admin-tokens", resets.adminResets),
	}
}
