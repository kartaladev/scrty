package passwordreset

import (
	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/token/onetime"
)

// ExpiryTasks returns the tasks that delete the expired tokens of resets: one for
// reset tokens, named "password-reset-tokens", and one for invitation tokens,
// named "password-invitation-tokens".
//
// Neither sets an Interval, because only the deployment knows its cadence, and
// neither deletes a token still inside the issuance window, expired or not, so
// a sweep cannot free issuance quota. A token store that cannot purge yields
// an error matching expiry.ErrPurgeUnsupported.
func ExpiryTasks(resets *Resets) []expiry.Task {
	return []expiry.Task{
		onetime.ExpiryTaskNamed("password-reset-tokens", resets.resets),
		onetime.ExpiryTaskNamed("password-invitation-tokens", resets.invitations),
	}
}
