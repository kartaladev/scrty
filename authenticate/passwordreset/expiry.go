package passwordreset

import (
	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/token/onetime"
)

// ExpiryTasks returns the tasks that delete the expired tokens of r: one for
// reset tokens, named "password-reset-tokens", and one for invitation tokens,
// named "password-invitation-tokens".
//
// Neither sets an Interval, because only the deployment knows its cadence, and
// neither deletes a token still inside the issuance window, expired or not, so
// a sweep cannot free issuance quota. A token store that cannot purge yields
// an error matching expiry.ErrPurgeUnsupported.
func ExpiryTasks(r *Resets) []expiry.Task {
	return []expiry.Task{
		onetime.ExpiryTaskNamed("password-reset-tokens", r.resets),
		onetime.ExpiryTaskNamed("password-invitation-tokens", r.invitations),
	}
}
