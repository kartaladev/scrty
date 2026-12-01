// Package passwordreset lets a user who forgot their password set a new one
// through a single-use emailed link, and lets an administrator invite a user
// who has no password to set their first.
//
// Request issues a reset token for an active user with a verified email and
// sends a link to the consumer's page, with the token in the URL fragment. It
// answers nothing, on every branch, so it reveals no account's existence.
// Redeem checks the token, the user, the consumer's checks and the policy, and
// only then consumes the token and writes the password conditionally on the
// hash it loaded. A completed redemption ends the user's sessions, revokes
// their grants when a revoker is given, and sends a notice. It signs nobody in.
package passwordreset
