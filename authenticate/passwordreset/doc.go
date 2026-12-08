// Package passwordreset lets a user who forgot their password set a new one
// through a single-use emailed link, and lets an administrator invite a user
// who has no password to set their first.
//
// # The flow
//
// Request issues a reset token for an active user with a verified email and
// sends a link to the consumer's own page, with the token in the URL fragment
// (Deps.LinkOrigin, then WithPagePath, then "#token="), so no server log
// records it. It answers nothing, on every branch, so it reveals no account's
// existence. Invite issues an invitation token the same way, for a user who
// has no password yet.
//
// The page reads the token from the fragment and posts it, with the new
// password, to Redeem. In an application that is the redeem endpoint of
// httpsec.EnablePasswordReset, which also bounds and throttles both calls.
// Redeem, in this order:
//
//  1. routes the token to the reset or the invitation manager, and refuses a
//     token of neither;
//  2. loads the user the token names, by reference, and refuses one who is
//     unknown or inactive;
//  3. refuses a token issued before the user's last password change, email
//     change or email verification, and an invitation for a user who has a
//     password since;
//  4. runs the consumer's checks (WithChecks);
//  5. refuses a new password containing a NUL byte (RuleContainsNUL), which
//     bcrypt would refuse only after the consume, and runs the password
//     policy's rules over it;
//  6. consumes the token, atomically, so of racing redemptions one wins;
//  7. writes the password, conditionally on the hash it loaded;
//  8. ends the user's sessions, revokes their grants when a revoker is given,
//     and sends a notice.
//
// Every refusal before step 6 leaves the token usable, and a failure of a
// dependency before it (the user store, the password history, a breach
// lookup) is returned as it is, not as ErrInvalidReset, so a caller can tell
// "your link is no good" from "try again".
//
// The token store is the exception. The one-time token manager answers every
// store failure as an invalid token, deliberately, so that no caller can tell
// an unknown token from an outage; an outage at redemption is therefore
// ErrInvalidReset, which httpsec answers 400 and counts against the source.
// The manager logs it. The user retries once the store is back, within the
// source's allowance.
//
// # Trigger, Request and Invite
//
// Three calls issue a link, for three different askers. Request is the user's
// own, for a forgotten password, and answers nothing. Invite is an
// administrator's, for a user who has no password. Trigger is an
// administrator's too, for a user chosen by reference: it issues a reset for a
// user with a password and an invitation for one without, and tells the
// administrator which, and until when (TriggerOutcome), never the link.
// httpsec.WithAdminPasswordReset serves it as a route. Trigger refuses what
// Request would answer with silence: an inactive user, one with no verified
// email, one a consumer check refuses, and one whose email changed within the
// cool-down, each with a *TriggerRefusal.
//
// A nil error from Trigger, and the 202 of the route, mean the message was
// queued, not delivered. A failure after queueing is only logged by the
// sender, and the token expires unused; the administrator triggers again.
//
// Trigger is charged to two budgets, per administrator (WithTriggerActorLimit,
// 30 an hour by default) and per user (WithTriggerTargetLimit, 3 an hour by
// default). The defaults count in memory, in this process and for this Resets
// value only: with several replicas, or several Resets values, each lets an
// administrator spend the full budget. Pass shared chargers, over a store
// every replica reaches, to make the budget one.
//
// The email-change cool-down holds back every link for 24 hours after a user's
// email changed (WithEmailChangeCooldown, WithoutEmailChangeCooldown), so an
// administrator who sets a user's email to their own address, and marks it
// verified, cannot reset the password to it at once. It is one rule on every
// path, with one switch: Trigger refuses with ReasonEmailRecentlyChanged,
// Invite with ErrInvitationNotAllowed naming the same reason, and Request
// answers as it answers every refusal and mails nothing. The cost falls on the
// owner: a user whose email an administrator just changed cannot reset their
// own password until the cool-down passes, and the public form does not say
// why. The identity stores record the time of the change:
// apply the migration that adds the column (20261205000000) before upgrading,
// or a change made before it is unknown and never refuses. A store of the
// consumer's own must record it too (identity.Details.EmailChangedAt). Give
// admin.WithEmailChangeNotice the Resets value's EmailChangeNotifier, so the
// previous address hears of the change.
//
// # Clock skew
//
// A token issued before the user's last password change or email change is
// refused by comparing the token's issue time with the stored change time, and
// the two may be read from different replicas' clocks. A token issued within
// the clock skew between those replicas of such a change may therefore still
// redeem. Run the replicas on synchronised clocks (NTP); the residue is the
// skew that remains, and is accepted.
//
// # Signing in
//
// A completed redemption signs nobody in: the user signs in with the new
// password. Signing in on a link that arrived by email would make the mailbox
// the only factor of the account.
//
// # The policy
//
// Deps.Policy is the password policy that checks and encodes the new password.
// Pass the same policy the application uses where users choose a password
// (sign-up, password change), or a reset becomes a way round the rules the
// application enforces elsewhere: a weaker policy here lets a user set a
// password the application would refuse everywhere else.
//
// # Failures accepted after the consume
//
// The token is consumed before the password is written, because encoding and
// the history exist only inside the policy's Change, and a token that could be
// redeemed twice would be worse than one that is lost. A failure from there
// on (the encoder, the history, a breach lookup, a write failure, or
// identity.ErrNotUpdated when the password changed meanwhile) is returned as
// a SpentError naming the user, with the token spent, and the user asks for a
// new link. httpsec reports it as event.AuthnPasswordChangeFail. A rule that refused only
// at Change, after passing at the check, such as a breach list updated in
// between, is the same. A user whose username was reassigned between the load
// and the write could, for an invitation to a user with no password, have the
// password written to the new holder of the username: the store's reply is
// compared to the token's user, a mismatch is logged as an alert and returned
// as an error, but the write has happened. This needs a rename and a new
// passwordless user within milliseconds, and is accepted.
//
// # Grants
//
// An application that runs the OpenID Provider must decide what a completed
// reset does to the user's grants, offline ones included: WithGrantRevoker
// (*oidcprovider.Provider satisfies GrantRevoker) revokes them, and
// WithoutGrantRevocation keeps them, giving up the guarantee that a reset
// closes every way in the old password opened. Neither is the default, and
// httpsec.EnablePasswordReset refuses an undecided manager on a chain that runs
// the provider, with httpsec.ErrConfig. The manager never revokes grants
// until one of the two is given.
//
// # The checks hook
//
// WithChecks gives a Check, which sees the loaded user and decides whether
// that user may be given a password at all: at request, at invite and at
// redeem. Any error it returns is a refusal, and the check fails closed: it
// cannot say "I could not decide". A refused request looks like an unknown
// address, a refused invitation is ErrInvitationNotAllowed, and a refused
// redemption is ErrInvalidReset with the token kept. This is how accounts that
// sign in only through SSO or passkeys stay without a password. A check that
// must not refuse during an outage of its own returns nil and logs.
//
// # Timing
//
// Request runs detached from its caller's cancellation, so a client that
// hangs up cannot make a request for an account cheaper than one for none,
// and is bounded instead, by 10 seconds (WithRequestTimeout): a dependency
// still stalled at the bound is cut off and logged.
//
// Request does not equalise its response time. The lookup, and the token write
// that only a resolving address reaches, remain measurable, as for magic
// links. The default refusal of a blocking sender removes the largest part, the
// delivery: give Deps.Sender a notify.QueuedSender, or opt out with
// WithSynchronousDelivery and accept the leak.
//
// Redeem derives Argon2id keys (the policy's reuse rule derives one per
// remembered password), and each takes 64 MiB or more. With
// WithVerificationSlots it holds one verification slot from the moment the
// token is found live until the password is written, so an invitation burst
// cannot exhaust memory; it releases the slot before the user's sign-ins are
// ended and the notice is sent, so a slow session store or mail relay never
// holds a login back. A token that is malformed, unknown, expired or spent
// takes no slot. When no slot is free within the wait, Redeem returns an error
// matching authenticate.ErrVerificationBusy and the token stays unspent. With no
// option Redeem is not bounded: the HTTP chain passes form login's slots, a
// direct caller passes its own. The breach lookup runs under the slot, so a slow
// one holds it for up to the breach client's own timeout.
//
// # The notice
//
// After a password is set the user is sent a notice, with no link, saying what
// to do if the change was not theirs. It goes to the verified email held in
// the store, whatever a renderer returns. If an attacker controls that
// mailbox, the notice reaches the attacker too: that residual risk is
// accepted, and it is the same mailbox the reset link itself was sent to.
//
// # Defaults and overrides
//
// With only Deps and no options: a reset lasts 30 minutes, an invitation 72
// hours, a user is issued at most 3 reset tokens an hour, a request's work is
// bounded by 10 seconds, the page is
// "/password-reset/confirm", sessions are ended, messages are neutral
// plain text, and no check applies. Every option names the default it
// replaces. A contradictory or meaningless configuration fails New with
// ErrConfig, before traffic.
package passwordreset
