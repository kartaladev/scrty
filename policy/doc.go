// Package policy holds the rules a deployment applies around authentication,
// as opposed to the decision of who the caller is.
//
// An Engine evaluates the policies registered for one phase of a request and
// reduces what they return to a single decision: a denial outranks a
// challenge, and a challenge outranks an allow, so no policy's allow can
// overrule another policy's refusal. A phase with nothing registered allows.
// Each policy declares the phases it runs in and is asked in no other, so a
// rule written for the moment of login does not quietly start running on every
// request. The engine also tells each policy which phase it is being asked in,
// through the context, so a rule that answers differently at login and on a
// later request can tell the two apart without the consumer wiring anything.
//
// A denial always carries a reason, substituted by the engine where a policy
// left none. A caller that reports that reason as its own error returns nil for
// a reasonless denial and lets through the very request it was refusing;
// closing that in the engine closes it for every policy at once, rather than
// asking each one to remember.
//
// The policies that ship here end idle sessions, challenge a password that is
// overdue for a change, cap how many sessions one user may hold at once, and
// challenge or refuse a login whose second factor is enrolled or required. Each
// names its own options, so a threshold, a window or a log interval governs one
// policy and never two. The policy that locks an account after repeated login
// failures is in package lockout. The store it counts failures in,
// AttemptStore, is a port declared here, because the engine's attempt-view
// check returns it.
//
// # Attempt keys
//
// Failed logins are counted under an AttemptKey. When the identifier a login
// submitted resolves to an account, its key is the account, AccountKey(id),
// so a rename moves nothing and the next holder of a released username starts
// clean. When it resolves to no account (unknown, ambiguous, or an account the
// loader returned without a user identifier) its key is the identifier exactly
// as submitted, IdentifierKey(identifier). Input.AttemptKey chooses between
// them from Input.Account and Input.Username, and the lockout judges and
// records by it. Unknown and known identifiers are counted, locked and held
// alike; only the key differs, and it never reaches the client.
//
// An attempt store keeps a key as its text, AttemptKey.String: AccountKeyPrefix
// ("user:") followed by the user identifier, or IdentifierKeyPrefix ("name:")
// followed by the identifier. It stores and matches that text byte for byte. A
// consumer reading their own attempt or streak tables tells the two kinds apart
// by the prefix, and a consumer reading a store directly asks by key: a bare
// username matches nothing. ParseAttemptKey reads the text back.
//
// The optional interfaces UnreportedAttemptRecorder and AttemptPairRecorder
// let a component record a login's second key, the identifier as typed,
// without reporting it twice, and record both keys in one store call.
//
// A login keyed by account needs the identifier resolved before the
// pre-authentication phase, which the HTTP security chain does through the
// authenticator's authenticate.IdentifierResolver. A consumer's own authenticator that
// exposes no resolver is keyed by the identifier as typed, as before: a rename
// then leaves its lockout state under the old name.
//
// # A store that fails
//
// When a store or lookup the consumer supplies cannot answer, the policy
// denies, and the denial's reason carries fixed text of this package's own,
// never the store's error text: that text is written by code the library does
// not know and can quote values it never saw. The policy's sentinel, where it
// has one, and the store's error both stay reachable through errors.Is and
// errors.As, so matching and the status a caller maps the reason to are
// unchanged. The records a policy writes about such a failure carry a fixed
// reason and the error's Go type, never its text. A consumer who wants the
// store's full error logs it inside their own implementation of the port.
//
// # Federated logins
//
// A login on the federated channel (OIDC) is not exempt from the second factor
// by its kind; only api-key logins are. The provider's amr and acr are matched
// by a FederatedAssuranceSource (the oidc RelyingParty) that the second-factor
// policies are given through WithFederatedAssuranceSource, and the evidence is
// minted by the library, never read from a claim on the input. For a required
// user, WithMFARequirementFederatedAssurance chooses what an unmet login gets: a challenge
// for the library's own second factor (the default), a refusal, or none at all.
// The last, FederatedAssuranceExempt, is a bypass of the requirement for OIDC
// logins, as is a WithMFAExemption rule that exempts factor.OIDC. The
// requirement policy also implements LoginAdmission, so a component that must
// judge a login ahead of time, such as the account-recovery way-back check,
// asks the policy and cannot disagree with it.
//
// The second-factor policies' records name the user, by the opaque reference
// identity.UserID the consumer supplied, on purpose: an operator needs to know
// whose login was refused or challenged, and the reference is the consumer's
// own identifier rather than an address or a name.
package policy
