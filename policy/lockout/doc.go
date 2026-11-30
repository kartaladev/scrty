// Package lockout holds the account lockout policy. It counts failed logins
// per attempt key and refuses a key that has failed too often, before its
// password is checked.
//
// # Keys
//
// A key (policy.AttemptKey) names the account the submitted identifier
// resolved to, policy.AccountKey(id), or, when it resolved to none, the
// identifier exactly as submitted, policy.IdentifierKey(identifier). Evaluate
// judges by policy.Input.AttemptKey, and RecordFailure and Reset take a key,
// so a failure is recorded under the key it is judged under. A renamed account
// keeps its count, lock and hold, and the next user to take its old name
// starts clean. An identifier that names no one is counted, locked and held
// exactly as an account is.
//
// The store keeps a key's text ("user:<id>" or "name:<identifier>") byte for
// byte. The policy's view, Policy.Attempts, refuses text that is neither kind
// with ErrInvalidAttemptKey before the store is called, so a flow still
// recording bare usernames fails loudly rather than writing failures the policy
// never judges. A consumer reading a store directly asks by key as well: a bare
// username reads as no failures.
//
// An administrator unlocks an account with Reset(ctx, policy.AccountKey(id)),
// and an identifier that names no account with
// Reset(ctx, policy.IdentifierKey(identifier)). The policy holds no user
// loader, so it cannot resolve a username itself; the caller passes the key.
//
// Keying by account needs the identifier resolved before the
// pre-authentication phase. The HTTP security chain resolves it through the
// authenticator's resolver. A consumer's own authenticator that exposes none
// is keyed by the identifier as typed, and a rename then leaves that
// identifier's lockout state behind under the old name.
//
// An observer (WithObserver) is told the key of each transition, so its
// reports tell an account from an identifier that names no account. The
// library's client-facing outcomes never do, and the lockout's security events
// name no user; an observer that exposes its reports outside the server
// reveals which identifiers are accounts.
//
// # Policy and store
//
// Policy implements policy.Policy and runs in the pre-authentication phase.
// The store it counts failures in is Store, which embeds the port policy.AttemptStore. The default
// is NewMemoryAttemptStore, which counts within one replica, and
// WithAttemptStore replaces it. A wiring mistake is refused by New with an
// error wrapping policy.ErrConfig.
//
// The policy makes a key wait, longer each time, by default.
// Equal first and longest waits (WithWait) make a lock of fixed
// duration instead. Unlike the CIS benchmark's lockout, the count is not
// cleared when that lock ends, so each further failure locks again. The
// window failure limit still applies: a guesser who keeps to one failure per duration
// reaches it within about a day, and is then refused until failures age out of
// the window.
//
// A consumer who wants NIST SP 800-63B-4 §3.2.2's limit on consecutive
// failures adds a failure-streak limit with WithFailureStreakLimit(NISTFailureStreakLimit); there is none by
// default. Under a failure-streak limit, the key that reaches it is held: refused before
// its password is checked, whatever its waits, until its failures are cleared
// by a password change through the chain or by the policy's Reset, the unlock
// for an administrator. A hold never expires, and anyone who knows a username
// can cause one, which is why the streak limit is opt-in; WithFailureStreakLimit documents the
// mitigations. A count below the streak limit expires after 30 days of inactivity
// (WithFailureStreakRetention).
package lockout
