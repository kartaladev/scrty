# Spec Delta

## MODIFIED Requirements

### Requirement: A password change at the resolve endpoint clears the user's lockout failures
When the consumer's function at the password-change resolve endpoint succeeds, the chain SHALL clear the lockout failures of the user's account and of the username they sign in with, so the new password is not refused for guesses made at the old one. A failure of the function SHALL clear nothing. A failure to clear SHALL be logged and SHALL NOT change the outcome. The documentation SHALL state that a password changed outside the chain must be cleared through the lockout policy's reset.

#### Scenario: New password is not held to old failures
- **WHEN** `ada` has seven failures in the window, so pre-authentication owes a wait of 120 seconds, and a session of `ada` resolves a password change successfully
- **THEN** a form login by `ada` with the new password, posted at once, succeeds

#### Scenario: Recovered account at the ceiling
- **WHEN** `ada` has one hundred failures in the window, recovers, and the recovery-pending session resolves a password change successfully
- **THEN** a form login by `ada` with the new password succeeds

#### Scenario: Refused change clears nothing
- **WHEN** `ada` has seven failures in the window, and the consumer's function at the resolve endpoint refuses the new password as reused
- **THEN** `ada` still has seven failures in the window

#### Scenario: Clearing fails
- **WHEN** a session of `ada` resolves a password change successfully, and the attempt store fails to clear
- **THEN** the consumer's function still owns the response, and one error record names the failed clearing

#### Scenario: Without an account resolver
- **WHEN** the chain's authenticator exposes no account resolver, `ada` is held, an observer is supplied, and a session of `ada` resolves a password change successfully
- **THEN** the observer is told that the hold on `ada` was lifted

#### Scenario: Failures made before a rename
- **WHEN** `ada` has seven failures in the window, is renamed to `ada.lovelace`, and a session of hers resolves a password change successfully
- **THEN** a form login by `ada.lovelace` with the new password, posted at once, succeeds

## ADDED Requirements

### Requirement: The password logins keep a renamed account's lockout
The password logins (form, Basic, re-proof, recovery's password proof) SHALL judge and record lockout under the account the identifier resolves to, with or without login by email; a successful login or re-proof SHALL clear it there. A renamed account SHALL stay locked or held under its new username, and a later holder of its old username SHALL NOT be refused for its failures, on every framework adapter.

#### Scenario: Held account renamed
- **WHEN** `ada` is held, an administrator renames her to `ada.lovelace`, and a form login by `ada.lovelace` posts her correct password
- **THEN** the login is refused as a locked account is refused, and no password is compared

#### Scenario: New holder of the old username
- **WHEN** `ada`, held, is renamed to `ada.lovelace`, a new user `ada` is created, and a form login by the new `ada` posts her correct password
- **THEN** the login succeeds

#### Scenario: Unknown and known still look alike
- **WHEN** five form logins with wrong passwords are refused for `ada`, which has an account, and five for `nobody`, which does not, and each then posts once more within the first wait
- **THEN** both sixth requests are refused with the same error and status, and each spends one decoy verification

#### Scenario: Re-proof clears the account
- **WHEN** `ada`, renamed from `ada.old`, has four failures in the window and passes a password re-proof from her session
- **THEN** her account has no failures in the window
