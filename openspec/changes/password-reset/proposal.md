# Proposal

## Why

Every application that signs users in with a password needs "I forgot my password". It is also where applications most often get security wrong:
- links that can be reused, or that are printed to logs;
- responses that reveal which emails have accounts;
- tokens in URLs that leak through the `Referer` header;
- sessions that survive the reset.

scrty has the parts: purpose-bound, hashed, single-use one-time tokens; the sending port; the password policy and its history; session deletion; source guards. But no flow joins them. Its `recovery` package solves a different problem: two-proof recovery of lost authenticators. It never sets a password.

New accounts have the same need. Without invitations, an administrator either sets a first password they then know, or the application shares one password across every new user. An invitation is a reset that an administrator starts, for a user who has no password yet.

## What Changes

- **New capability `password-reset`.** A core manager plus two chain endpoints, enabled with `httpsec.EnablePasswordReset`.
- **Request** (`POST /password-reset`, `{email}`):
  - always answers 202 with no body, whatever the address;
  - for an active user with that verified email, issues a single-use token (purpose `password-reset`, 30 minutes by default) and sends a link through the sending port;
  - bounded per user (issuance window) and per source.
- **Confirm** (`POST /password-reset/confirm`, `{token, password}`), in check-then-consume order:
  1. check the token;
  2. load the user, who must be active;
  3. check the new password against the policy;
  4. consume the token atomically, last;
  5. write the password through the policy;
  6. end every session of the user, and the provider grants when the chain runs the OpenID Provider;
  7. notify the user.

  A refusal before the consume never spends the token. Success answers 204 and signs nobody in.
- **Invitations.** `Invite(ctx, user)` issues a token of purpose `password-invitation` (72 hours by default) and sends an invitation message.
  - It is redeemed at the same confirm endpoint.
  - It is valid only while the user has no password.
  - It is refused for a user who already has one.
- **The link carries the token in its URL fragment**, which browsers never send to a server. The page posts it in the request body. The confirm endpoint reads the token only from the body.
- **Defaults are safe:**
  - a non-blocking sender is required, so response time does not reveal accounts, unless the consumer opts into synchronous delivery and is told what that gives up;
  - refused confirmations count against the source;
  - sessions are ended.
- **Overrides** are options for lifetimes, limits, paths, the message renderers, the sender mode, and skipping the end of sign-ins.

## Capabilities

### New Capabilities

- `password-reset`: requesting, confirming and inviting; enumeration resistance; token handling; the check-then-consume order; ending sign-ins; notifications; limits; paths.

### Modified Capabilities

- `http-security-chain`: a new requirement that the password-reset endpoints plug into the chain. They are listed by `Chain.Endpoints()`, move with the base path, and are checked for collisions.

## Impact

- **Code:**
  - New package `authenticate/passwordreset`: the manager, options, ports, renderers and expiry task.
  - `httpsec/password_reset.go` and `password_reset_options.go`, with endpoint declarations.
  - `httpsec/errors.go`: the mapping of the new sentinel.
- **Reuses:**
  - `token/onetime` (two `Tokens` managers, one per purpose);
  - `notify` (`Sender`, `NonBlocking`, `QueuedSender`);
  - `authenticate/password` (policy);
  - `session.Sessions.DeleteByUser`;
  - `oidcprovider.Provider.RevokeUserGrants`;
  - the chain's source guards.
- **Ports:** no new store port.
  - Lookups go through `identity.UserLoader` and `identity.EmailLoader`.
  - The password is written through the identity port's conditional update (`WithUserPasswordIf`), which every shipped identity store already honours.
  - A consumer with their own user tables implements those existing ports.
- **Tests:**
  - unit tests in both packages;
  - `ginsec` and `fibersec` integration;
  - a `test` module end-to-end test against PostgreSQL;
  - conformance scenarios in `test/httpsecconformance`.
- **Dependencies:** none new. Independent of the other changes, but it benefits from `account-state-enforcement`: a reset through the admin adapter then also revokes there, and both revocations are idempotent.
