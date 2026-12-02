# Proposal

## Why

Every application that signs users in with a password needs "I forgot my password". It is also where applications most often get security wrong:
- reusable links, or links printed to logs;
- responses that reveal which emails have accounts;
- tokens in URLs that leak through `Referer`;
- sessions that survive the reset;
- lockouts that a reset never lifts.

scrty has the parts: purpose-bound, hashed, single-use one-time tokens; the sending port; the password policy and history; session deletion; lockout clearing; source guards. But no flow joins them. `recovery` solves a different problem: two-proof recovery of lost authenticators. It never sets a password.

New accounts have the same need. Without invitations, an administrator either sets a first password they then know, or the application shares one password across new users. An invitation is a reset an administrator starts, for a user who has no password yet.

## What Changes

- **New capability `password-reset`.** It has two parts:
  - a core manager, `authenticate/passwordreset`;
  - two chain endpoints, `httpsec.EnablePasswordReset`.
- **Request** (`POST /password-reset`, `{email}`):
  - always 202 with no body;
  - for an active user with that verified email, the manager issues a reset token (30 minutes by default) and sends a link to the consumer's page (`/password-reset/confirm` by default), with the token in the URL fragment;
  - bounded per user and per source, with an optional automation challenge.
- **Redeem** (`POST /password-reset/redeem`, `{token, password}`), check-then-consume:
  1. check the token;
  2. load the user, who must be active;
  3. refuse a token issued before the user's last password change or email verification;
  4. run the consumer's checks;
  5. check the new password against the policy;
  6. consume the token atomically, last;
  7. write the password through the policy, with a conditional update.

  A refusal before the consume never spends the token.
- **After a successful redeem:**
  - every session of the user is ended;
  - the user's lockout failures are cleared;
  - provider grants are revoked when the chain runs the OpenID Provider;
  - the change is reported as an event and a credential-changed signal;
  - the user is notified;
  - nobody is signed in.
- **Invitations.** `Invite(ctx, user)` issues an invitation token (72 hours by default) for a user with no password. It is redeemed at the same endpoint.
- **Safe defaults:**
  - a non-blocking sender is required;
  - refused redemptions, policy refusals included, count against the source, with an opt-out for policy refusals;
  - dependency failures are never charged.
- **Overrides:** lifetimes, issuance limit, page origin and path, endpoint paths, limiters, renderers, refusal checks, synchronous delivery, and opting out of ending sessions or revoking grants. The sessions and grants opt-outs are separate options.

## Capabilities

### New Capabilities

- `password-reset`: requesting, redeeming and inviting; enumeration resistance; token handling; the check-then-consume order; ending sign-ins and clearing lockout; notifications; limits; paths.

### Modified Capabilities

- `http-security-chain`: a new requirement that the password-reset endpoints plug into the chain (listed, base path, collision check, once per chain).

## Impact

- **Code:**
  - new package `authenticate/passwordreset`;
  - `httpsec/password_reset.go` and `password_reset_options.go`, with endpoint declarations and `OrderPasswordReset`;
  - the `httpsec/errors.go` mapping (`ErrInvalidReset` to 400 `invalid-request`, `identity.ErrNotUpdated` to 409);
  - the `httpsec/oidc_provider.go` godoc list of grant-revoking flows.
- **Reuses:**
  - `token/onetime` (two managers built inside `New` over one consumer-given store);
  - `notify`;
  - `authenticate/password`;
  - the identity loaders and conditional `Update`;
  - `session.Sessions.DeleteByUser`;
  - `oidcprovider.Provider.RevokeUserGrants`;
  - the chain's source guards, lockout clearing, events and session signals.

  No new store port.
- **Tests:**
  - unit tests in both packages;
  - `ginsec` and `fibersec` parity;
  - a `test` module end-to-end test against PostgreSQL;
  - conformance scenarios.
- **Dependencies:** none new. Independent of the other changes.
