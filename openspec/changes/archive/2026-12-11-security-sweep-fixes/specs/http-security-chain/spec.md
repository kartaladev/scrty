## MODIFIED Requirements

### Requirement: HTTP Basic authentication is stateless
When enabled, Basic authentication SHALL handle requests whose `Authorization` header names the `Basic` scheme, matched case-insensitively and followed by one or more spaces and a credential, as RFC 9110 §11.1 and §11.4 define it, and SHALL pass other requests through unchanged. It SHALL:
1. refuse a header whose value is not valid base64 or has no `:` separator with the authentication failure error;
2. check the request's source against the password-login guard, and refuse a throttled or unattributable source;
3. evaluate the pre-authentication phase before checking credentials;
4. on a failed authentication, record a failed attempt, set a `WWW-Authenticate` Basic challenge header naming the realm (default `Restricted`), and refuse with the authentication failure error;
5. when the authenticator returns no error and either no authentication or an authentication with no principal, fail with a server-side failure identifiable as the token error for no subject, write a sampled ERROR record of fixed text, and clear nothing;
6. on success, clear the username's failures through its attempt store, as form login does, logging a failure to clear without changing the outcome; then evaluate the stateless-authentication policy phase, and continue with the principal in the context.

Every refusal answered 401 SHALL carry the `WWW-Authenticate` challenge header. It SHALL NOT create a session or issue a token. A challenge from the stateless-authentication phase SHALL refuse with a challenge error carrying no session and no token. The consumer SHALL be able to set the realm.

#### Scenario: Valid credentials
- **WHEN** a request carries correct Basic credentials
- **THEN** the handler runs with the principal in the context and no session is created

#### Scenario: Scheme in another letter case
- **WHEN** a request carries correct credentials under the scheme spelled `BASIC`
- **THEN** the handler runs with the principal in the context

#### Scenario: More than one space after the scheme
- **WHEN** a request carries correct credentials separated from `Basic` by two spaces
- **THEN** the handler runs with the principal in the context

#### Scenario: Invalid credentials
- **WHEN** a request carries an incorrect Basic password
- **THEN** it is refused with the authentication failure error and the response carries a `WWW-Authenticate` header for the realm

#### Scenario: Consumer realm
- **WHEN** the consumer sets the realm to `internal-api` and credentials are refused
- **THEN** the `WWW-Authenticate` header names `internal-api`

#### Scenario: Stateless request needing a second factor
- **WHEN** the stateless-authentication phase requires a second factor for the user
- **THEN** the request is refused with that phase's reason, or with a challenge error carrying no session and no token

#### Scenario: Throttled source still challenged
- **WHEN** a Basic request arrives from a source the password-login guard throttles
- **THEN** it is refused with the throttled error and the response carries a `WWW-Authenticate` header for the realm

#### Scenario: Success clears failures
- **WHEN** `ada` has four failures in the window, and a Basic request with `ada`'s correct password succeeds
- **THEN** `ada` has no failures in the window

#### Scenario: Failure to clear does not refuse
- **WHEN** a Basic request with correct credentials succeeds, and the attempt store fails to clear the username's failures
- **THEN** the handler runs with the principal in the context, and one error record names the failed clearing

#### Scenario: Provider returning no authentication to Basic
- **WHEN** a consumer's authentication provider, given directly to Basic authentication, returns no error and either no authentication or an authentication with no principal, and `ada` has four failures in the window
- **THEN** the request fails with status 500, the error is identifiable as the token error for no subject, and an ERROR record of fixed text is written
- **AND** it does not panic, the handler does not run, the response carries no challenge header, and `ada` still has four failures in the window

### Requirement: A capped lockout policy requires its own view at the password logins
When the chain's policies include a lockout policy with a cap, construction SHALL fail with a configuration error when form login or Basic authentication is given any attempt store other than that policy's view, because only the view advances the consecutive count. When the chain's policies include any lockout policy, capped or not, construction SHALL fail with a configuration error when form login or Basic authentication is given an attempt store that cannot charge an attempt before the password check, or that is the view of a lockout policy the chain does not register, because the charge is what bounds concurrent guesses and only the registered policy sees it. A consumer's wrapper that forwards the charge SHALL remain valid for a policy without a cap. Each error SHALL name the endpoint's attempt-store setting. A chain with no lockout policy SHALL leave any attempt store valid.

#### Scenario: Raw store with a cap
- **WHEN** the chain's lockout policy has a cap, and form login is given the policy's underlying attempt store instead of the policy's view
- **THEN** construction fails with a configuration error naming form login's attempt store

#### Scenario: View with a cap
- **WHEN** the chain's lockout policy has a cap, and form login and Basic authentication are both given the policy's view
- **THEN** construction succeeds

#### Scenario: Raw store without a cap
- **WHEN** the chain's lockout policy has no cap, and Basic authentication is given the underlying attempt store, which cannot charge an attempt
- **THEN** construction fails with a configuration error naming Basic authentication's attempt store

#### Scenario: View without a cap
- **WHEN** the chain's lockout policy has no cap, and form login and Basic authentication are both given the policy's view
- **THEN** construction succeeds

#### Scenario: Another policy's view
- **WHEN** the chain registers one lockout policy, and form login is given the view of a second lockout policy the chain does not register
- **THEN** construction fails with a configuration error naming form login's attempt store

#### Scenario: No lockout policy
- **WHEN** the chain registers no lockout policy, and Basic authentication is given a plain attempt store
- **THEN** construction succeeds

## ADDED Requirements

### Requirement: The password-change endpoint requires a recent authentication by default
Before it rotates the cookie, revokes grants or calls the consumer's change function, the password-change resolve endpoint SHALL refuse a full session whose authentication time is outside the recent-authentication window, with the reauthentication-required error. The window SHALL default to the recency check's default of 15 minutes, and the consumer SHALL be able to replace it; zero or less SHALL fail construction. A recovery-pending session SHALL be exempt.

#### Scenario: Stale session refused
- **WHEN** a full session that authenticated 2 hours ago posts a new password to the resolve endpoint
- **THEN** the request is refused with the reauthentication-required error
- **AND** the consumer's change function is not called, the cookie is not rotated, no grant is revoked and no other session ends

#### Scenario: Recent session proceeds
- **WHEN** a full session that authenticated 1 minute ago posts a new password that the consumer's function accepts
- **THEN** the password change completes as before

#### Scenario: Recovery-pending session exempt
- **WHEN** a recovery-pending session, created 10 minutes ago by a completed recovery, posts a new password
- **THEN** the change is not refused for recency

#### Scenario: Consumer window
- **WHEN** the consumer sets the password-change window to 5 minutes and a full session that authenticated 6 minutes ago posts a new password
- **THEN** the request is refused with the reauthentication-required error

### Requirement: The password-change endpoint checks the current password when the consumer opts in
A consumer SHALL be able to require the user's current password at the resolve endpoint, in a form field named `current_password` by default and replaceable. With it enabled, the password SHALL be verified through the chain's password login, under the account lockout, before cookie rotation, grant revocation and the consumer's function. A wrong password SHALL refuse with the authentication failure error and record a failed attempt. A recovery-pending session SHALL be exempt.

#### Scenario: Wrong current password
- **WHEN** the check is enabled and a recent full session posts a new password with a wrong current password
- **THEN** the request is refused with the authentication failure error, one failed attempt is recorded, and the consumer's function is not called

#### Scenario: Correct current password
- **WHEN** the check is enabled and a recent full session posts a new password with the correct current password
- **THEN** the password change completes

#### Scenario: Off by default
- **WHEN** the check is not enabled and a recent full session posts a new password with no current password
- **THEN** the request is not refused for a missing current password

#### Scenario: Enabled without password login
- **WHEN** the current-password check is enabled on a chain that has no password login
- **THEN** construction fails with an error matching the configuration error

### Requirement: A request carrying more than one Authorization header is refused
On a chain with any interceptor other than the resource server that reads the `Authorization` header, a request whose `Authorization` header appears more than once SHALL be refused as a malformed request, with status 400, before any such interceptor reads it. No credential SHALL be judged and no failure SHALL be recorded. Every adapter SHALL refuse it the same way.

#### Scenario: Bearer and Basic together
- **WHEN** a request carries `Authorization: Bearer` with a live session reference and a second `Authorization: Basic` line
- **THEN** it is refused with status 400 and the handler does not run

#### Scenario: One Authorization header
- **WHEN** a request carries one `Authorization` header with a valid credential
- **THEN** the credential is judged as before
