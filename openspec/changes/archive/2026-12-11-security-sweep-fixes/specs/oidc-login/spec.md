## MODIFIED Requirements

### Requirement: Handoff redemption is check-then-consume
The handoff redemption endpoint SHALL accept the code only in the body of a POST request, and SHALL ignore a code in the query string. Redemption SHALL proceed in this order:
1. validate the code: it is well formed, its record exists, its secret matches in constant time, it has not expired, and the request proves the binding the record carries, by the binding cookie or by the handoff verifier, compared in constant time;
2. resolve the account by the recorded user reference through the user loader, and refuse it unless the loaded details carry exactly that reference and the user is enabled;
3. run the refusal checks, including the post-authentication policy evaluation from the `security-policy` capability, with the assurance the record carries;
4. build the session and issue its credential, through the login completion step of the `http-security-chain` capability;
5. consume the code in one atomic operation, last, and only then store the session and hand out its credential.

An already-consumed record MAY be rejected before step 2, but that rejection SHALL NOT be what guarantees single use; only the atomic consume SHALL decide. A refusal or failure at step 1's binding check, or at step 2, 3 or 4, SHALL leave the code redeemable until it expires. Step 5 SHALL refuse a code whose expiry has passed by then, even if it was valid at step 1, and SHALL leave it unspent. A losing redemption of a race SHALL discard its credential, and its session SHALL never be stored. Issuing the credential writes no state, so the refusal checks' documentation SHALL state that the library may issue a credential, which it discards on a lost race, between the checks and the consume. Refusal checks SHALL be documented as required to be side-effect free, because racing redemptions of one code can each run them. The login completion step SHALL reuse the post-authentication decision made at step 3, rather than evaluating the post-authentication policies again after the code is consumed, so a policy lookup failure never spends the code.

#### Scenario: Racing redemptions
- **WHEN** 8 requests redeem the same valid code at the same time, each proving the code's binding
- **THEN** exactly one creates a session
- **AND** the other 7 receive the invalid-handoff outcome

#### Scenario: Code in the query string
- **WHEN** a POST to the redemption endpoint carries the code only in its query string
- **THEN** redemption is refused with the invalid-handoff outcome

#### Scenario: A policy lookup failure does not spend the code
- **WHEN** a required user's code carries no accepted assurance, the MFA requirement policy's enrolment lookup fails while the code is redeemed, and the code is redeemed again after the lookup recovers
- **THEN** the first redemption is refused and creates no session
- **AND** the second redemption completes

#### Scenario: Credential cannot be issued
- **WHEN** a valid code passes every check, the key source fails when the credential is issued, and the code is redeemed again after the key source recovers and before it expires
- **THEN** the first redemption fails as a dependency failure, not with the invalid-handoff outcome, and creates no session
- **AND** the second redemption succeeds

#### Scenario: A code that expires while its credential is issued
- **WHEN** a handoff code valid for 60 seconds passes every check at 59 seconds, and issuing its credential takes 2 seconds
- **THEN** the redemption fails with the invalid-handoff outcome, creates no session, and the code is not spent

#### Scenario: A missing binding leaves the code redeemable by its own client
- **WHEN** a valid code is posted by a client that does not hold its binding, and then by the client that started the login, before the code expires
- **THEN** the first redemption fails with the invalid-handoff outcome and creates no session
- **AND** the second redemption creates a session

## ADDED Requirements

### Requirement: A handoff code is redeemed only by the client that started the login
When the callback issues a handoff code, it SHALL bind the code to the browser that started the login. It SHALL set a fresh random binder in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie with the `__Host-` prefix and path `/`, and store only the binder's digest with the code. A redemption without that cookie, or with another binder, SHALL fail with the invalid-handoff outcome. The completion fallback's handoff SHALL be bound the same way.

#### Scenario: Attacker's code posted from the victim's browser
- **WHEN** an attacker completes a login with their own provider account, stops at the redirect carrying the handoff code, and the victim's browser, which never started that login, posts the code
- **THEN** redemption fails with the invalid-handoff outcome, no session is created, and the code stays unspent

#### Scenario: The browser that started the login redeems
- **WHEN** the browser that started the login posts the code with the binding cookie the callback set
- **THEN** redemption creates a session

#### Scenario: Binding stored as a digest
- **WHEN** a handoff code is issued and its stored record is read
- **THEN** the record holds a digest of the binder and not the binder itself

### Requirement: A client on another site can bind the handoff with a verifier
A consumer SHALL be able to enable verifier binding. With it enabled, a login started with a `handoff_challenge`, the unpadded base64url SHA-256 of a 43 to 128 character verifier, SHALL be bound to that challenge instead of a cookie, and its code SHALL be redeemed only with the matching `handoff_verifier`. A challenge that is malformed, or sent while verifier binding is off, SHALL refuse the login start. No conveyance SHALL issue an unbound handoff code.

#### Scenario: Native app redeems with its verifier
- **WHEN** verifier binding is enabled, an app starts a login with a well-formed `handoff_challenge`, and posts the resulting code with the matching `handoff_verifier` and no cookie
- **THEN** redemption creates a session

#### Scenario: Wrong verifier
- **WHEN** a code bound to a challenge is posted with a verifier whose hash does not match
- **THEN** redemption fails with the invalid-handoff outcome and the code stays unspent

#### Scenario: Challenge while verifier binding is off
- **WHEN** verifier binding is not enabled and a login start carries a `handoff_challenge`
- **THEN** the start is refused as a malformed request and no flow is stored

### Requirement: Login starts are throttled per source
Starting a federated login SHALL be guarded by a source guard that checks before the flow is stored and records every start, under a namespace of its own. Its default limit SHALL be 300 starts per minute per source, with IPv6 sources aggregated as the library's keyer does. A refused start SHALL store no flow and answer with the throttled outcome. The consumer SHALL be able to replace the limit and the limiter.

#### Scenario: One source cannot fill the default flow store
- **WHEN** one source starts 100,000 logins within the flow lifetime and never completes them
- **THEN** all but its first 300 starts in each minute are refused and store no flow
- **AND** a login started from another source is stored and proceeds

#### Scenario: Consumer limit
- **WHEN** the consumer sets the login-start limit to 20 per minute and one source starts 21 logins within a minute
- **THEN** the 21st start is refused with the throttled outcome

### Requirement: The login flow lifetime is bounded
The flow lifetime SHALL default to 10 minutes. A consumer-set flow lifetime above 30 minutes, or zero or less, SHALL fail construction with the configuration error.

#### Scenario: Lifetime above the bound
- **WHEN** the relying party is constructed with a flow lifetime of 2 hours
- **THEN** construction fails with an error matching the configuration error

#### Scenario: Lifetime within the bound
- **WHEN** the relying party is constructed with a flow lifetime of 20 minutes
- **THEN** construction succeeds and a flow expires 20 minutes after it starts

### Requirement: An ID token without an issued-at time is refused
ID-token verification SHALL require the `iat` claim, as OpenID Connect Core 1.0 §2 makes it required. An ID token without `iat` SHALL be refused as an invalid ID token, and the login SHALL not complete.

#### Scenario: Missing issued-at
- **WHEN** a provider returns an ID token, correctly signed and bound to the flow's nonce, with an unexpired `exp` and no `iat`
- **THEN** the callback refuses it as an invalid ID token and stores no handoff code

#### Scenario: Issued-at present
- **WHEN** the same ID token carries a current `iat`
- **THEN** the login completes
