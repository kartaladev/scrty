# authentication Specification

## Purpose

Resolves the credentials a caller presents to an authenticated principal through ordered, replaceable providers. Every failure reads the same to the caller, so authentication cannot be used to learn which accounts exist or which are inactive.

## Requirements

### Requirement: Authentication is delegated to ordered providers
The authentication manager SHALL offer presented credentials to its providers in the order they were configured. A provider that does not handle the presented kind of credentials SHALL be skipped. The first provider that handles them SHALL decide the outcome, success or failure, and no later provider SHALL be consulted.

#### Scenario: First handling provider decides
- **WHEN** a manager is configured with a token provider and then a password provider, and username-and-password credentials are presented
- **THEN** the token provider is skipped
- **AND** the password provider's outcome is returned

#### Scenario: A failing provider is not retried by a later one
- **WHEN** two providers both handle password credentials and the first reports a failure
- **THEN** the manager returns that failure
- **AND** the second provider is not consulted

#### Scenario: Consumer-supplied provider
- **WHEN** a consumer configures a provider of their own that handles a custom kind of credentials, and those credentials are presented
- **THEN** that provider's outcome is returned exactly as it decided it

### Requirement: No eligible provider is reported as such
When every provider skips the presented credentials, the manager SHALL return a no-eligible-provider error. A provider that returns the no-eligible-provider error, such as a nested manager whose providers all skipped, SHALL be treated as having skipped, and the manager SHALL try its next provider.

#### Scenario: Unsupported credentials
- **WHEN** credentials of a kind no configured provider handles are presented
- **THEN** the no-eligible-provider error is returned

#### Scenario: Nested manager skips
- **WHEN** a manager is built from a nested manager holding only a password provider, followed by a bearer-token provider, and a bearer token is presented
- **THEN** the bearer-token provider authenticates it

### Requirement: Construction refuses a meaningless provider list
Constructing an authentication manager with no providers, or with any absent provider (including an interface holding a nil value), SHALL fail with a configuration error.

#### Scenario: No providers
- **WHEN** a manager is constructed with no providers
- **THEN** construction fails with a configuration error

#### Scenario: Absent provider in the list
- **WHEN** a manager is constructed with a valid provider and an absent one
- **THEN** construction fails with a configuration error

### Requirement: Identity ports have no silent defaults
A component that needs a user loader, role loader, user provisioner or MFA requirement lookup SHALL NOT substitute an in-memory or empty implementation when none is supplied. When the component cannot work without the port, it SHALL fail at construction with a configuration error naming the port. A component SHALL load users, privileges and the MFA requirement only through the supplied port.

#### Scenario: Missing user loader
- **WHEN** a component that requires a user loader is constructed without one
- **THEN** construction returns a configuration error naming the user loader

#### Scenario: Consumer implementation
- **WHEN** a consumer supplies their own user loader backed by their user table
- **THEN** the component loads users only through it

#### Scenario: No substituted default
- **WHEN** a component that requires a user loader is constructed without one
- **THEN** it does not fall back to an in-memory or empty user store

### Requirement: A success without a principal is a failure
When a deciding provider reports no error but returns no result, or a result without a principal, the manager SHALL return the uniform authentication failure rather than a success.

#### Scenario: Provider returns nothing
- **WHEN** a deciding provider returns neither an error nor a result
- **THEN** the manager returns the uniform authentication failure

#### Scenario: Provider returns a result with no principal
- **WHEN** a deciding provider returns a result whose principal is absent, and no error
- **THEN** the manager returns the uniform authentication failure

### Requirement: Password authentication does not reveal why it failed
The username-and-password provider SHALL return the same uniform failure, identical in status, timing and the work spent, in all of these cases:
- an unknown username;
- a wrong password;
- a correct password for an inactive account.

A failure to load the user other than "not found", and other than the caller's own context ending, SHALL NOT be returned as the uniform failure. It SHALL be returned as a distinct unavailable error, which is not identifiable as the uniform failure, so that a caller can tell an outage of the user store from a refused credential and never counts the outage against the account. The provider SHALL spend the same password work on a load failure as on an unknown username, so the outcome's timing does not change.

For an unknown username and a wrong password the failure SHALL carry no distinguishing error. For a correct password on an inactive account it SHALL also be identifiable, beneath the uniform failure, as the inactive-account refusal, so that a consumer who chooses to may disclose it; nothing else about the outcome SHALL differ. The account's active state SHALL be checked only after the password has been verified. A user-load failure other than "not found", and other than the caller's own context ending, SHALL be logged at error level. A load the caller's own context ended SHALL be returned as the uniform failure, which SHALL also match that context's error, so that a caller can tell that no password was compared. Constructing the provider without a user loader SHALL fail with a configuration error.

#### Scenario: Unknown user
- **WHEN** a username that does not exist is presented
- **THEN** the uniform authentication failure is returned

#### Scenario: Wrong password
- **WHEN** an existing, active username is presented with a wrong password
- **THEN** the uniform authentication failure is returned

#### Scenario: Inactive account
- **WHEN** an inactive account's username is presented with its correct password
- **THEN** the uniform authentication failure is returned, with the same work spent as in the scenarios above
- **AND** the error is also identifiable as the inactive-account refusal, while the errors of the two scenarios above are not

#### Scenario: User store unavailable
- **WHEN** the user loader returns a connection error
- **THEN** the unavailable error is returned, and it is not identifiable as the uniform authentication failure
- **AND** the provider has spent the same password work as for an unknown username
- **AND** an error-level record naming the connection error is logged

#### Scenario: The caller hangs up during the load
- **WHEN** the request's context is cancelled and the user loader fails with that cancellation
- **THEN** the uniform authentication failure is returned, not the unavailable error
- **AND** it also matches the context's cancellation error
- **AND** the record of it is logged at debug level, apart from the error-level records of store outages

### Requirement: An unknown user costs the same password work as a known one
When loading the user fails, or the loaded user has no usable password hash, the password provider SHALL still perform exactly one full password verification against a reference hash that the configured password encoder produced at construction, and SHALL discard that verification's result, so a match against the reference never admits anyone. A stored hash is not usable when it is empty, or when the encoder reports that it does not recognise the hash. Every encoder SHALL report whether it recognises a stored hash. Construction SHALL fail if the reference hash cannot be produced. When no encoder is configured, the default password encoder SHALL be used.

#### Scenario: Default encoder
- **WHEN** a provider built without an encoder receives an unknown username
- **THEN** the default encoder performs one full verification before the failure is returned

#### Scenario: Consumer-supplied encoder
- **WHEN** a provider is built with a consumer's password encoder and receives an unknown username
- **THEN** that encoder performs one full verification against a hash it produced itself

#### Scenario: Reference hash cannot be produced
- **WHEN** the configured encoder fails to produce a hash at construction
- **THEN** construction fails with that error

#### Scenario: Known user without a password
- **WHEN** a provider receives the username of a user created by federated login, who has no password hash
- **THEN** one full verification is performed against the reference hash before the failure is returned, so the refusal costs the same as for an unknown user

#### Scenario: Stored hash the encoder does not recognise
- **WHEN** a provider built with the default encoder receives the username of a user whose stored hash is in a format that encoder does not recognise
- **THEN** one full verification is performed against the reference hash and the authentication fails

#### Scenario: Consumer encoder that does not recognise a hash
- **WHEN** a provider is built with a consumer's encoder that reports it does not recognise a user's stored hash
- **THEN** one full verification is performed against the reference hash and the authentication fails

#### Scenario: Reference password presented
- **WHEN** the password presented for a user without a usable hash happens to match the reference hash
- **THEN** the authentication still fails

### Requirement: Presented secrets are wiped after a successful authentication
After a provider authenticates credentials successfully, it SHALL clear the secret those credentials hold before returning the result.

#### Scenario: Wiped on success
- **WHEN** a correct password is presented
- **THEN** the credentials in the result no longer hold the password

### Requirement: A successful authentication describes itself
A successful authentication SHALL carry:
- a unique authentication identifier;
- the presented credentials, already wiped;
- the resolved principal;
- the time it occurred;
- for password authentication, the time the user's password was last changed, as reported by the user loader (the zero time when unknown).

The password hash SHALL never be part of the result.

#### Scenario: Password success
- **WHEN** a correct password is presented for an active user
- **THEN** the result carries a fresh identifier, the user's principal, the current time and the loader's password-changed time

#### Scenario: Consumer identifier generator
- **WHEN** the provider is configured with a consumer's identifier generator
- **THEN** the result's identifier is the one that generator returned

### Requirement: Bearer tokens are authenticated by a verifier
The bearer-token provider SHALL delegate token verification to the configured token verifier, and SHALL build the principal only from the verified claims. By default it SHALL read the subject as the principal's user identifier; when configured to use usernames, it SHALL read the subject as the principal's username, matching a generator configured the same way. A verified token with no subject SHALL be refused with the uniform authentication failure. A verification error that rejects the token as invalid SHALL be returned as an error that matches both the uniform authentication failure and the verifier's error. A failure to obtain the verification keys from the key source is a dependency failure, not a rejected token: it SHALL be returned with fixed library text that keeps the key source's error reachable, and SHALL NOT match the uniform authentication failure. When the caller's own context has ended and the verification error is that context's error, or the cause it was cancelled with, the provider SHALL return an error that matches the context's error, with fixed library text of its own that does not report the verification keys as unavailable, and that does not match the uniform authentication failure. The verifier SHALL be given the caller's context. The result's identifier SHALL be the token's identifier. Constructing the provider without a verifier SHALL fail with a configuration error. A verifier that is itself a token generator reporting a different subject mode from the provider's SHALL fail construction with a configuration error. A wrapped verifier cannot be checked, and the provider's documentation SHALL say so.

#### Scenario: Generator given as the verifier disagrees
- **WHEN** a provider is constructed with a verifier that is a token generator writing usernames, and the provider reads the subject as the user identifier, or the other way round
- **THEN** construction fails with a configuration error

#### Scenario: Generator given as the verifier agrees
- **WHEN** a provider configured to use usernames is constructed with a verifier that is a token generator writing usernames
- **THEN** construction succeeds

#### Scenario: Wrapped verifier
- **WHEN** a provider is constructed with a verifier that is not itself a token generator
- **THEN** construction succeeds, whichever subject the issuer writes

#### Scenario: Valid token
- **WHEN** a token the verifier accepts, with subject `u-1`, is presented to a default provider
- **THEN** the result's principal has user identifier `u-1` and no username

#### Scenario: Consumer reads the subject as a username
- **WHEN** a token the verifier accepts, with subject `ada`, is presented to a provider configured to use usernames
- **THEN** the result's principal has username `ada` and no user identifier

#### Scenario: Token with no subject
- **WHEN** a token the verifier accepts carries no subject
- **THEN** the returned error matches the uniform authentication failure, and no principal is returned

#### Scenario: Rejected token
- **WHEN** the verifier rejects a token as expired
- **THEN** the returned error matches the uniform authentication failure and the verifier's expiry error

#### Scenario: Key source outage
- **WHEN** the verifier cannot obtain the verification keys because the key source fails
- **THEN** the returned error does not match the uniform authentication failure
- **AND** the key source's error is reachable from it

#### Scenario: Caller leaves during verification
- **WHEN** the caller's context is cancelled and the verifier fails with that cancellation
- **THEN** the returned error matches the context's cancellation
- **AND** it does not match the uniform authentication failure, and its text is not the text reported for a key source outage

#### Scenario: Caller leaves with a cause
- **WHEN** the caller's context is cancelled with a cause, and the verifier fails with that cause
- **THEN** the provider answers as for a caller that left, and its text is not the text reported for a key source outage

#### Scenario: Missing verifier
- **WHEN** a bearer-token provider is constructed without a verifier
- **THEN** construction fails with a configuration error

### Requirement: Authentication refusal logs are bounded and never carry the password
The password provider SHALL write its refusal log records through the log sampler: one record per refusal reason per window, with a reporter so every suppressed record is counted. Log records SHALL NOT contain the submitted password, and SHALL NOT contain the submitted username unless the consumer opts in by an option whose documentation states that users type email addresses, and sometimes passwords, into that field. A user loader failure SHALL be recorded as the diagnostic-redaction capability requires, without its text. The default window SHALL be one minute, configurable by an option that governs only the password provider's logs. A window of zero or less SHALL log every refusal.

#### Scenario: Default sampling
- **WHEN** 50 unknown-username attempts arrive within one minute
- **THEN** one refusal record is written for that minute
- **AND** the 49 suppressed attempts are reported when the key ages out or the provider's logs are flushed

#### Scenario: Consumer disables sampling
- **WHEN** the provider is configured with a log interval of zero and 50 unknown-username attempts arrive
- **THEN** 50 refusal records are written

#### Scenario: Username withheld by default
- **WHEN** an unknown username `alice@example.com` is refused
- **THEN** the refusal record names the reason and does not contain `alice@example.com`

#### Scenario: Consumer opts in
- **WHEN** the provider is configured to include usernames and an unknown username `alice` is refused
- **THEN** the refusal record contains `alice`

### Requirement: The authentication result can travel with a request
The library SHALL provide a way to attach a successful authentication to a request context and read it back. Reading a context with no authentication attached SHALL report that none is present.

#### Scenario: Round trip
- **WHEN** a successful authentication is attached to a context and read back
- **THEN** the same authentication is returned

#### Scenario: Nothing attached
- **WHEN** a context with no authentication is read
- **THEN** the read reports that no authentication is present

### Requirement: A refusal made before checking a password can cost the same password work
The username-and-password provider SHALL offer a decoy verification. It SHALL verify the presented password against the provider's reference hash, without loading the user, and SHALL report nothing about the outcome. The authentication manager SHALL offer it too, delegating to the first provider that supports the credentials and offers it. With no such provider it SHALL do nothing. The manager SHALL report whether any of its providers offers a decoy, so a caller can warn when none will ever be spent.

#### Scenario: Decoy through the password provider
- **WHEN** a decoy verification is asked of a password provider for username `ada`
- **THEN** its encoder performs one full verification against the reference hash
- **AND** the user loader is not called

#### Scenario: Manager delegates
- **WHEN** a manager over a bearer-token provider and a password provider is asked for a decoy verification of username-and-password credentials
- **THEN** the password provider performs it

#### Scenario: No provider offers it
- **WHEN** a manager whose only provider does not offer a decoy verification is asked for one
- **THEN** no verification runs and nothing is reported
- **AND** the manager reports that it offers no decoy

### Requirement: A typed-nil credential is refused, not dereferenced
A provider SHALL treat presented credentials that are a nil pointer of a kind it handles as unsupported credentials, both when authenticating and when spending a decoy verification, and SHALL NOT panic.

#### Scenario: Typed-nil username and password
- **WHEN** the password provider is given a nil username-and-password credential
- **THEN** it returns the unsupported-credentials error and does not panic

### Requirement: Login by email is off by default
The username-and-password provider SHALL load users by username only, unless the consumer turns on login by email. Turning it on with a user loader that cannot load by email SHALL fail construction with a configuration error.

#### Scenario: Default
- **WHEN** a provider built without login by email is presented `ada@example.com`, the verified email of user `ada`, with her correct password
- **THEN** the uniform authentication failure is returned

#### Scenario: Loader cannot load by email
- **WHEN** a provider is built with login by email over a loader that does not implement the email loader
- **THEN** construction fails with a configuration error

### Requirement: An identifier resolves by username first, then by verified email
With login by email on, the provider SHALL load the presented identifier as a username and, only when that is not found, as an email through the email loader. A user found either way SHALL be authenticated exactly as a user found by username. An identifier found as neither SHALL get the uniform failure.

#### Scenario: Email login
- **WHEN** login by email is on and `ADA@example.com`, `ada`'s verified email, is presented with her correct password
- **THEN** authentication succeeds and the principal is `ada`

#### Scenario: Unverified email
- **WHEN** login by email is on and `ada`'s unverified email is presented with her correct password
- **THEN** the uniform authentication failure is returned

### Requirement: An identifier that names two users is refused
With login by email on, when the presented identifier is found as one user's username and, ignoring case, as a different live user's verified email, the provider SHALL return the uniform failure without verifying the password, SHALL spend the same password work as for an unknown user, and SHALL report the conflict as an event.

#### Scenario: Conflicting data
- **WHEN** a consumer's store holds user `x@example.com` and another user whose verified email is `x@example.com`, and `x@example.com` is presented
- **THEN** the uniform failure is returned and an identifier-conflict event is emitted

### Requirement: Email login reveals nothing an unknown username would not
With login by email on, an unknown identifier, an unverified email and a load failure SHALL produce the same outcomes and spend the same password work as the username-only provider does for an unknown username and a load failure.

#### Scenario: Unknown email
- **WHEN** login by email is on and `nobody@example.com` is presented
- **THEN** the uniform failure is returned after the same password work as for an unknown username

#### Scenario: Email store unavailable
- **WHEN** the username lookup reports not found and the email lookup fails with a connection error
- **THEN** the unavailable error is returned, as for a username lookup outage

### Requirement: Only an identifier that can be an email is looked up as one
With login by email on, an identifier without `@` SHALL never be looked up as an email, so a plain username keeps the username-only path and cost. The email lookup SHALL be made when the username lookup reports not found and, for an identifier containing `@`, also after a username hit, to detect an identifier that is one user's username and another's verified email.

#### Scenario: Plain username
- **WHEN** login by email is on and `alice` is presented
- **THEN** only the username lookup is made

#### Scenario: Username containing `@`
- **WHEN** login by email is on and `carol@example.com` names a user by username
- **THEN** the email lookup is also made, to detect a conflict

### Requirement: An account without a username is refused
The username-and-password provider SHALL refuse a user its loader returns with an empty username, by username or by email, whether login by email is on or off, with the uniform authentication failure after the same password work as for an unknown user.

#### Scenario: Loader omits the username
- **WHEN** the loader answers `ada` with a record whose username is empty, and the correct password is presented
- **THEN** the uniform authentication failure is returned and no principal is built

### Requirement: Concurrent password derivations are bounded by default
The built-in password authenticator SHALL run at most a fixed number of password derivations at once (verifications, decoys and the encode of a hash upgrade), by default `GOMAXPROCS` at construction and at least one. A verification, decoy or upgrade encode made without a held slot SHALL wait for one bounded only by its context, and SHALL never be refused as busy. The slots and the acquisition wait SHALL be replaceable; slots below one or a negative wait SHALL fail construction.

#### Scenario: Derivations bounded
- **WHEN** an authenticator with 2 slots receives 10 concurrent direct attempts whose derivations are held in flight
- **THEN** at most 2 derivations run at once, and the others wait without being refused

#### Scenario: Decoy without a held slot
- **WHEN** a decoy verification is asked while every slot is held, with a context that does not end
- **THEN** it waits for a slot and performs one full verification against the reference hash

#### Scenario: Context ends while waiting
- **WHEN** a direct attempt's context is cancelled while it waits for a slot
- **THEN** it fails with an error matching the context's error, and no slot leaks

#### Scenario: Upgrade encode
- **WHEN** a successful login's hash upgrade is encoded while every slot is held
- **THEN** the encode waits for a slot, and releases it before the upgraded hash is written

#### Scenario: Invalid configuration
- **WHEN** the consumer sets 0 slots, or a negative wait
- **THEN** construction fails with a configuration error naming the setting

#### Scenario: Default slots
- **WHEN** the authenticator is built without the option where `GOMAXPROCS` is 4
- **THEN** it holds 4 slots and an acquisition wait of two seconds

### Requirement: A verification slot is taken ahead and only that can be refused as busy
The authenticator SHALL offer taking a slot before an attempt. Taking one SHALL check the context first, wait at most the acquisition wait, two seconds by default, and otherwise refuse with the busy error. Derivations under a held slot SHALL NOT take another, only until it is released. An authentication manager SHALL take the slot of the member that decides passwords, and SHALL grant one without waiting when none offers slots.

#### Scenario: Busy at acquisition
- **WHEN** a caller asks for a slot of an authenticator with 1 slot and a wait of 0 while that slot is held
- **THEN** it is refused with the busy error

#### Scenario: Context already ended
- **WHEN** a caller asks for a slot with a cancelled context while a slot is free
- **THEN** it is refused with an error matching both the busy error and the context's error, and takes no slot

#### Scenario: Re-entry under a held slot
- **WHEN** a caller holds the only slot and then authenticates, through a manager, under it
- **THEN** the attempt is judged without waiting for a second slot

#### Scenario: Released slot is not reused
- **WHEN** a caller releases its slot and then authenticates with the same context while another caller holds the only slot
- **THEN** the attempt waits for a slot

#### Scenario: Manager without slots
- **WHEN** a manager none of whose members offers slots is asked for one
- **THEN** it grants one at once, and the release does nothing
