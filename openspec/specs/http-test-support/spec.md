# http-test-support Specification

## Purpose

Lets an application test its security-protected routes and services as a declared user, per chain or per request, with its real authorization running, identically on net/http, gin and fiber, and without any way to reach production.

## Requirements

### Requirement: A realm user is signed in to the consumer's own chain
The library SHALL offer a test realm of declared users and a chain option that signs a realm user in to the chain the consumer builds. Only the first factor SHALL be replaced: the chain's authorization stage, per-route guards, refusal mapping and response headers SHALL run as they do for a caller a real first factor authenticated.

#### Scenario: A privileged user reaches the route
- **GIVEN** a realm whose only user's role grants READ on a resource, and a chain whose authorizer judges privileges through the realm
- **WHEN** a request to a route guarded by READ on that resource is sent without any credential
- **THEN** the route runs and sees that user as the caller

#### Scenario: A user without the privilege is refused by the real guard
- **GIVEN** a realm whose only user's role grants no privilege on a resource
- **WHEN** a request to a route guarded by READ on that resource is sent
- **THEN** the chain answers 403, exactly as it answers an authenticated caller lacking the privilege

### Requirement: Every adapter produces the same realm outcome
Signing realm users in SHALL produce the same status, the same library-set headers and the same refusal error on net/http, gin and fiber, for the same realm, chain options and request. A shared scenario set SHALL run through all three, covering a default user, a selected user, an anonymous selection, an unknown selection, an identity conflict, a closed realm, a privilege refusal and a session-gate refusal.

#### Scenario: Same privilege refusal on every framework
- **WHEN** the same request from a realm user lacking a privilege is sent to the same guarded route through net/http, gin and fiber
- **THEN** all three answer 403 with the same library-set headers

#### Scenario: Same selection on fiber despite its test harness
- **WHEN** a request selected to run as a named realm user is sent through fiber's in-process test harness
- **THEN** the route sees that named user, as it does on net/http and gin

### Requirement: A realm with one user signs that user in by default
A realm declaring exactly one user SHALL make that user its default. A realm declaring several users SHALL have no default unless the consumer names one. A request carrying no realm selection SHALL run as the default user, or anonymous when the realm has no default.

#### Scenario: One-user realm needs no per-request step
- **GIVEN** a realm declaring one user
- **WHEN** a request is sent with no realm selection and no credential
- **THEN** it runs as that user

#### Scenario: Several users and no default means anonymous
- **GIVEN** a realm declaring two users and no default
- **WHEN** a request to a route that requires an authenticated caller is sent with no realm selection
- **THEN** the chain answers 401, as it answers an anonymous request

#### Scenario: Consumer names a default among several users
- **GIVEN** a realm declaring two users and naming the second as default
- **WHEN** a request is sent with no realm selection
- **THEN** it runs as the second user

### Requirement: A test selects the user per request
A test SHALL be able to select, for one request, which realm user it runs as, without rebuilding the chain or the router. Requests to one chain SHALL each run as the user they select, including requests served concurrently.

#### Scenario: Two requests, two users, one chain
- **GIVEN** one chain wired with a realm declaring a privileged and an unprivileged user
- **WHEN** one request selects the privileged user and another selects the unprivileged user, both to the same guarded route
- **THEN** the first is served and the second is answered 403

#### Scenario: Concurrent selections do not leak
- **WHEN** many requests selecting different realm users are served concurrently by one chain
- **THEN** each route invocation sees exactly the user its request selected

### Requirement: A test can select an anonymous request
A test SHALL be able to select, for one request, that it runs anonymous, even when the realm has a default user.

#### Scenario: Anonymous overrides the default user
- **GIVEN** a realm declaring one user
- **WHEN** a request selected as anonymous is sent to a route that requires an authenticated caller
- **THEN** the chain answers 401

### Requirement: A real credential takes precedence over the default user
When a real first factor on the chain has authenticated the request and the request carries no realm selection, the realm SHALL leave that caller unchanged.

#### Scenario: Real bearer token beside a one-user realm
- **GIVEN** a chain with bearer token authentication and a one-user realm
- **WHEN** a request carries a valid bearer token for another user and no realm selection
- **THEN** the route sees the token's user, not the realm's default

### Requirement: A selection on a request a real credential authenticated is refused
When a request reaching the realm carries a realm selection, named user or anonymous, and already carries a caller (one a real first factor on the chain authenticated, or one placed on the request's context before the chain), the chain SHALL refuse the request as a configuration error, answered 500. The error SHALL be distinguishable from every other refusal and SHALL name neither the selection value nor a user.

#### Scenario: Token and selection on one request
- **GIVEN** a chain with bearer token authentication and a realm
- **WHEN** a request carries a valid bearer token and a realm selection
- **THEN** the chain answers 500 and the route does not run, with an error identifying an identity conflict

### Requirement: A selection the realm did not issue is refused
A realm selection SHALL be an unguessable value issued by the realm, never a user's key. A request reaching the realm and carrying a selection value that this realm did not issue, whether another realm's, malformed or forged, SHALL be refused as a configuration error, answered 500, with an error distinguishable from every other refusal. A request answered by a chain endpoint that runs before the realm does not reach it, and is answered by that endpoint's own rules.

#### Scenario: Another realm's selection
- **GIVEN** two realms, each declaring a user with the same key
- **WHEN** a request selected through the first realm is sent to a chain wired with the second
- **THEN** the chain answers 500 and the route does not run, with an error identifying an unknown selection

#### Scenario: Selection forged from a user's key
- **WHEN** a request carries the realm selection header set to a declared user's key
- **THEN** the chain answers 500 and the route does not run

### Requirement: The selection is removed before the route
For every request reaching the realm, the chain SHALL remove the realm selection from the request before the route runs, on every adapter, so the route, its middleware and its logs cannot read it.

#### Scenario: Route sees no selection
- **WHEN** a request selected as a realm user reaches the route on net/http, gin or fiber
- **THEN** the request the route reads carries no realm selection header

### Requirement: The selection header name is replaceable
The realm SHALL carry its selection in a documented default header. The consumer SHALL be able to name another header for a realm, and that realm SHALL then read and remove only the named header.

#### Scenario: Consumer renames the header
- **GIVEN** a realm configured with a custom header name
- **WHEN** a request selected through that realm is sent
- **THEN** the selection travels in the custom header, the route runs as the selected user, and the default header is neither read nor required

### Requirement: The realm supplies the privileges its roles grant
The realm SHALL serve as the role source a privilege authorizer loads through. A role SHALL grant exactly the privileges declared for it. A user declared with privileges and no named role SHALL receive a role of its own that no declared role's name can collide with. A role the realm does not know SHALL report that it grants no privileges, as the role-source contract defines.

#### Scenario: Shared role
- **GIVEN** a realm declaring a role granting UPDATE on a resource, and two users holding that role
- **WHEN** each user's request reaches a route guarded by UPDATE on that resource
- **THEN** both are served

#### Scenario: Unknown role
- **WHEN** the realm is asked for the privileges of a role it does not declare
- **THEN** it reports that the role grants no privileges

#### Scenario: Consumer uses their own role source
- **GIVEN** a chain whose authorizer loads roles from the consumer's own role source, and a realm user whose active role is named in that source
- **WHEN** the user's request reaches a guarded route
- **THEN** the consumer's role source decides, and the realm supplies only the caller

### Requirement: A realm user has documented defaults and every field is replaceable
A declared user SHALL default to its key as identifier, username and display name, its first role as active role, no organization, the user kind and no scopes. A user declared with no role and no privilege SHALL hold a role granting nothing. The consumer SHALL be able to set each of these, the super-role flag and the service kind.

#### Scenario: Defaults
- **WHEN** a user is declared with only a key
- **THEN** the caller the route sees has that key as identifier, username and display name, no organization, the user kind, and every privilege check refuses it

#### Scenario: Overrides
- **WHEN** a user is declared with an explicit identifier, organization, second role made active and scopes
- **THEN** the caller the route sees carries exactly those values

### Requirement: A realm user has no session by default
A realm user SHALL be signed in without a session by default. The session gates SHALL judge it as they judge a caller authenticated without a session.

#### Scenario: Gates pass a sessionless user
- **GIVEN** a chain enabling the second-factor and password-change gates, and a realm user declared without session state
- **WHEN** the user's request reaches a guarded route
- **THEN** neither gate refuses it

### Requirement: A realm user can opt into a session state
A user SHALL be able to declare a session state: second factor pending, or password change pending. Such a user's request SHALL carry a fresh session created through the session manager the consumer gives the realm, holding that state, and the chain's gates SHALL judge it as they judge a stored session in that state.

#### Scenario: Pending second factor reaches the gate
- **GIVEN** a chain enabling the second-factor gate, and a realm user declared with a pending second factor and given the chain's session manager
- **WHEN** the user's request reaches a guarded route
- **THEN** the second-factor gate refuses it with its challenge, as it refuses a stored session owing a second factor

#### Scenario: Pending password change reaches the gate
- **GIVEN** a chain enabling the password-change gate, and a realm user declared with a pending password change
- **WHEN** the user's request reaches a guarded route
- **THEN** the password-change gate refuses it with its challenge

#### Scenario: Session store failure
- **WHEN** the session manager's store fails while the realm creates or loads a session state
- **THEN** the request is refused as the chain refuses any failing port, and the route does not run

### Requirement: A realm user can be declared signed in a given time ago
A user SHALL be able to declare a session signed in a given duration, zero or more, before each request, alone or with one pending state. Each such request SHALL carry a fresh session whose authentication time is the session manager's now less that duration, so every request judges the same age. A pending state declared without a duration SHALL be signed in at the request's time. The recency guards SHALL judge the session as they judge a stored session of that age.

#### Scenario: Recently signed-in user passes the recency guard
- **GIVEN** a chain whose recency guard has a 15-minute window, and a realm user declared as signed in one minute ago, given the chain's session manager
- **WHEN** the user's request reaches a route guarded by the recency guard
- **THEN** the route runs

#### Scenario: Long-ago signed-in user is refused by the recency guard
- **GIVEN** the same chain, and a realm user declared as signed in one hour ago
- **WHEN** the user's request reaches the same route
- **THEN** the recency guard refuses it with its reauthentication refusal, and the route does not run

### Requirement: The recovery cool-down judges a realm session when the realm is given first
The realm's chain option SHALL be documented as needing to come before the recovery cool-down's option. Given first, the cool-down SHALL judge a realm user's session as it judges a stored session of that user. Given after, the realm's session is not judged by the cool-down, and that limit SHALL be documented.

#### Scenario: Realm given before the recovery cool-down
- **GIVEN** a chain enabling the recovery cool-down on a route, a recovery completed just now for a realm user with a session, and the realm's chain option given before the cool-down's option
- **WHEN** the user's request reaches that route
- **THEN** the cool-down refuses it, as it refuses a stored session of that user

### Requirement: Realm configuration mistakes fail at construction
Building a realm SHALL fail the building test, before any request, when two users or two roles share a key, when a user's active role is not among its roles, when a user declares both pending states or any session option twice, when a user declares a negative signed-in duration, when a session state is declared and no session manager is given, or when a default user names an undeclared user.

#### Scenario: Session state without a session manager
- **WHEN** a realm is built with a user declaring a pending second factor and no session manager
- **THEN** building the realm fails the test with a message naming the missing session manager

#### Scenario: Duplicate user key
- **WHEN** a realm is built declaring two users with the same key
- **THEN** building the realm fails the test with a message naming the key

### Requirement: A realm whose building failed signs nobody in
A realm whose building reported a failure SHALL sign nobody in, even when the test's failure report did not stop the test. Wiring such a realm into a chain SHALL be refused as a configuration error when the chain is built.

#### Scenario: Failure report that does not stop the test
- **GIVEN** a test whose failure report records the failure without stopping
- **WHEN** a realm is built declaring two users with the same key, and its chain option is given to a chain
- **THEN** building the chain fails with a configuration error

### Requirement: Selecting an undeclared user fails the calling test
Selecting, for a request or a context, a user the realm does not declare SHALL fail the test that made the selection immediately, naming the user. It SHALL fail that test, and not a parent test.

#### Scenario: Typo in a subtest
- **WHEN** a subtest selects a user key the realm does not declare
- **THEN** that subtest fails naming the key, and no request is sent

### Requirement: A realm user can be published on a plain context
The realm SHALL publish a declared user on a context, for code tested without an HTTP request, so that every reader of the caller and of the authentication result sees that user. The result SHALL derive from the given context and keep its values and cancellation. The published authentication time SHALL be the realm's clock's now, the system clock by default, and the consumer SHALL be able to give the realm another clock.

#### Scenario: Consumer's clock sets the authentication time
- **GIVEN** a realm given a fixed test clock
- **WHEN** a user is published on a context
- **THEN** the authentication result read from that context carries the test clock's time

#### Scenario: Repository reads the acting user
- **WHEN** a repository method reading the caller from its context is called with a context publishing a realm user
- **THEN** it reads that user's identifier

#### Scenario: Parent cancellation still applies
- **WHEN** the context the user was published on is cancelled
- **THEN** the derived context is cancelled too

### Requirement: A realm can only be built inside a test binary
Building a realm SHALL require the running test, and SHALL be refused, by panicking at construction, in a program not built as a test binary.

#### Scenario: Production binary
- **WHEN** a program built for production builds a realm
- **THEN** construction panics with a message stating that the realm is test-only, and no chain option is produced

### Requirement: A realm closes when its test ends
When the test that built a realm ends, the realm SHALL stop signing anyone in. A chain wired with a closed realm SHALL refuse, as a configuration error, every request that reaches the realm, answered 500, with an error distinguishable from every other refusal.

#### Scenario: Realm outlives its test
- **GIVEN** a chain wired with a realm whose building test has ended
- **WHEN** a request reaches the chain
- **THEN** the chain answers 500 and the route does not run, with an error identifying a closed realm

### Requirement: No scrty production code imports the test support
No non-test file in any scrty module other than the shared test module SHALL import the test-support package. The shared test module is exempt because no other module requires it, so its files never reach a consumer's build. This SHALL be enforced by a check that fails the build gates.

#### Scenario: Production import is caught
- **WHEN** a non-test file in any scrty module other than the shared test module imports the test-support package
- **THEN** the build gates fail naming the file

#### Scenario: Shared test module may import it
- **WHEN** a non-test file in the shared test module, such as the conformance suite, imports the test-support package
- **THEN** the build gates pass
