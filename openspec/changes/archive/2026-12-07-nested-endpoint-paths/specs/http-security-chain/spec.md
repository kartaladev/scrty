# Spec Delta

## ADDED Requirements

### Requirement: Built-in endpoints can take parameters anywhere in their path
A built-in endpoint SHALL be able to declare a path of literal segments and parameters, each parameter matching exactly one non-empty segment and each literal matching its segment exactly. Such a path SHALL be resolved under the base path like every endpoint path, and listed by the chain's endpoint inventory with its parameters written `{name}` and its own match kind.

#### Scenario: Nested operation answers
- **WHEN** a chain answers a test operation declared at `/things/{id}/archive` and receives `POST /things/42/archive`
- **THEN** the operation runs with `id` equal to `42`

#### Scenario: Deeper and shallower paths
- **WHEN** the same chain receives `POST /things/42/archive/now` and `POST /things/archive`
- **THEN** neither runs the operation

#### Scenario: Under a base path
- **WHEN** the base path is `/auth` and the chain receives `POST /auth/things/42/archive`
- **THEN** the operation runs with `id` equal to `42`

#### Scenario: Listed
- **WHEN** the consumer lists the chain's endpoints
- **THEN** the operation is listed at `/auth/things/{id}/archive` with the template match kind

### Requirement: An encoded slash never moves a parameter into a literal segment
A request to a parameterised built-in path SHALL be matched segment by segment on its escaped form, each parameter value decoded on its own. A parameter value that decodes to a string containing `/` SHALL be refused as a malformed request. A request whose decoded path has the shape of a parameterised built-in path that its escaped path does not match SHALL also be refused as malformed, before its method or credentials are judged.

#### Scenario: Encoded slash reaching a literal
- **WHEN** the chain receives `POST /things/x%2Farchive` while answering `/things/{id}/archive`
- **THEN** the request is refused as malformed, the operation does not run and the consumer's handler is not called

#### Scenario: Encoded letter in a literal
- **WHEN** the chain receives `POST /things/42/%61rchive` while answering `/things/{id}/archive`
- **THEN** the request is refused as malformed

#### Scenario: Malformed before method and credentials
- **WHEN** the chain receives `GET /things/x%2Farchive` with no credentials, while answering only `POST` at `/things/{id}/archive` with authentication required
- **THEN** the request is refused as malformed, not as a wrong method or as unauthenticated

#### Scenario: Encoded slash inside a value
- **WHEN** the chain receives `POST /things/a%2Fb/archive`
- **THEN** the request is refused as malformed

#### Scenario: Encoded other character
- **WHEN** the chain receives `POST /things/a%20b/archive`
- **THEN** the operation runs with `id` equal to `a b`

#### Scenario: Every framework hands over the escaped path
- **WHEN** `POST /things/x%2Farchive`, `POST /things/a%2Fb/archive` and `POST /things/a%20b/archive` are sent through the net/http, gin and fiber adapters
- **THEN** each adapter hands the chain the request's escaped path unchanged

### Requirement: Collisions are judged across parameters anywhere in a path
Building a chain SHALL fail with a configuration error when two built-in operations whose methods meet would answer one resolved request path, judging every segment of a parameterised path. Two operations with the same segments and parameters in the same places SHALL collide unless they are operations of one feature that declare a shared path and differ in method. Operations whose paths differ in segment count or in a literal SHALL NOT collide on that account.

#### Scenario: Nested beside its parent
- **WHEN** one feature answers `GET /things/{id}` and `POST /things/{id}/archive`
- **THEN** the chain is built

#### Scenario: Same shape in two features
- **WHEN** two features both answer `POST` on `/things/{id}/archive` and `/things/{key}/archive`
- **THEN** construction fails with a configuration error naming both settings and both paths

#### Scenario: Literal against a parameter
- **WHEN** one feature answers `POST /things/{id}/archive` and another `POST /things/all/archive`
- **THEN** construction fails with a configuration error

#### Scenario: Under another feature's subtree
- **WHEN** one feature answers everything beneath `/things` and another answers `POST /things/{id}/archive`
- **THEN** construction fails with a configuration error

#### Scenario: Declared sharing by method
- **WHEN** one feature answers `GET`, `PATCH` and `DELETE` on `/things/{id}`, declared as a shared path
- **THEN** the chain is built

### Requirement: Confinement and stale-route checks match parameters anywhere in a path
Session-reference confinement, the recovery cool-down's stale-route check and the CSRF stale-exemption check SHALL judge a parameterised endpoint path segment by segment, each parameter matching one non-empty segment, exactly as the endpoint itself matches.

#### Scenario: Confined reference on a nested operation
- **WHEN** confinement is configured and a live session reference is sent to `POST /things/42/archive`, which the chain answers
- **THEN** the request is not refused as outside the accepted requests

#### Scenario: Confined reference deeper than the template
- **WHEN** confinement is configured and a live session reference is sent to `POST /things/42/archive/now`
- **THEN** the request is refused as outside the accepted requests

#### Scenario: Stale CSRF exemption over a moved nested endpoint
- **WHEN** the base path moves `/things/{id}/archive` to `/auth/things/{id}/archive` and the consumer keeps a CSRF exemption for `POST /things/*/archive`
- **THEN** construction fails with a configuration error naming the stale exemption

#### Scenario: Stale cool-down route over a moved nested endpoint
- **WHEN** the base path moves the same endpoint and the consumer's recovery cool-down still marks `POST /things/42/archive`
- **THEN** construction fails with a configuration error naming the stale route

### Requirement: Collisions between paths with no inner parameter are judged as before
Two operations neither of which has a literal segment after a parameter SHALL be judged for collisions exactly as they were before parameterised paths were added, including the refusal of two operations at one prefix told apart only by method.

#### Scenario: Listing at a verify prefix
- **WHEN** the second-factor method listing is placed at the second-factor verify prefix itself
- **THEN** construction still fails, naming both settings, as told apart only by method
