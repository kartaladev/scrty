## MODIFIED Requirements

### Requirement: Every adapter produces the same outcome
The net/http, gin and fiber integrations SHALL run the same chain built from the same options. For the same request and configuration they SHALL produce the same status, the same library-set headers, the same session and attempt side effects, and the same refusal error, except where the frameworks themselves route the request to different handlers: there, each integration's rules SHALL select what its own router routes. A shared conformance suite SHALL run every chain scenario through all three. The scenarios SHALL cover:
- login success and failure;
- lockout;
- bearer token verification;
- rule and guard allow and deny;
- a challenge;
- an endpoint answered by the chain;
- context propagation;
- an unattributable address.

#### Scenario: Same refusal on every framework
- **WHEN** the same request with a wrong password is sent to form login through net/http, gin and fiber, each with no error handling configured
- **THEN** all three answer 401 with no error text and record one failed attempt

#### Scenario: Same configuration mistakes
- **WHEN** a chain enabling form login without a session manager is built for gin or for fiber
- **THEN** construction fails with the same error as for net/http

## ADDED Requirements

### Requirement: The fiber adapter declares fiber's routing fold
The fiber integration SHALL declare on every request the folding that the application serving it applies: case folding when `CaseSensitive` is false, trailing-slash folding when `StrictRouting` is false, read from that application's configuration for each request. The net/http and gin integrations SHALL declare none. The shared conformance suite SHALL check, over a real connection, that a deny rule for a fiber route selects every path fiber routes to it, with and without client resolution.

#### Scenario: fiber defaults
- **WHEN** a fiber application with default settings permits authenticated users, denies the prefix `/admin` to everyone without role `admin`, and a user without that role sends `GET /ADMIN/users`
- **THEN** the chain refuses the request and the `/admin/users` handler does not run

#### Scenario: fiber trailing slash
- **WHEN** the same application denies exactly `/admin/users` instead, and the user sends `GET /admin/users/`
- **THEN** the chain refuses the request and the handler does not run

#### Scenario: fiber behind the HTTPS deployment option
- **WHEN** the application of "fiber defaults" also uses the HTTPS deployment option, and the user sends `GET /ADMIN/users`
- **THEN** the chain refuses the request and the handler does not run

#### Scenario: Consumer chose exact routing
- **WHEN** the fiber application sets `CaseSensitive` and `StrictRouting` to true, and the user sends `GET /ADMIN/users`
- **THEN** the deny rule does not match, and fiber answers 404 because no route matches

#### Scenario: Mounted sub-application
- **WHEN** a sub-application with `CaseSensitive` set to true is mounted under a parent with default settings, and the user sends `GET /V1/ADMIN/users` for its `/v1/admin/users` route
- **THEN** fiber routes it under the parent's settings, and the deny rule selects it

#### Scenario: Other frameworks unchanged
- **WHEN** the same rules run on net/http and on gin, and the user sends `GET /ADMIN/users`
- **THEN** the deny rule does not match, and no `/admin/users` handler runs
