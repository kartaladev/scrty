## ADDED Requirements

### Requirement: The fiber adapter declares fiber's routing fold
The fiber integration SHALL declare on every request the folding its application's router applies: case folding when `CaseSensitive` is false, trailing-slash folding when `StrictRouting` is false, read once when its middleware is built. The net/http and gin integrations SHALL declare none. The shared conformance suite SHALL check, over a real connection, that a deny rule for a fiber route selects every path fiber routes to it.

#### Scenario: fiber defaults
- **WHEN** a fiber application with default settings permits authenticated users, denies `/admin/**` to everyone without role `admin`, and a user without that role sends `GET /ADMIN/users`
- **THEN** the chain refuses the request and the `/admin/users` handler does not run

#### Scenario: fiber trailing slash
- **WHEN** the same application receives `GET /admin/users/` from that user
- **THEN** the chain refuses the request and the handler does not run

#### Scenario: Consumer chose exact routing
- **WHEN** the fiber application sets `CaseSensitive` and `StrictRouting` to true, and the user sends `GET /ADMIN/users`
- **THEN** the deny rule does not match, and fiber answers 404 because no route matches

#### Scenario: Other frameworks unchanged
- **WHEN** the same rules run on net/http and on gin, and the user sends `GET /ADMIN/users`
- **THEN** the deny rule does not match, and no `/admin/users` handler runs
