# Spec Delta

## MODIFIED Requirements

### Requirement: A request path with a dot segment is refused before the chain runs
After client resolution and before any interceptor, the chain SHALL refuse with the malformed-request error (400) a request whose path, read as sent and again decoded once, holds a `.` or `..` segment, and one whose path does not decode. The refusal SHALL carry the security headers when that layer is enabled. There SHALL be no option to turn this off.

#### Scenario: Parent segment
- **WHEN** a request for `/public/../admin/users` reaches a chain whose rules permit `/public` and deny `/admin`
- **THEN** it is refused with 400 and neither the rules nor the handler run

#### Scenario: Encoded parent segment
- **WHEN** a request is sent for `/public/%2e%2e/admin/users` or `/public/%2E%2E/admin/users`
- **THEN** it is refused with 400

#### Scenario: Segments joined by an encoded slash
- **WHEN** a request is sent for `/public%2F..%2Fadmin/users`
- **THEN** it is refused with 400, because its decoded path holds a `..` segment

#### Scenario: Current-directory segment
- **WHEN** a request is sent for `/account/./delete` or `/account/%2e/delete`
- **THEN** it is refused with 400, so a route marked for the recovery cool-down cannot be reached by such a path

#### Scenario: Undecodable path
- **WHEN** a request path holds a percent sign not followed by two hexadecimal digits, through an adapter that passes such a path on
- **THEN** it is refused with 400

#### Scenario: Dots inside a segment
- **WHEN** a request is sent for `/files/report..v2.txt` or `/.well-known/jwks.json`
- **THEN** it is not refused by this check

#### Scenario: Refusal carries the security headers
- **WHEN** security headers are enabled and a request for `/a/../b` is refused
- **THEN** the 400 response carries the layer's headers, as a refusal by client resolution does

#### Scenario: Refusal behind a trusted proxy
- **WHEN** security headers are enabled, a trusted proxy forwards a request as HTTPS, and the request for `/a/../b` is refused
- **THEN** the 400 response carries the headers sent only on secure responses

### Requirement: The cool-down guard runs after authentication
When the recovery cool-down is enabled, the chain SHALL register its guard after bearer authentication, so it sees the session's user. It SHALL act only on the requests the consumer marked, each marked by method and path. A request SHALL match a marked route when its method is the marked method, treating `HEAD` as `GET`, and its path equals the marked path ignoring ASCII letter case and a trailing slash (a marked or requested `/` stays `/`; a run of slashes is refused before the chain runs), so that no framework's lenient routing can reach a marked route by a path the guard does not match. Matching SHALL be this broad only for the cool-down, whose matches refuse; every path the chain exempts from a gate or answers itself SHALL stay an exact match. It SHALL let requests without a session through for later interceptors to decide.

#### Scenario: Unauthenticated marked request
- **WHEN** a request without a session posts to a marked route
- **THEN** the cool-down guard does not refuse it, and authorization decides

#### Scenario: Letter case and trailing slash
- **WHEN** `POST /account/email` is marked and a recovered session inside its cool-down posts to `/Account/Email` or `/account/email/`
- **THEN** the request is refused as it would be on `/account/email`, and a post to `/account/email//` is refused with 400 before the chain runs

#### Scenario: HEAD on a marked GET route
- **WHEN** `GET /account/export` is marked and a recovered session inside its cool-down sends `HEAD /account/export`
- **THEN** the request is refused

#### Scenario: Gate exemptions stay exact
- **WHEN** a session pending a second factor sends `POST /MFA/verify/totp` to a chain whose verify prefix is `/mfa/verify`
- **THEN** the MFA gate does not exempt it, and refuses it

## ADDED Requirements

### Requirement: A request path with an empty segment is refused before the chain runs
Beside the dot-segment check, the chain SHALL refuse with the malformed-request error (400) a request whose path, read as sent and again decoded once, holds an empty segment: two `/` in a row, counting a decoded `%2F` as `/`. The query SHALL NOT be read. A single trailing slash and the root path SHALL NOT be refused. There SHALL be no option to turn this off.

#### Scenario: Leading double slash
- **WHEN** a request for `//admin/users` reaches a gin engine with `RemoveExtraSlash` on and a chain whose rules deny the prefix `/admin`
- **THEN** it is refused with 400 and neither the rules nor the handler run

#### Scenario: Encoded leading slash
- **WHEN** a request for `/%2Fadmin/users` reaches a gin engine with `RemoveExtraSlash` on and a chain whose rules deny the prefix `/admin`
- **THEN** it is refused with 400 and neither the rules nor the handler run

#### Scenario: Interior, trailing and encoded double slash
- **WHEN** a request is sent for `/admin//users`, `/a//`, `/%2F` or `/admin%2F/users`
- **THEN** it is refused with 400

#### Scenario: URL inside a path segment
- **WHEN** a request is sent for `/proxy/https%3A%2F%2Fexample.com`
- **THEN** it is refused with 400, because its decoded path holds an empty segment

#### Scenario: Double slash in the query
- **WHEN** a request is sent for `/search?next=//example.com`
- **THEN** it is not refused by this check

#### Scenario: Trailing slash and root
- **WHEN** a request is sent for `/admin/users/` or `/`
- **THEN** it is not refused by this check

#### Scenario: Refusal carries the security headers
- **WHEN** security headers are enabled and a request for `//a` is refused
- **THEN** the 400 response carries the layer's headers
