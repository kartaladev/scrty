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

## ADDED Requirements

### Requirement: A request path with an empty segment is refused before the chain runs
Beside the dot-segment check, the chain SHALL refuse with the malformed-request error (400) a request whose path, read as sent or decoded once, holds two consecutive separators, so that no router that collapses them can serve a path the chain's rules and matchers judged differently. A single trailing slash and the root path SHALL NOT be refused. There SHALL be no option to turn this off.

#### Scenario: Leading double slash
- **WHEN** a request for `//admin/users` reaches a gin engine with `RemoveExtraSlash` on and a chain whose rules deny the prefix `/admin`
- **THEN** it is refused with 400 and neither the rules nor the handler run

#### Scenario: Interior and encoded double slash
- **WHEN** a request is sent for `/admin//users` or `/admin%2F/users`
- **THEN** it is refused with 400

#### Scenario: Trailing slash and root
- **WHEN** a request is sent for `/admin/users/` or `/`
- **THEN** it is not refused by this check

#### Scenario: Refusal carries the security headers
- **WHEN** security headers are enabled and a request for `//a` is refused
- **THEN** the 400 response carries the layer's headers
