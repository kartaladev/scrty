## MODIFIED Requirements

### Requirement: API responses get a minimal profile chosen by route
The consumer SHALL be able to assign a header profile to the requests a request matcher (`http-request-matching`) selects: a built-in matcher, a composition of matchers, or a function of the request. The library SHALL provide an API profile that sets `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`, and sets no nonce. The first profile whose matcher selects a request SHALL apply; a request no profile selects SHALL get the document set. The layer SHALL NOT choose a profile by inspecting the response. Assigning a profile with no matcher SHALL fail construction.

#### Scenario: API route
- **WHEN** the API profile is assigned to the path prefix `/api/` and a request for `/api/orders` is answered
- **THEN** the response carries the API profile's headers and no nonce is generated

#### Scenario: First match wins
- **WHEN** a consumer profile is assigned to `/api/admin/` and then the API profile to `/api/`, and `/api/admin/users` is requested
- **THEN** the consumer profile applies

#### Scenario: Composed matcher
- **WHEN** the API profile is assigned to the path prefix `/api/` combined with `And` with the method matcher for `GET`, and `GET /api/orders` and `POST /api/orders` are answered
- **THEN** only the `GET` response carries the API profile's headers, and the `POST` response carries the document set

#### Scenario: No matcher
- **WHEN** a profile is assigned with a nil matcher
- **THEN** building the chain fails with a configuration error
