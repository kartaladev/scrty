# Spec Delta

## MODIFIED Requirements

### Requirement: Origins allowed by CORS are trusted for CSRF by default
Every origin the CORS policy lists exactly, or matches by an explicit pattern, SHALL be a trusted origin for the Fetch Metadata check, so a frontend on a sibling subdomain can call the API. A CORS `*` SHALL NOT make any origin trusted. The consumer SHALL be able to add trusted origins, validated and normalised as CORS origins are and refused when cleartext as the cleartext requirement states, and SHALL be able to stop CORS origins from being trusted.

#### Scenario: Sibling frontend
- **WHEN** CORS allows `https://app.example.com` and that page sends `POST https://api.example.com/orders` with `Sec-Fetch-Site: same-site`
- **THEN** the request passes the Fetch Metadata check

#### Scenario: Consumer opts out
- **WHEN** the consumer stops CORS origins from being trusted for CSRF, and the same request arrives
- **THEN** it is refused with the cross-site-request error

#### Scenario: Wildcard CORS trusts nothing
- **WHEN** CORS allows `*` without credentials and a page on `https://evil.example` sends a `POST` with `Sec-Fetch-Site: cross-site`
- **THEN** it is refused with the cross-site-request error

#### Scenario: Same-site sibling not listed
- **WHEN** CORS allows only `https://app.example.com` and a page on `https://blog.example.com` sends `POST https://api.example.com/orders` with `Sec-Fetch-Site: same-site`
- **THEN** it is refused with the cross-site-request error

## ADDED Requirements

### Requirement: CSRF trust refuses a cleartext origin unless opted in
Construction SHALL fail with a configuration error naming the origin when an origin or origin pattern trusted for CSRF, listed by the consumer or inherited from CORS, has the `http` scheme and a host that is not loopback as the CORS requirement defines it. The error SHALL name the cleartext-origins option and, for an inherited origin, the option that stops CORS origins from being trusted. With the cleartext-origins option, such origins SHALL be trusted as any other.

#### Scenario: Inherited from CORS
- **WHEN** CORS allows `http://app.example.com` without credentials and CSRF protection is enabled with CORS origins trusted
- **THEN** building the chain fails with a configuration error naming that origin and both options

#### Scenario: Listed by the consumer
- **WHEN** the consumer adds `http://intranet.example` as a trusted origin for CSRF
- **THEN** building the chain fails with a configuration error naming that origin and the cleartext-origins option only

#### Scenario: Inherited pattern
- **WHEN** CORS allows the pattern `http://*.example.com` without credentials and CSRF protection is enabled with CORS origins trusted
- **THEN** building the chain fails with a configuration error naming the pattern

#### Scenario: Inheritance turned off
- **WHEN** CORS allows `http://app.example.com` without credentials, and the consumer stops CORS origins from being trusted for CSRF
- **THEN** the chain builds, and a cross-site `POST` from that origin is refused

#### Scenario: Loopback trusted origin
- **WHEN** the consumer adds `http://localhost:3000` as a trusted origin
- **THEN** the chain builds, and a `POST` from that origin with `Sec-Fetch-Site: same-site` passes the Fetch Metadata check

#### Scenario: Consumer opts in
- **WHEN** the consumer adds `http://intranet.example` as a trusted origin and passes the cleartext-origins option
- **THEN** the chain builds and that origin is trusted
