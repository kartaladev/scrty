# Spec Delta

## ADDED Requirements

### Requirement: CSRF trust refuses a cleartext origin unless opted in
Construction SHALL fail with a configuration error naming the origin when an origin trusted for CSRF, listed by the consumer or inherited from CORS, has the `http` scheme and a host that is not loopback as the CORS requirement defines it. The error SHALL name the cleartext-origins option and the option that stops CORS origins from being trusted. With the cleartext-origins option, such origins SHALL be trusted as any other.

#### Scenario: Inherited from CORS
- **WHEN** CORS allows `http://app.example.com` without credentials and CSRF protection is enabled with CORS origins trusted
- **THEN** building the chain fails with a configuration error naming that origin and both options

#### Scenario: Listed by the consumer
- **WHEN** the consumer adds `http://intranet.example` as a trusted origin for CSRF
- **THEN** building the chain fails with a configuration error naming that origin

#### Scenario: Inheritance turned off
- **WHEN** CORS allows `http://app.example.com` without credentials, and the consumer stops CORS origins from being trusted for CSRF
- **THEN** the chain builds, and a cross-site `POST` from that origin is refused

#### Scenario: Loopback trusted origin
- **WHEN** the consumer adds `http://localhost:3000` as a trusted origin
- **THEN** the chain builds, and a `POST` from that origin with `Sec-Fetch-Site: same-site` passes the Fetch Metadata check

#### Scenario: Consumer opts in
- **WHEN** the consumer adds `http://intranet.example` as a trusted origin and passes the cleartext-origins option
- **THEN** the chain builds and that origin is trusted
