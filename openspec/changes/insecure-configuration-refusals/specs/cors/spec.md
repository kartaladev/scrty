# Spec Delta

## ADDED Requirements

### Requirement: Credentialed CORS refuses a cleartext origin unless opted in
When CORS allows credentials, construction SHALL fail with a configuration error naming the origin when an allowed origin or origin pattern has the `http` scheme and a host other than `localhost`, a `.localhost` name, an address in `127.0.0.0/8` or `[::1]`. A single chain option SHALL accept such origins, and its documentation SHALL state that any party on the network path to that origin can then act for the user.

#### Scenario: Cleartext credentialed origin
- **WHEN** the consumer enables CORS with origin `http://app.example.com` and credentials allowed
- **THEN** building the chain fails with a configuration error naming that origin

#### Scenario: Loopback development origin
- **WHEN** the consumer enables CORS with origins `http://localhost:3000`, `http://127.0.0.1:5173` and `http://[::1]:8080` and credentials allowed
- **THEN** the chain builds

#### Scenario: Cleartext pattern
- **WHEN** the consumer enables CORS with credentials and the pattern `http://*.example.com`
- **THEN** building the chain fails with a configuration error naming the pattern

#### Scenario: Without credentials
- **WHEN** the consumer enables CORS with origin `http://app.example.com` and no credentials, with CSRF protection not enabled
- **THEN** the chain builds

#### Scenario: Consumer opts in
- **WHEN** the consumer enables CORS with origin `http://app.example.com` and credentials allowed, and also passes the cleartext-origins option
- **THEN** the chain builds, and a credentialed request from that origin is allowed

#### Scenario: Look-alike loopback host
- **WHEN** the consumer enables CORS with credentials and origin `http://localhost.example.com` or `http://127.0.0.1.example.com`
- **THEN** building the chain fails with a configuration error naming that origin
