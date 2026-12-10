## ADDED Requirements

### Requirement: A method list holding a lower-case spelling of a normalised method fails construction
A CORS policy whose allowed methods include a spelling of `DELETE`, `GET`, `HEAD`, `OPTIONS`, `POST` or `PUT` other than the upper-case one SHALL fail construction with the configuration error. Browsers upper-case these six methods, so such an entry could never match a preflight. Other methods SHALL be kept as written and matched case-sensitively, because browsers send them as written.

#### Scenario: Lower-case put
- **WHEN** a CORS policy lists the allowed method `put`
- **THEN** construction fails with an error matching the configuration error

#### Scenario: Mixed-case patch kept
- **WHEN** a CORS policy lists the allowed method `patch`
- **THEN** construction succeeds, and a preflight requesting `patch` is allowed
