## ADDED Requirements

### Requirement: A name repeated in any object of a body is refused
An administration request body in which any JSON object, at any depth, holds the same member name twice SHALL be answered 422, naming the top-level field that contains the repetition and never the nested name. Nothing SHALL be written. Names are compared after JSON unescaping. This includes the `attributes` object, whose names are otherwise the consumer's data.

#### Scenario: Repeated attribute name
- **WHEN** a user update body carries `{"attributes":{"tier":"basic","tier":"gold"}}`
- **THEN** the request is answered 422 naming `attributes`, and the user's attributes are unchanged

#### Scenario: Escaped repetition
- **WHEN** a user update body carries `{"attributes":{"tier":"basic","ti\u0065r":"gold"}}`
- **THEN** the request is answered 422 naming `attributes`

#### Scenario: Distinct names
- **WHEN** a user update body carries `{"attributes":{"tier":"gold","Tier":"basic"}}`
- **THEN** both attributes are stored as given
