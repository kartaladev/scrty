## ADDED Requirements

### Requirement: The host matcher folds ASCII letter case only
The host matcher SHALL ignore ASCII letter case and no other case mapping. A host containing any non-ASCII byte SHALL never match a rule written in ASCII. This holds on every adapter and protocol, including HTTP/2, whose `:authority` can carry bytes HTTP/1.1 refuses.

#### Scenario: Kelvin sign
- **WHEN** a rule matches host `kartala.example` and a request arrives over HTTP/2 with host `Kartala.example`, spelled with U+212A KELVIN SIGN
- **THEN** the rule does not match

#### Scenario: Long s on a permit rule
- **WHEN** a permit rule matches host `docs.example`, every other request needs authentication, and an anonymous request arrives with host `docſ.example`, spelled with U+017F
- **THEN** the permit rule does not match and the request is refused as unauthenticated

#### Scenario: ASCII case still ignored
- **WHEN** a rule matches host `docs.example` and a request arrives with host `DOCS.Example`
- **THEN** the rule matches
