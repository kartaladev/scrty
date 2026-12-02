## MODIFIED Requirements

### Requirement: Path matchers read the decoded request path, case-sensitively
Every path matcher SHALL compare against the request's decoded path. By default the comparison SHALL be case-sensitive, and a trailing slash SHALL be significant except where a matcher's own requirement says otherwise. When the request declares that its router folds letter case or trailing slashes, the comparison SHALL follow that declaration, as the requirement "Path matchers follow the router's declared folding" states. A path or pattern argument SHALL be refused at construction when it is empty, does not start with `/`, or holds a `.` or `..` segment.

#### Scenario: Percent-encoding is decoded
- **WHEN** the exact path matcher is built for `/api/orders`, and a request for `/api/ord%65rs` arrives
- **THEN** it matches

#### Scenario: Letter case
- **WHEN** the exact path matcher is built for `/admin`, and a request that declares no folding arrives for `/ADMIN`
- **THEN** it does not match

#### Scenario: Relative argument
- **WHEN** a path matcher is built with `api/orders`
- **THEN** building it panics with an error matching the configuration error

#### Scenario: Dot segment argument
- **WHEN** a path matcher is built with `/api/../admin`
- **THEN** building it panics with an error matching the configuration error

## ADDED Requirements

### Requirement: Path matchers follow the router's declared folding
A request SHALL be able to declare that its router folds ASCII letter case, trailing slashes, or both. Under case folding, the exact, prefix and pattern matchers SHALL compare the request path and their argument with only `A`–`Z` lower-cased. Under trailing-slash folding, they SHALL compare with every trailing `/` removed, keeping `/` itself. A request that declares nothing SHALL be compared exactly. A consumer's own predicate SHALL be able to read the declaration.

#### Scenario: Case folded
- **WHEN** a request that declares case folding arrives for `/ADMIN/users`, and the prefix matcher was built for `/admin`
- **THEN** it matches

#### Scenario: Argument written in capitals
- **WHEN** a request that declares case folding arrives for `/admin`, and the exact matcher was built for `/Admin`
- **THEN** it matches

#### Scenario: Only ASCII is folded
- **WHEN** a request that declares case folding arrives for `/Key` spelled with U+212A KELVIN SIGN in place of `K`, and the exact matcher was built for `/key`
- **THEN** it does not match

#### Scenario: Trailing slashes folded
- **WHEN** a request that declares trailing-slash folding arrives for `/admin/users//`, and the exact matcher was built for `/admin/users`
- **THEN** it matches

#### Scenario: Root keeps its slash
- **WHEN** a request that declares trailing-slash folding arrives for `/`, and the exact matcher was built for `/`
- **THEN** it matches

#### Scenario: Nothing declared
- **WHEN** a request declares no folding and arrives for `/admin/`, and the exact matcher was built for `/admin`
- **THEN** it does not match
