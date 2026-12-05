# Spec Delta

## ADDED Requirements

### Requirement: The previous address is told of an email change when the consumer opts in
A consumer SHALL be able to give the user service an email-change notifier. With one, a committed change of a user's email through the user service, to an address differing by more than letter case, SHALL call it with the user's identifier, the address the change replaced and the time of the change. Email changes through import or the identity port SHALL NOT be noticed. By default no notice SHALL be sent.

#### Scenario: Email changed
- **WHEN** the notifier is configured and an administrator changes `ada`'s email from `ada@old.example` to `ada@new.example`
- **THEN** the notifier is called once with `ada`'s identifier and `ada@old.example`

#### Scenario: Letter case only
- **WHEN** the email changes from `Ada@old.example` to `ada@old.example`
- **THEN** the notifier is not called


#### Scenario: Import changes the email
- **WHEN** the notifier is configured and an import changes `ada`'s email
- **THEN** the notifier is not called

### Requirement: A failed email-change notice never undoes the change
The notice SHALL be bounded in time and detached from the caller's cancellation. A failed, timed-out or panicking notice SHALL be logged without either address and SHALL NOT undo the change.

#### Scenario: Notifier fails
- **WHEN** the notifier returns an error
- **THEN** the update succeeds, `ada`'s new email is stored, and the failure is logged without either address
