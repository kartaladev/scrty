# Spec Delta

## ADDED Requirements

### Requirement: Administrators who are not super administer only when the consumer opts in
Under the write guards, by default only an actor whose active role is a super role SHALL administer. With the consumer's opt-in, an actor whose active role grants administration privileges SHALL administer within them, and every change SHALL then also be judged by the escalation rules, so that no actor acts on a user holding more than they do, grants more than they hold, or leaves their organization's scope.

#### Scenario: Default
- **WHEN** the guards are on, delegation is not enabled, and an actor whose active role grants user write but is not super deactivates a user
- **THEN** the call fails with the escalation reason naming `super-actor`

#### Scenario: Delegated administrator acting on a weaker user
- **WHEN** the guards are on, delegation is enabled, and an actor whose active role grants user write deactivates a user who holds no privilege
- **THEN** the deactivation succeeds

#### Scenario: Delegated administrator acting on a stronger user
- **WHEN** delegation is enabled and the same actor deactivates a user who holds payment approval
- **THEN** the call fails with the escalation reason naming `target`
