# Spec Delta

## MODIFIED Requirements

### Requirement: An administration event names its actor, target and changed fields
An administration event SHALL carry the actor's reference, or the system actor's name, the target user's reference or the role name, and the names of the changed fields. It SHALL NOT carry a field's value. Events of other components SHALL leave these empty, except the role-switch event. With administration delegation on, an administration event made under a principal SHALL also carry the actor's active role and the scope it was made at.

#### Scenario: Grant change
- **WHEN** an administrator replaces role `sales`'s grants on `crm/lead`
- **THEN** the `privilege_permissions_changed` event names the administrator as actor, `sales` as target, and `crm/lead` as the changed field

#### Scenario: Delegated change
- **WHEN** delegation is on and `dana`, whose active role `org-admin` grants user write at own scope, deactivates `carol`
- **THEN** the `user_archived` event names `org-admin` as the actor's role and own as the scope

## ADDED Requirements

### Requirement: A refused administration change is reported under a scrty name
With administration delegation on, a write refused by an escalation rule SHALL be reported as `scrty_admin_change_refused`, naming the actor, the actor's role and scope, the target, the call refused and the rule, and never a value. The name SHALL be in the documented list of `scrty_` names.

#### Scenario: Refusal
- **WHEN** delegation is on and `ed`'s password set for `bob` is refused with `target`
- **THEN** the sink receives one `scrty_admin_change_refused` event naming `ed`, `bob`'s identifier, the password-set call and `target`

#### Scenario: Listed
- **WHEN** the consumer reads the documented list of event names
- **THEN** it contains `scrty_admin_change_refused`
