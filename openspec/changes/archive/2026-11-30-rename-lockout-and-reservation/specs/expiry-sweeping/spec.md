# Spec Delta

## ADDED Requirements

### Requirement: Expired username reservations are swept
The system SHALL provide an expiry task that deletes username reservations whose end is at or before the administration service's current time, through the service that recorded them, under the stable default name `username-reservations` and with no scheduling interval. A reservation is not an identity record: the task SHALL delete no user and no other identity record.

#### Scenario: Expired and live reservations
- **WHEN** one username reservation ended an hour ago and another ends in an hour, and the `username-reservations` task runs
- **THEN** the task reports one removal, and the live reservation still refuses its username

#### Scenario: Identity records untouched
- **WHEN** every expiry task runs against a store holding users, roles and a live reservation
- **THEN** no user, role or live reservation is deleted
