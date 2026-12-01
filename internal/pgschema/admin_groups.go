package pgschema

// Administration statements for the group and organization ports of package
// admin, over scrty_groups and scrty_organizations. The lock each statement
// takes, and the order a store takes them in, are those of the lock-order
// comment in admin_roles.go: a deletion locks the referenced row FOR UPDATE
// and then checks for a reference in a statement of its own; a write that
// names a referenced row holds it FOR KEY SHARE; a rename or a change of
// Internal locks its row FOR NO KEY UPDATE, which FOR KEY SHARE does not
// conflict with, so assignments are not blocked by it.
const (
	// adminGroupColumns is the column list every administration read of a
	// group selects, over scrty_groups aliased g, in this order: id, name,
	// internal, version, created_at, updated_at.
	adminGroupColumns = `g.id, g.name, g.internal, g.version, g.created_at, g.updated_at`

	// AdminGroupByID reads the group with id $1 in the columns of
	// adminGroupColumns. No row is no such group.
	AdminGroupByID = `SELECT ` + adminGroupColumns + ` FROM scrty_groups g WHERE g.id = $1`

	// ListAdminGroups reads up to $4 groups ordered by (lower(name), id), in
	// the columns of adminGroupColumns. $1 is a LIKE pattern (LikePattern)
	// matched with ILIKE against the name; '' matches every group. $2, when
	// not NULL, keeps only groups strictly after the pair (lower($3), $2) in
	// the list order. The cursor is keyed on the identifier, since a stored
	// name may be empty. The order and the comparison fold case with the same
	// lower(), so they agree.
	ListAdminGroups = `SELECT ` + adminGroupColumns + `
FROM scrty_groups g
WHERE ($1::text = '' OR g.name ILIKE $1)
  AND ($2::uuid IS NULL OR (lower(g.name), g.id) > (lower($3::text), $2::uuid))
ORDER BY lower(g.name), g.id
LIMIT $4`

	// InsertAdminGroup stores a group at version 1: $1 id, $2 name,
	// $3 internal, $4 created_at and updated_at. A taken id inserts nothing
	// and is no error: zero rows affected is the collision.
	InsertAdminGroup = `INSERT INTO scrty_groups (id, name, internal, version, created_at, updated_at)
VALUES ($1, $2, $3, 1, $4, $4)
ON CONFLICT (id) DO NOTHING`

	// LockAdminGroup reads the group with id $1, in the columns of
	// adminGroupColumns, and locks the row FOR UPDATE until the transaction
	// ends. A group deletion takes it first, then compares the version, then
	// runs GroupNamedByOrganization. FOR UPDATE conflicts with the FOR KEY
	// SHARE an organization write naming the group holds (ShareGroup), so the
	// two serialise on this row.
	LockAdminGroup = `SELECT ` + adminGroupColumns + ` FROM scrty_groups g WHERE g.id = $1 FOR UPDATE`

	// NoKeyUpdateAdminGroup reads the group with id $1, in the columns of
	// adminGroupColumns, and locks the row FOR NO KEY UPDATE until the
	// transaction ends. A group update takes it first, then compares the
	// version: the row it returns is the group as it was before the write.
	// It does not conflict with ShareGroup, so a rename does not block an
	// organization write naming the group.
	NoKeyUpdateAdminGroup = `SELECT ` + adminGroupColumns + ` FROM scrty_groups g WHERE g.id = $1 FOR NO KEY UPDATE`

	// UpdateAdminGroup writes the group with id $1: $2 name and $3 internal,
	// each NULL when unchanged, and $4 updated_at, increases the version, and
	// returns the group as written in the columns of adminGroupColumns. Run
	// it holding NoKeyUpdateAdminGroup.
	UpdateAdminGroup = `UPDATE scrty_groups AS g SET name = COALESCE($2::text, g.name),
  internal = COALESCE($3::boolean, g.internal), updated_at = $4, version = g.version + 1
WHERE g.id = $1
RETURNING ` + adminGroupColumns

	// ShareGroup reads the group with id $1 and locks its row FOR KEY SHARE
	// until the transaction ends, so an organization write that names it
	// cannot commit a reference to a group deleted meanwhile. No row is no
	// such group. An organization update takes it after its own row's lock.
	ShareGroup = `SELECT 1 FROM scrty_groups WHERE id = $1 FOR KEY SHARE`

	// GroupNamedByOrganization reports whether any organization names the
	// group with id $1. A group deletion runs it as a statement of its own
	// after LockAdminGroup is granted, so under READ COMMITTED it sees an
	// organization write that committed while the deletion waited.
	GroupNamedByOrganization = `SELECT EXISTS (SELECT 1 FROM scrty_organizations WHERE group_id = $1)`

	// DeleteAdminGroup removes the group with id $1. Run it holding
	// LockAdminGroup, after GroupNamedByOrganization found no reference.
	DeleteAdminGroup = `DELETE FROM scrty_groups WHERE id = $1`

	// adminOrganizationColumns is the column list every administration read
	// of an organization selects, over scrty_organizations aliased o, in this
	// order: id, name, group_id (NULL for none), version, created_at,
	// updated_at.
	adminOrganizationColumns = `o.id, o.name, o.group_id, o.version, o.created_at, o.updated_at`

	// AdminOrganizationByID reads the organization with id $1 in the columns
	// of adminOrganizationColumns. No row is no such organization.
	AdminOrganizationByID = `SELECT ` + adminOrganizationColumns + ` FROM scrty_organizations o WHERE o.id = $1`

	// ListAdminOrganizations reads up to $5 organizations ordered by
	// (lower(name), id), in the columns of adminOrganizationColumns. $1 is a
	// LIKE pattern matched against the name, as for ListAdminGroups; $2, when
	// not NULL, keeps only the organizations of group $2; $3, when not NULL,
	// keeps only organizations strictly after the pair (lower($4), $3).
	ListAdminOrganizations = `SELECT ` + adminOrganizationColumns + `
FROM scrty_organizations o
WHERE ($1::text = '' OR o.name ILIKE $1)
  AND ($2::uuid IS NULL OR o.group_id = $2::uuid)
  AND ($3::uuid IS NULL OR (lower(o.name), o.id) > (lower($4::text), $3::uuid))
ORDER BY lower(o.name), o.id
LIMIT $5`

	// InsertAdminOrganization stores an organization at version 1: $1 id,
	// $2 name, $3 group_id (NULL for none), $4 created_at and updated_at. A
	// taken id inserts nothing and is no error. Run it holding ShareGroup on
	// a named group.
	InsertAdminOrganization = `INSERT INTO scrty_organizations (id, name, group_id, version, created_at, updated_at)
VALUES ($1, $2, $3, 1, $4, $4)
ON CONFLICT (id) DO NOTHING`

	// LockAdminOrganization reads the organization with id $1, in the columns
	// of adminOrganizationColumns, and locks the row FOR UPDATE until the
	// transaction ends. An organization deletion takes it first, then
	// compares the version, then runs OrganizationNamedByLiveUser. FOR UPDATE
	// conflicts with the FOR KEY SHARE an administrative user write naming
	// the organization holds (ShareOrganization).
	LockAdminOrganization = `SELECT ` + adminOrganizationColumns +
		` FROM scrty_organizations o WHERE o.id = $1 FOR UPDATE`

	// NoKeyUpdateAdminOrganization reads the organization with id $1, in the
	// columns of adminOrganizationColumns, and locks the row FOR NO KEY
	// UPDATE until the transaction ends. An organization update takes it
	// first, then compares the version, then takes ShareGroup on a group the
	// change names.
	NoKeyUpdateAdminOrganization = `SELECT ` + adminOrganizationColumns +
		` FROM scrty_organizations o WHERE o.id = $1 FOR NO KEY UPDATE`

	// UpdateAdminOrganization writes the organization with id $1: $2 name,
	// NULL when unchanged; group_id $4 (NULL for none) when $3 is true, kept
	// when it is false; and $5 updated_at. It increases the version and
	// returns the organization as written in the columns of
	// adminOrganizationColumns. Run it holding NoKeyUpdateAdminOrganization.
	UpdateAdminOrganization = `UPDATE scrty_organizations AS o SET name = COALESCE($2::text, o.name),
  group_id = CASE WHEN $3::boolean THEN $4::uuid ELSE o.group_id END,
  updated_at = $5, version = o.version + 1
WHERE o.id = $1
RETURNING ` + adminOrganizationColumns

	// OrganizationNamedByLiveUser reports whether a live user names the
	// organization with id $1; a soft-deleted user is not a reference. An
	// organization deletion runs it as a statement of its own after
	// LockAdminOrganization is granted.
	OrganizationNamedByLiveUser = `SELECT EXISTS (SELECT 1 FROM scrty_users WHERE organization_id = $1 AND deleted_at IS NULL)`

	// DeleteAdminOrganization removes the organization with id $1. Run it
	// holding LockAdminOrganization, after OrganizationNamedByLiveUser found
	// no reference.
	DeleteAdminOrganization = `DELETE FROM scrty_organizations WHERE id = $1`
)
