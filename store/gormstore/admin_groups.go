package gormstore

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/internal/storekit"
	"github.com/kartaladev/scrty/pkg/id"
)

// The group and organization administration ports. IdentityStore implements
// admin.GroupStore and admin.OrganizationStore over scrty_groups and
// scrty_organizations, with the statements of internal/pgschema it shares
// with sqlstore and pgxstore.
//
// Every versioned write runs in one transaction (or, inside a caller's, under
// a savepoint) that locks the row whose version it names first, then compares
// the version. A deletion locks the row FOR UPDATE and then, in a statement
// of its own, checks for a reference: an organization naming the group, a
// live user naming the organization. A referencing write holds the referenced
// row FOR KEY SHARE (an organization its group here, a user its organization
// in admin_users.go), which FOR UPDATE waits for, so of a deletion and a
// concurrent referencing write exactly one succeeds. A rename locks FOR NO
// KEY UPDATE and does not hold up a referencing write. A deletion inside a
// caller's transaction stronger than READ COMMITTED is refused with
// ErrIsolationTooStrong: under such a snapshot the reference check could miss
// a reference committed while the deletion waited for its lock.
//
// An identifier that is not a UUID in canonical lowercase text, in an
// argument, a record, a query or a cursor, is admin.ErrInvalidInput. Error
// text never carries a name or an identifier.
var (
	_ admin.GroupStore        = (*IdentityStore)(nil)
	_ admin.OrganizationStore = (*IdentityStore)(nil)
)

// errReferenceCheckNoRow is a reference check (SELECT EXISTS) that returned
// no row, which PostgreSQL never does.
var errReferenceCheckNoRow = errors.New("a reference check returned no row")

// recordID is ref as the identifier it names, or an admin.ErrInvalidInput
// naming what (never ref) when ref is not a UUID in canonical lowercase text.
func recordID(op, what, ref string) (id.ID, error) {
	v, ok := storekit.ParseUserID(identity.UserID(ref))
	if !ok {
		return id.Nil, invalidInput(op, what+" is not a UUID in canonical lowercase text")
	}

	return v, nil
}

// optionalRecordID is recordID for a reference that may be empty: empty is
// NULL.
func optionalRecordID(op, what, ref string) (any, error) {
	if ref == "" {
		return nil, nil
	}

	return recordID(op, what, ref)
}

// requireReadCommittedAmbient refuses, with ErrIsolationTooStrong, an
// operation on ctx that runs in a caller's transaction stronger than READ
// COMMITTED. A transaction of the store's own is always READ COMMITTED.
func (s *IdentityStore) requireReadCommittedAmbient(ctx context.Context, op string) error {
	q, ambient, err := s.c.conn(ctx)
	if err != nil {
		return failed(op, err)
	}
	if !ambient {
		return nil
	}
	if err := requireReadCommitted(ctx, q); err != nil {
		if errors.Is(err, ErrIsolationTooStrong) {
			return failed(op, err)
		}

		return dbFailed(op, err)
	}

	return nil
}

// requireReadCommittedUnguarded is requireReadCommittedAmbient for a write
// whose deletion check needs READ COMMITTED whether or not it is judged,
// run only without the guards: with them, judged decides the actor first and
// then makes the same check, so no statement runs before the actor is known
// and a call naming no actor is refused as such.
func (s *IdentityStore) requireReadCommittedUnguarded(ctx context.Context, op string) error {
	if s.guards != nil {
		return nil
	}

	return s.requireReadCommittedAmbient(ctx, op)
}

// groupRow is one row of the administration group columns.
type groupRow struct {
	gid                  id.ID
	name                 string
	internal             bool
	version              int64
	createdAt, updatedAt time.Time
}

func (r *groupRow) dest() []any {
	return []any{&r.gid, &r.name, &r.internal, &r.version, &r.createdAt, &r.updatedAt}
}

func (r *groupRow) group() admin.Group {
	return admin.Group{
		ID: r.gid.String(), Name: r.name, Internal: r.internal, Version: r.version,
		CreatedAt: r.createdAt.UTC(), UpdatedAt: r.updatedAt.UTC(),
	}
}

// organizationRow is one row of the administration organization columns.
type organizationRow struct {
	oid                  id.ID
	name                 string
	group                *id.ID
	version              int64
	createdAt, updatedAt time.Time
}

func (r *organizationRow) dest() []any {
	return []any{&r.oid, &r.name, &r.group, &r.version, &r.createdAt, &r.updatedAt}
}

func (r *organizationRow) organization() admin.Organization {
	o := admin.Organization{
		ID: r.oid.String(), Name: r.name, Version: r.version,
		CreatedAt: r.createdAt.UTC(), UpdatedAt: r.updatedAt.UTC(),
	}
	if r.group != nil {
		o.Group = r.group.String()
	}

	return o
}

// readGroup reads one group with stmt and args, or admin.ErrNotFound.
func readGroup(q *gorm.DB, op, stmt string, args ...any) (admin.Group, error) {
	var row groupRow
	found, err := queryRow(q, op, stmt, args, row.dest()...)
	if err != nil {
		return admin.Group{}, err
	}
	if !found {
		return admin.Group{}, notFound(op)
	}

	return row.group(), nil
}

// readOrganization reads one organization with stmt and args, or
// admin.ErrNotFound.
func readOrganization(q *gorm.DB, op, stmt string, args ...any) (admin.Organization, error) {
	var row organizationRow
	found, err := queryRow(q, op, stmt, args, row.dest()...)
	if err != nil {
		return admin.Organization{}, err
	}
	if !found {
		return admin.Organization{}, notFound(op)
	}

	return row.organization(), nil
}

// referenced runs stmt, an EXISTS reference check, for arg, and refuses a
// reference with admin.ErrStillAssigned.
func referenced(q *gorm.DB, op, stmt string, arg any) error {
	var held bool
	found, err := queryRow(q, op, stmt, []any{arg}, &held)
	if err != nil {
		return err
	}
	if !found {
		return failed(op, errReferenceCheckNoRow)
	}
	if held {
		return failed(op, admin.ErrStillAssigned)
	}

	return nil
}

// checkGroup refuses, as admin.ErrInvalidInput, a group reference that names
// no stored group, and holds the one it names FOR KEY SHARE until the
// transaction ends. A nil reference is no group.
func checkGroup(q *gorm.DB, op string, group any) error {
	if group == nil {
		return nil
	}

	var one int
	found, err := queryRow(q, op, pgschema.ShareGroup, []any{group}, &one)
	if err != nil {
		return err
	}
	if !found {
		return invalidInput(op, "the group reference names no group")
	}

	return nil
}

// listCursor is the keyed cursor of a group or organization listing: NULL
// when afterID is empty, otherwise its identifier. afterName may be empty
// even with a cursor, since a stored name may be.
func listCursor(op, afterName, afterID string) (any, error) {
	if afterID == "" {
		if afterName != "" {
			return nil, invalidInput(op, "the cursor names no record")
		}

		return nil, nil
	}
	if !storekit.Storable(afterName) {
		return nil, invalidInput(op, "the cursor holds text that cannot be stored")
	}

	return recordID(op, "the cursor", afterID)
}

// listRows runs a listing statement and appends each row, scanned into a
// fresh R, to the result.
func listRows[T any, R interface {
	*E
	dest() []any
}, E any](q *gorm.DB, op, stmt string, conv func(R) T, args ...any) ([]T, error) {
	rows, err := q.Raw(stmt, args...).Rows()
	if err != nil {
		return nil, dbFailed(op, err)
	}
	defer func() { _ = rows.Close() }()

	var out []T
	for rows.Next() {
		row := R(new(E))
		if err := rows.Scan(row.dest()...); err != nil {
			return nil, scanFailed(op, err)
		}
		out = append(out, conv(row))
	}
	if err := rows.Err(); err != nil {
		return nil, dbFailed(op, err)
	}
	if err := rows.Close(); err != nil {
		return nil, dbFailed(op, err)
	}

	return out, nil
}

// ListGroups implements admin.GroupStore.
func (s *IdentityStore) ListGroups(ctx context.Context, query admin.GroupQuery) ([]admin.Group, error) {
	const op = "list groups"

	if query.Limit < 1 {
		return nil, invalidInput(op, "the limit is below one")
	}
	if !storekit.Storable(query.Search) {
		return nil, invalidInput(op, "the search holds text that cannot be stored")
	}
	after, err := listCursor(op, query.AfterName, query.AfterID)
	if err != nil {
		return nil, err
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return nil, failed(op, err)
	}

	return listRows(q, op, pgschema.ListAdminGroups, (*groupRow).group,
		pgschema.LikePattern(query.Search), after, query.AfterName, query.Limit)
}

// GetGroup implements admin.GroupStore.
func (s *IdentityStore) GetGroup(ctx context.Context, ref string) (admin.Group, error) {
	const op = "get group"

	gid, err := recordID(op, "the group identifier", ref)
	if err != nil {
		return admin.Group{}, err
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return admin.Group{}, failed(op, err)
	}

	return readGroup(q, op, pgschema.AdminGroupByID, gid)
}

// CreateGroup implements admin.GroupStore. A taken identifier is an
// admin.AlreadyExistsError naming admin.FieldID, decided by the insert.
func (s *IdentityStore) CreateGroup(ctx context.Context, in admin.Group) (admin.Group, error) {
	const op = "create group"

	gid, err := recordID(op, "the group identifier", in.ID)
	if err != nil {
		return admin.Group{}, s.refuse(ctx, op, "", err)
	}
	if !storekit.Storable(in.Name) {
		return admin.Group{}, s.refuse(ctx, op, "", invalidInput(op, "the name holds text that cannot be stored"))
	}

	var out admin.Group
	err = s.judged(ctx, judgedWrite{op: op, administrative: true}, func(q *gorm.DB) error {
		now := storekit.Time(s.c.clock.Now())
		res := q.Exec(pgschema.InsertAdminGroup, gid, in.Name, in.Internal, now)
		if res.Error != nil {
			return dbFailed(op, res.Error)
		}
		if res.RowsAffected == 0 {
			return alreadyExists(op, admin.FieldID)
		}

		var err error
		out, err = readGroup(q, op, pgschema.AdminGroupByID, gid)

		return err
	})
	if err != nil {
		return admin.Group{}, err
	}

	return out, nil
}

// UpdateGroup implements admin.GroupStore. It locks the group FOR NO KEY
// UPDATE, so it does not hold up an organization write naming the group, and
// returns the group as written and as it was under that lock.
func (s *IdentityStore) UpdateGroup(
	ctx context.Context, ref string, version int64, change admin.GroupChange,
) (admin.Group, admin.Group, error) {
	const op = "update group"

	gid, err := recordID(op, "the group identifier", ref)
	if err != nil {
		return admin.Group{}, admin.Group{}, s.refuse(ctx, op, "", err)
	}
	var name, internal any
	if change.Name != nil {
		if !storekit.Storable(*change.Name) {
			return admin.Group{}, admin.Group{}, s.refuse(ctx, op, "", invalidInput(op, "the name holds text that cannot be stored"))
		}
		name = *change.Name
	}
	if change.Internal != nil {
		internal = *change.Internal
	}

	var updated, previous admin.Group
	err = s.judged(ctx, judgedWrite{op: op, administrative: true}, func(q *gorm.DB) error {
		var err error
		previous, err = readGroup(q, op, pgschema.NoKeyUpdateAdminGroup, gid)
		if err != nil {
			return err
		}
		if previous.Version != version {
			return failed(op, admin.ErrStaleUpdate)
		}

		now := storekit.Time(s.c.clock.Now())
		updated, err = readGroup(q, op, pgschema.UpdateAdminGroup, gid, name, internal, now)

		return err
	})
	if err != nil {
		return admin.Group{}, admin.Group{}, err
	}

	return updated, previous, nil
}

// DeleteGroup implements admin.GroupStore. It locks the group FOR UPDATE,
// compares the version, then refuses, with admin.ErrStillAssigned, a group an
// organization names, checked in a statement of its own after the lock. Inside
// a caller's transaction stronger than READ COMMITTED it is refused with
// ErrIsolationTooStrong and deletes nothing.
func (s *IdentityStore) DeleteGroup(ctx context.Context, ref string, version int64) error {
	const op = "delete group"

	gid, err := recordID(op, "the group identifier", ref)
	if err != nil {
		return s.refuse(ctx, op, "", err)
	}
	if err := s.requireReadCommittedUnguarded(ctx, op); err != nil {
		return err
	}

	return s.judged(ctx, judgedWrite{op: op, administrative: true}, func(q *gorm.DB) error {
		stored, err := readGroup(q, op, pgschema.LockAdminGroup, gid)
		if err != nil {
			return err
		}
		if stored.Version != version {
			return failed(op, admin.ErrStaleUpdate)
		}
		if err := referenced(q, op, pgschema.GroupNamedByOrganization, gid); err != nil {
			return err
		}
		if err := q.Exec(pgschema.DeleteAdminGroup, gid).Error; err != nil {
			return dbFailed(op, err)
		}

		return nil
	})
}

// ListOrganizations implements admin.OrganizationStore.
func (s *IdentityStore) ListOrganizations(
	ctx context.Context, query admin.OrganizationQuery,
) ([]admin.Organization, error) {
	const op = "list organizations"

	if query.Limit < 1 {
		return nil, invalidInput(op, "the limit is below one")
	}
	if !storekit.Storable(query.Search) {
		return nil, invalidInput(op, "the search holds text that cannot be stored")
	}
	group, err := optionalRecordID(op, "the group filter", query.Group)
	if err != nil {
		return nil, err
	}
	after, err := listCursor(op, query.AfterName, query.AfterID)
	if err != nil {
		return nil, err
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return nil, failed(op, err)
	}

	return listRows(q, op, pgschema.ListAdminOrganizations, (*organizationRow).organization,
		pgschema.LikePattern(query.Search), group, after, query.AfterName, query.Limit)
}

// GetOrganization implements admin.OrganizationStore.
func (s *IdentityStore) GetOrganization(ctx context.Context, ref string) (admin.Organization, error) {
	const op = "get organization"

	oid, err := recordID(op, "the organization identifier", ref)
	if err != nil {
		return admin.Organization{}, err
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return admin.Organization{}, failed(op, err)
	}

	return readOrganization(q, op, pgschema.AdminOrganizationByID, oid)
}

// CreateOrganization implements admin.OrganizationStore. A named group is
// held FOR KEY SHARE until the transaction ends, and a missing one is
// admin.ErrInvalidInput. A taken identifier is an admin.AlreadyExistsError
// naming admin.FieldID.
func (s *IdentityStore) CreateOrganization(ctx context.Context, in admin.Organization) (admin.Organization, error) {
	const op = "create organization"

	oid, err := recordID(op, "the organization identifier", in.ID)
	if err != nil {
		return admin.Organization{}, s.refuse(ctx, op, "", err)
	}
	group, err := optionalRecordID(op, "the group reference", in.Group)
	if err != nil {
		return admin.Organization{}, s.refuse(ctx, op, "", err)
	}
	if !storekit.Storable(in.Name) {
		return admin.Organization{}, s.refuse(ctx, op, "", invalidInput(op, "the name holds text that cannot be stored"))
	}

	var out admin.Organization
	err = s.judged(ctx, judgedWrite{op: op, administrative: true}, func(q *gorm.DB) error {
		if err := checkGroup(q, op, group); err != nil {
			return err
		}

		now := storekit.Time(s.c.clock.Now())
		res := q.Exec(pgschema.InsertAdminOrganization, oid, in.Name, group, now)
		if res.Error != nil {
			return dbFailed(op, res.Error)
		}
		if res.RowsAffected == 0 {
			return alreadyExists(op, admin.FieldID)
		}

		var err error
		out, err = readOrganization(q, op, pgschema.AdminOrganizationByID, oid)

		return err
	})
	if err != nil {
		return admin.Organization{}, err
	}

	return out, nil
}

// UpdateOrganization implements admin.OrganizationStore. It locks the
// organization FOR NO KEY UPDATE, compares the version, then holds a named
// group FOR KEY SHARE, refusing a missing one with admin.ErrInvalidInput, and
// returns the organization as written and as it was under the lock.
func (s *IdentityStore) UpdateOrganization(
	ctx context.Context, ref string, version int64, change admin.OrganizationChange,
) (admin.Organization, admin.Organization, error) {
	const op = "update organization"

	oid, err := recordID(op, "the organization identifier", ref)
	if err != nil {
		return admin.Organization{}, admin.Organization{}, s.refuse(ctx, op, "", err)
	}
	var name, group any
	if change.Name != nil {
		if !storekit.Storable(*change.Name) {
			return admin.Organization{}, admin.Organization{}, s.refuse(ctx, op, "", invalidInput(op, "the name holds text that cannot be stored"))
		}
		name = *change.Name
	}
	if change.Group != nil {
		if group, err = optionalRecordID(op, "the group reference", *change.Group); err != nil {
			return admin.Organization{}, admin.Organization{}, s.refuse(ctx, op, "", err)
		}
	}

	var updated, previous admin.Organization
	err = s.judged(ctx, judgedWrite{op: op, administrative: true}, func(q *gorm.DB) error {
		var err error
		previous, err = readOrganization(q, op, pgschema.NoKeyUpdateAdminOrganization, oid)
		if err != nil {
			return err
		}
		if previous.Version != version {
			return failed(op, admin.ErrStaleUpdate)
		}
		if err := checkGroup(q, op, group); err != nil {
			return err
		}

		now := storekit.Time(s.c.clock.Now())
		updated, err = readOrganization(q, op, pgschema.UpdateAdminOrganization,
			oid, name, change.Group != nil, group, now)

		return err
	})
	if err != nil {
		return admin.Organization{}, admin.Organization{}, err
	}

	return updated, previous, nil
}

// DeleteOrganization implements admin.OrganizationStore. It locks the
// organization FOR UPDATE, compares the version, then refuses, with
// admin.ErrStillAssigned, an organization a live user names, checked in a
// statement of its own after the lock. Inside a caller's transaction stronger
// than READ COMMITTED it is refused with ErrIsolationTooStrong and deletes
// nothing.
//
// The identity port's writes (Provision, and Update with
// identity.WithUserOrganization) take no lock on the organization, so a user
// they write at the same time may name the deleted organization; that
// reference loads as no organization.
func (s *IdentityStore) DeleteOrganization(ctx context.Context, ref string, version int64) error {
	const op = "delete organization"

	oid, err := recordID(op, "the organization identifier", ref)
	if err != nil {
		return s.refuse(ctx, op, "", err)
	}
	if err := s.requireReadCommittedUnguarded(ctx, op); err != nil {
		return err
	}

	return s.judged(ctx, judgedWrite{op: op, administrative: true}, func(q *gorm.DB) error {
		stored, err := readOrganization(q, op, pgschema.LockAdminOrganization, oid)
		if err != nil {
			return err
		}
		if stored.Version != version {
			return failed(op, admin.ErrStaleUpdate)
		}
		if err := referenced(q, op, pgschema.OrganizationNamedByLiveUser, oid); err != nil {
			return err
		}
		if err := q.Exec(pgschema.DeleteAdminOrganization, oid).Error; err != nil {
			return dbFailed(op, err)
		}

		return nil
	})
}
