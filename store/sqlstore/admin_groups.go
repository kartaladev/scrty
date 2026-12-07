package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/internal/storekit"
	"github.com/kartaladev/scrty/pkg/id"
)

// The group and organization administration ports. IdentityStore implements
// admin.GroupStore and admin.OrganizationStore over scrty_groups and
// scrty_organizations, with the statements of internal/pgschema it shares
// with pgxstore and gormstore.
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
	q, _, ambient, err := s.c.conn(ctx)
	if err != nil {
		return failed(op, err)
	}
	if !ambient {
		return nil
	}
	if err := s.c.requireReadCommitted(ctx, q); err != nil {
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

func scanAdminGroup(scan func(dest ...any) error) (admin.Group, error) {
	var (
		g                    admin.Group
		gid                  id.ID
		createdAt, updatedAt time.Time
	)
	if err := scan(&gid, &g.Name, &g.Internal, &g.Version, &createdAt, &updatedAt); err != nil {
		return admin.Group{}, err
	}
	g.ID = gid.String()
	g.CreatedAt = createdAt.UTC()
	g.UpdatedAt = updatedAt.UTC()

	return g, nil
}

func scanAdminOrganization(scan func(dest ...any) error) (admin.Organization, error) {
	var (
		o                    admin.Organization
		oid                  id.ID
		group                sql.Null[id.ID]
		createdAt, updatedAt time.Time
	)
	if err := scan(&oid, &o.Name, &group, &o.Version, &createdAt, &updatedAt); err != nil {
		return admin.Organization{}, err
	}
	o.ID = oid.String()
	if group.Valid {
		o.Group = group.V.String()
	}
	o.CreatedAt = createdAt.UTC()
	o.UpdatedAt = updatedAt.UTC()

	return o, nil
}

// readGroup reads one group with stmt and arg, or admin.ErrNotFound.
func readGroup(ctx context.Context, q DBTX, op, stmt string, arg any) (admin.Group, error) {
	g, err := scanAdminGroup(q.QueryRowContext(ctx, stmt, arg).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return admin.Group{}, notFound(op)
	}
	if err != nil {
		return admin.Group{}, scanFailed(op, err)
	}

	return g, nil
}

// readOrganization reads one organization with stmt and arg, or
// admin.ErrNotFound.
func readOrganization(ctx context.Context, q DBTX, op, stmt string, arg any) (admin.Organization, error) {
	o, err := scanAdminOrganization(q.QueryRowContext(ctx, stmt, arg).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return admin.Organization{}, notFound(op)
	}
	if err != nil {
		return admin.Organization{}, scanFailed(op, err)
	}

	return o, nil
}

// referenced runs stmt, an EXISTS reference check, for arg, and refuses a
// reference with admin.ErrStillAssigned.
func referenced(ctx context.Context, q DBTX, op, stmt string, arg any) error {
	var held bool
	if err := q.QueryRowContext(ctx, stmt, arg).Scan(&held); err != nil {
		return scanFailed(op, err)
	}
	if held {
		return failed(op, admin.ErrStillAssigned)
	}

	return nil
}

// checkGroup refuses, as admin.ErrInvalidInput, a group reference that names
// no stored group, and holds the one it names FOR KEY SHARE until the
// transaction ends. A nil reference is no group.
func checkGroup(ctx context.Context, q DBTX, op string, group any) error {
	if group == nil {
		return nil
	}

	var one int
	err := q.QueryRowContext(ctx, pgschema.ShareGroup, group).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return invalidInput(op, "the group reference names no group")
	}
	if err != nil {
		return scanFailed(op, err)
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

	q, _, _, err := s.c.conn(ctx)
	if err != nil {
		return nil, failed(op, err)
	}

	rows, err := q.QueryContext(ctx, pgschema.ListAdminGroups,
		pgschema.LikePattern(query.Search), after, query.AfterName, query.Limit)
	if err != nil {
		return nil, dbFailed(op, err)
	}
	defer func() { _ = rows.Close() }()

	var out []admin.Group
	for rows.Next() {
		g, err := scanAdminGroup(rows.Scan)
		if err != nil {
			return nil, scanFailed(op, err)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, dbFailed(op, err)
	}

	return out, nil
}

// GetGroup implements admin.GroupStore.
func (s *IdentityStore) GetGroup(ctx context.Context, ref string) (admin.Group, error) {
	const op = "get group"

	gid, err := recordID(op, "the group identifier", ref)
	if err != nil {
		return admin.Group{}, err
	}

	q, _, _, err := s.c.conn(ctx)
	if err != nil {
		return admin.Group{}, failed(op, err)
	}

	return readGroup(ctx, q, op, pgschema.AdminGroupByID, gid)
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
	err = s.judged(ctx, judgedWrite{op: op, administrative: true}, func(q DBTX) error {
		now := storekit.Time(s.c.clock.Now())
		res, err := q.ExecContext(ctx, pgschema.InsertAdminGroup, gid, in.Name, in.Internal, now)
		if err != nil {
			return dbFailed(op, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return dbFailed(op, err)
		}
		if n == 0 {
			return alreadyExists(op, admin.FieldID)
		}

		out, err = readGroup(ctx, q, op, pgschema.AdminGroupByID, gid)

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
	err = s.judged(ctx, judgedWrite{op: op, administrative: true}, func(q DBTX) error {
		var err error
		previous, err = readGroup(ctx, q, op, pgschema.NoKeyUpdateAdminGroup, gid)
		if err != nil {
			return err
		}
		if previous.Version != version {
			return failed(op, admin.ErrStaleUpdate)
		}

		now := storekit.Time(s.c.clock.Now())
		updated, err = scanAdminGroup(q.QueryRowContext(ctx, pgschema.UpdateAdminGroup, gid, name, internal, now).Scan)
		if err != nil {
			return scanFailed(op, err)
		}

		return nil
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

	return s.judged(ctx, judgedWrite{op: op, administrative: true}, func(q DBTX) error {
		stored, err := readGroup(ctx, q, op, pgschema.LockAdminGroup, gid)
		if err != nil {
			return err
		}
		if stored.Version != version {
			return failed(op, admin.ErrStaleUpdate)
		}
		if err := referenced(ctx, q, op, pgschema.GroupNamedByOrganization, gid); err != nil {
			return err
		}
		if _, err := q.ExecContext(ctx, pgschema.DeleteAdminGroup, gid); err != nil {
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

	q, _, _, err := s.c.conn(ctx)
	if err != nil {
		return nil, failed(op, err)
	}

	rows, err := q.QueryContext(ctx, pgschema.ListAdminOrganizations,
		pgschema.LikePattern(query.Search), group, after, query.AfterName, query.Limit)
	if err != nil {
		return nil, dbFailed(op, err)
	}
	defer func() { _ = rows.Close() }()

	var out []admin.Organization
	for rows.Next() {
		o, err := scanAdminOrganization(rows.Scan)
		if err != nil {
			return nil, scanFailed(op, err)
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, dbFailed(op, err)
	}

	return out, nil
}

// GetOrganization implements admin.OrganizationStore.
func (s *IdentityStore) GetOrganization(ctx context.Context, ref string) (admin.Organization, error) {
	const op = "get organization"

	oid, err := recordID(op, "the organization identifier", ref)
	if err != nil {
		return admin.Organization{}, err
	}

	q, _, _, err := s.c.conn(ctx)
	if err != nil {
		return admin.Organization{}, failed(op, err)
	}

	return readOrganization(ctx, q, op, pgschema.AdminOrganizationByID, oid)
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
	err = s.judged(ctx, judgedWrite{op: op, administrative: true}, func(q DBTX) error {
		if err := checkGroup(ctx, q, op, group); err != nil {
			return err
		}

		now := storekit.Time(s.c.clock.Now())
		res, err := q.ExecContext(ctx, pgschema.InsertAdminOrganization, oid, in.Name, group, now)
		if err != nil {
			return dbFailed(op, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return dbFailed(op, err)
		}
		if n == 0 {
			return alreadyExists(op, admin.FieldID)
		}

		out, err = readOrganization(ctx, q, op, pgschema.AdminOrganizationByID, oid)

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
	err = s.judged(ctx, judgedWrite{op: op, administrative: true}, func(q DBTX) error {
		var err error
		previous, err = readOrganization(ctx, q, op, pgschema.NoKeyUpdateAdminOrganization, oid)
		if err != nil {
			return err
		}
		if previous.Version != version {
			return failed(op, admin.ErrStaleUpdate)
		}
		if err := checkGroup(ctx, q, op, group); err != nil {
			return err
		}

		now := storekit.Time(s.c.clock.Now())
		updated, err = scanAdminOrganization(q.QueryRowContext(ctx, pgschema.UpdateAdminOrganization,
			oid, name, change.Group != nil, group, now).Scan)
		if err != nil {
			return scanFailed(op, err)
		}

		return nil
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

	return s.judged(ctx, judgedWrite{op: op, administrative: true}, func(q DBTX) error {
		stored, err := readOrganization(ctx, q, op, pgschema.LockAdminOrganization, oid)
		if err != nil {
			return err
		}
		if stored.Version != version {
			return failed(op, admin.ErrStaleUpdate)
		}
		if err := referenced(ctx, q, op, pgschema.OrganizationNamedByLiveUser, oid); err != nil {
			return err
		}
		if _, err := q.ExecContext(ctx, pgschema.DeleteAdminOrganization, oid); err != nil {
			return dbFailed(op, err)
		}

		return nil
	})
}
