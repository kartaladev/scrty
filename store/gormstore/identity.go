package gormstore

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/idgen"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/internal/storekit"
	"github.com/kartaladev/scrty/pkg/id"
)

// IdentityStore keeps users, their role grants, organizations, groups and role
// privileges in the tables migrate.Identity creates, over gorm. It implements
// identity.UserLoader, identity.RoleLoader, identity.UserProvisioner,
// identity.MFARequirementLookup and identity.EmailLoader, and is safe for concurrent use. It also
// implements password.History over the scrty_password_history table, for a
// password.NoReuse rule; no identity port call reads or writes that table. It
// keeps the same records as package sqlstore's and the pgx adapter's identity
// stores, so the three are interchangeable over one database.
//
// # Loading
//
// A user load reads the user row, its grants, its organization and that
// organization's group through one resolved handle, and returns the complete
// record or an error, never part of one. Usernames match exactly as given, with
// no case folding, trimming or normalisation. Grants are returned primary
// first, then in the order they were given, and are never filtered by their
// validity window; the active flag is returned as stored. An organization
// reference that names no stored organization loads as none, and a group
// reference that names no stored group loads as an organization without one.
//
// A user reference is the user's identifier as the canonical lowercase UUID
// string this store returns. Any other string, including the same UUID in
// upper case, names no user: LoadByUserID and Required report it as
// identity.ErrUserNotFound, never as a driver error and never, for Required,
// as "not required". A stored user's MFA flag is read fresh on every Required
// call; no port call writes it.
//
// # Writing
//
// Provision decides a username collision by its insert (gorm's on-conflict
// clause, ON CONFLICT (username) DO NOTHING, and the affected-row count), with
// no read before it, so of concurrent provisions of one new username exactly
// one creates the user and every other returns identity.ErrUserExists. Update
// locks the user's row (SELECT … FOR UPDATE) before it reads or writes
// anything else, so concurrent updates of one user apply one after another.
// Both write only the fields the caller named, through a column map rather
// than a struct, so gorm's skipping of zero values never decides what is
// written: a named empty name is written as the empty string, and a named zero
// password-changed-at time as NULL. That time in particular is written only
// when named, never because a password was. An email address in the input of
// Provision or Update is accepted and discarded: neither verb writes it or
// matches on it, so neither moves the email change time. Neither verb reads or
// writes the MFA flag. Organizations, groups, the role
// catalogue (roles) and resource privileges have no write path through this
// store either: the consumer's own user management owns them, and Provision
// and Update store only an organization's reference and the role names a
// caller gives, as the user's own grants.
//
// Provision and Update are atomic. Outside a caller's transaction each runs in
// a transaction of its own; inside one it runs under a savepoint, so a failure
// undoes only the store's own writes and leaves the caller's transaction
// usable. A panic out of a consumer's generator or handle, and a context
// cancelled between two statements, leave nothing of the call behind either:
// its transaction is rolled back, or its savepoint rolled back and released.
// The savepoint names come from a counter of the store's own, never from
// input.
//
// The record carries the user's email and its verification time as stored, each
// empty when none is, and each privilege carries its scope as stored.
//
// The record also carries the time the email last changed by more than letter
// case, zero (which reads as unknown) when none is recorded. The store's clock
// (WithClock) stamps it, in the administration services' user update and in an
// import that changes an existing user's email, and nowhere else. A created
// user, a user whose email never changed, and one whose email changed before
// the column existed all read as unknown.
//
// A soft-deleted user is unknown to every port. LoadByEmail matches the address
// ignoring case, only among live users whose email is verified. Case folding
// is PostgreSQL's lower() (ASCII-only under a C or POSIX ctype), with no
// Unicode normalisation, for LoadByEmail and Provision's email check alike.
//
// Provision refuses, with identity.ErrUserExists and nothing written, a
// username that is the email of another live user, ignoring case, after taking
// PostgreSQL's transaction-scoped advisory lock on the lower-cased username, the
// lock every write setting an email takes. The lock is held until the
// transaction ends. Update increases the user's version whenever it writes to
// the user; it never compares it.
//
// Under the same lock, Provision refuses a username a username reservation
// holds while it is live by the store's clock (WithClock), with
// identity.ErrUserExists and nothing written: an administrative rename
// reserved it when it released it (admin.UsernameRelease), and a user being
// provisioned is never its releaser. A rename takes the same lock for the
// username it releases, so a provisioning racing that rename is refused
// whichever commits first.
//
// # Defaults and options
//
// It honours WithTxResolver, WithIDGenerator (default id.NewV7Generator; the
// identifiers of the users, grants and history entries it creates) and
// WithClock (default clock.System(); every created_at, updated_at and
// retired_at it writes: gorm fills none of them itself), and refuses any other
// option.
//
// Every statement runs with gorm's logger discarded, like every store in this
// package, since its bound values are usernames, password hashes and user
// references. The stated limit of the package holds here too: callbacks and
// plugins registered on the consumer's *gorm.DB still see every statement.
//
// # Migrations
//
// Apply migrate.Identity() before deploying a release that wires this store,
// and keep it applied while that release runs: this store creates none of its
// own tables. With a table missing, every operation fails with a database
// error rather than succeeding partially, and Required is one of them: the
// MFA requirement policy that calls it already denies on any lookup error, so
// a missing identity set denies non-exempt logins rather than admitting them.
//
// The set is a baseline migration followed by later migrations, each recorded
// in the version table migrate.IdentityVersionTable ("scrty_identity_migrate")
// unless the consumer names another. The baseline creates every relation under
// its scrty_ name and refuses a schema that already holds one of them, leaving
// nothing behind; it does not upgrade a database an earlier release migrated,
// which is recreated first. The later migrations upgrade a database the
// baseline created, and apply to one that already holds rows.
//
// # Errors
//
// Error text never carries a username, a password hash or a user reference. A
// database failure is returned wrapped with the operation's name, and is never
// reported as not-found. It is cut from the driver's error: its text is the
// library's own, "database failure" followed by the SQLSTATE when the
// driver's error reports one through a SQLState method, and keeps nothing of
// the driver's or gorm's text, since a PostgreSQL primary message can quote a
// value. It still matches context.Canceled, context.DeadlineExceeded,
// sql.ErrTxDone and sql.ErrConnDone when the driver's error did, but the
// driver's error value is not in its chain, because that value's detail fields
// can carry a failing row, username and password hash included. The identity
// sentinels, and a generator's own error, stay in the chain.
//
// Limits, stated: PostgreSQL text cannot hold a NUL byte or invalid UTF-8. A
// username, display name or role name holding either is refused by a write
// with an error naming the field, and names no stored record on a read. An
// organization reference must be a UUID in canonical lowercase text, since
// organizations are keyed by one and references match byte for byte; any
// other, an upper-case spelling included, is refused by a write with text that
// does not carry it. Stored times are UTC, truncated to the microsecond.
// Because the identity tables declare no foreign keys, a consumer deleting a
// user is responsible for deleting that user's grants (scrty_assigned_roles) and
// calling ForgetPasswords for that user's password history in the same
// transaction; nothing cascades.
type IdentityStore struct {
	c *config

	// savepoints numbers the savepoints this store opens inside a caller's
	// transaction.
	savepoints atomic.Uint64

	// protection is the last-holder protection WithProtectedPrivileges
	// configures; nil protects nothing.
	protection *protection

	// guards is the write guards WithWriteGuards turns on; nil when off.
	guards *writeGuards
}

// NewIdentityStore returns a PostgreSQL identity store on db.
//
// It honours WithTxResolver, WithIDGenerator, WithClock,
// WithProtectedPrivileges, WithWriteGuards and WithLogger, and refuses any
// other option, a nil db, a db that already carries an error, a nil option
// and a nil option value with an error wrapping ErrConfig. It never touches
// the database.
func NewIdentityStore(db *gorm.DB, opts ...Option) (*IdentityStore, error) {
	c, err := newConfig(db, opts, optIDGenerator, optClock, optProtectedPrivileges, optWriteGuards, optLogger)
	if err != nil {
		return nil, err
	}

	logger := c.logger
	if logger == nil {
		logger = ctxlog.Routing()
	}
	p, err := newProtection(c.protected, logger)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrConfig, protectedProblem(err))
	}

	var g *writeGuards
	if c.guards {
		g = &writeGuards{logger: logger}
	}

	return &IdentityStore{c: c, protection: p, guards: g}, nil
}

var (
	errEmptyUsername = errors.New("the username is empty")
	errOrgReference  = errors.New("the organization reference is not a UUID in canonical lowercase text")

	errConditionOnProvision     = errors.New("a password condition cannot apply to a new user")
	errConditionWithoutPassword = errors.New("a password condition needs a new password named")

	// errReservationCheckNoRow is a reservation check that returned no row,
	// which its EXISTS query always does: the handle is not running the
	// store's statement. Provisioning refuses rather than read it as "not
	// reserved".
	errReservationCheckNoRow = errors.New("the username reservation check returned no row")

	// errIdentifierCheckNoRow is a holder check (a username or email held by
	// another user, or a role held by a live user) that returned no row,
	// which its EXISTS query never does: the handle is not running the store's
	// statement. The write is refused rather than read as "not held".
	errIdentifierCheckNoRow = errors.New("the identifier check returned no row")
)

// LoadByUsername loads the user with this exact username, or returns
// identity.ErrUserNotFound. The lookup is exact: "ALICE" does not load "alice".
// Usernames are unique ignoring letter case (see Provision), so an exact lookup
// can refuse a case variant but never resolve the wrong account. A consumer that
// wants case-insensitive sign-in lower-cases usernames before writing and before
// loading.
func (s *IdentityStore) LoadByUsername(ctx context.Context, username string) (*identity.Details, error) {
	const op = "load user"

	if !storekit.Storable(username) {
		return nil, failed(op, identity.ErrUserNotFound)
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return nil, failed(op, err)
	}

	return load(q, op, pgschema.UserRecordByUsername, username, username)
}

// LoadByUserID loads the user with this reference, or returns
// identity.ErrUserNotFound, including for a reference that is not a canonical
// lowercase UUID string.
func (s *IdentityStore) LoadByUserID(ctx context.Context, ref identity.UserID) (*identity.Details, error) {
	const op = "load user by reference"

	uid, ok := storekit.ParseUserID(ref)
	if !ok {
		return nil, failed(op, identity.ErrUserNotFound)
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return nil, failed(op, err)
	}

	return load(q, op, pgschema.UserRecordByID, uid, "")
}

// LoadByEmail loads the live user whose verified email is email, ignoring
// case, or returns identity.ErrUserNotFound. An unverified email, a deleted
// user and no match are all not found. An empty address, one PostgreSQL text
// cannot hold, and one the database's encoding cannot represent are not found
// too, since no user can hold them; any other failure is not. Case folding is PostgreSQL's lower(), which is ASCII-only
// under a C or POSIX ctype, and there is no Unicode normalisation.
func (s *IdentityStore) LoadByEmail(ctx context.Context, email string) (*identity.Details, error) {
	const op = "load user by email"

	if email == "" || !storekit.Storable(email) {
		return nil, failed(op, identity.ErrUserNotFound)
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return nil, failed(op, err)
	}

	return load(q, op, pgschema.UserRecordByVerifiedEmail, email, email)
}

// LoadPrivileges returns the privileges role grants, grouped by resource
// group and resource in that order, denied entries included, or
// identity.ErrPrivilegesNotFound when it has none.
func (s *IdentityStore) LoadPrivileges(ctx context.Context, role string) ([]*identity.ResourcePrivileges, error) {
	const op = "load role privileges"

	if !storekit.Storable(role) {
		return nil, failed(op, identity.ErrPrivilegesNotFound)
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return nil, failed(op, err)
	}

	rows, err := q.Raw(pgschema.ScopedPrivilegesByRole, role).Rows()
	if err != nil {
		return nil, dbFailed(op, err)
	}
	defer func() { _ = rows.Close() }()

	var out []*identity.ResourcePrivileges
	for rows.Next() {
		var (
			rowID, created, updated any
			roleName, group, res    string
			p                       identity.Privilege
			scope                   string
		)
		if err := rows.Scan(&rowID, &roleName, &group, &res, &p.Name, &p.Granted, &created, &updated, &scope); err != nil {
			return nil, scanFailed(op, err)
		}
		p.Scope = identity.Scope(scope)

		if n := len(out); n > 0 && out[n-1].Group == group && out[n-1].Resource == res {
			out[n-1].Privileges = append(out[n-1].Privileges, p)
			continue
		}
		out = append(out, &identity.ResourcePrivileges{Group: group, Resource: res, Privileges: []identity.Privilege{p}})
	}
	if err := rows.Err(); err != nil {
		return nil, dbFailed(op, err)
	}

	if len(out) == 0 {
		return nil, failed(op, identity.ErrPrivilegesNotFound)
	}

	return out, nil
}

// Required reports the stored MFA-required flag of the user with this
// reference. An unknown user, and a reference that is not a canonical
// lowercase UUID string, is identity.ErrUserNotFound, never "not required".
func (s *IdentityStore) Required(ctx context.Context, ref identity.UserID) (bool, error) {
	const op = "look up MFA requirement"

	uid, ok := storekit.ParseUserID(ref)
	if !ok {
		return false, failed(op, identity.ErrUserNotFound)
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return false, failed(op, err)
	}

	var required bool
	found, err := queryRow(q, op, pgschema.MFARequiredByID, []any{uid}, &required)
	if err != nil {
		return false, err
	}
	if !found {
		return false, failed(op, identity.ErrUserNotFound)
	}

	return required, nil
}

// Provision creates a user from username and the fields opts name, or returns
// identity.ErrUserExists when the username is taken.
//
// A username is taken when another user has it ignoring letter case, deleted
// users included, or a live username reservation holds it in any case; the
// stored username keeps the case it was given. Provision first reads whether
// the generated user identifier is taken, one extra read before the insert,
// so that a unique violation it still meets (a case variant that raced in) is
// identity.ErrUserExists, while an identifier collision stays a database
// failure. The admin package's username policy is not applied: the username
// is whatever the caller passes (the OIDC broker passes the provider's email
// claim), and case-insensitive uniqueness still applies.
func (s *IdentityStore) Provision(
	ctx context.Context, username string, opts ...identity.UserOption,
) (*identity.Details, error) {
	const op = "provision user"

	if username == "" {
		return nil, failed(op, errEmptyUsername)
	}

	u := identity.ApplyUserOptions(opts...)
	if _, conditional := u.ExpectedPassword(); conditional {
		return nil, failed(op, errConditionOnProvision)
	}
	if err := storekit.CheckUser(username, u); err != nil {
		return nil, failed(op, err)
	}
	org, err := orgReference(u)
	if err != nil {
		return nil, failed(op, err)
	}

	// Every identifier is minted before the first write, so a generator
	// failure writes nothing.
	userID, err := idgen.New(s.c.ids)
	if err != nil {
		return nil, failed(op, err)
	}
	grantIDs := make([]id.ID, len(u.Roles))
	for i := range grantIDs {
		if grantIDs[i], err = idgen.New(s.c.ids); err != nil {
			return nil, failed(op, err)
		}
	}

	now := storekit.Time(s.c.clock.Now())
	user := userRow{
		ID:          userID,
		Name:        u.Name,
		Username:    username,
		Password:    storekit.OrEmpty(u.Password),
		Active:      true,
		Role:        "",
		MFARequired: false,
		CreatedAt:   now,
		UpdatedAt:   now,
		// Written only when the caller named it; NULL otherwise.
		OrganizationID: org,
	}
	if u.IsSet(identity.FieldPasswordChangedAt) {
		user.PasswordChangedAt = nullTs(u.PasswordChangedAt)
	}
	grants := make([]assignedRoleRow, len(u.Roles))
	for i, name := range u.Roles {
		if i == 0 {
			user.Role = name
		}
		grants[i] = assignedRoleRow{
			ID: grantIDs[i], UserID: userID, RoleName: name, Position: int64(i), IsPrimary: i == 0,
			CreatedAt: now, UpdatedAt: now,
		}
	}

	var out *identity.Details
	err = s.atomically(ctx, op, func(q *gorm.DB) error {
		if err := refuseAnotherUsersEmail(q, op, username); err != nil {
			return err
		}
		if err := refuseTakenUsername(q, op, username); err != nil {
			return err
		}
		if err := refuseReservedUsername(q, op, username, now); err != nil {
			return err
		}

		// The insert can fail with a unique violation for two reasons: the
		// identifier the generator minted is already a user's (a generator
		// defect, kept as the database failure it is), or the folded
		// username index refused a case variant the check above did not see
		// (a writer that bypassed the identifier lock), which is the username
		// taken all the same. The stores cannot read the constraint's name,
		// so the identifier is read first to tell them apart.
		var idTaken bool
		found, err := queryRow(q, op, pgschema.UserIDTaken, []any{userID}, &idTaken)
		if err != nil {
			return err
		}
		if !found {
			return failed(op, errIdentifierCheckNoRow)
		}

		res := q.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "username"}}, DoNothing: true}).
			Create(&user)
		if !idTaken && isUniqueViolation(res.Error) {
			return failed(op, identity.ErrUserExists)
		}
		if res.Error != nil {
			return dbFailed(op, res.Error)
		}
		if res.RowsAffected == 0 {
			return failed(op, identity.ErrUserExists)
		}

		if len(grants) > 0 {
			if err := q.Create(&grants).Error; err != nil {
				return dbFailed(op, err)
			}
		}

		out, err = load(q, op, pgschema.UserRecordByID, userID, "")

		return err
	})
	if err != nil {
		return nil, err
	}

	return out, nil
}

// Update amends the fields opts name on the user with this username, or
// returns identity.ErrUserNotFound, and returns the complete stored record.
//
// An update conditional on the stored hash (identity.WithUserPasswordIf) is
// decided by the UPDATE's own WHERE, on the user's row locked for this
// update: when the stored hash differs, nothing is written, the transaction
// (or savepoint) is rolled back, and the update returns
// identity.ErrNotUpdated. The condition needs a new password named, and is
// refused on Provision.
func (s *IdentityStore) Update(
	ctx context.Context, username string, opts ...identity.UserOption,
) (*identity.Details, error) {
	const op = "update user"

	if username == "" {
		return nil, failed(op, errEmptyUsername)
	}
	if !storekit.Storable(username) {
		return nil, failed(op, identity.ErrUserNotFound)
	}

	u := identity.ApplyUserOptions(opts...)
	expected, conditional := u.ExpectedPassword()
	if conditional && !u.IsSet(identity.FieldPassword) {
		return nil, failed(op, errConditionWithoutPassword)
	}
	if err := storekit.CheckUser(username, u); err != nil {
		return nil, failed(op, err)
	}
	org, err := orgReference(u)
	if err != nil {
		return nil, failed(op, err)
	}

	var roles []string
	if u.IsSet(identity.FieldRoles) {
		roles = storekit.SurvivingRoles(u.Roles)
	}

	var out *identity.Details
	// A role rebuild can replace the user's active grant: judged. The
	// guards' last-super rule judges it too; the identity port is not judged
	// by super-actor or self.
	w := judgedWrite{op: op, holder: len(roles) > 0, super: len(roles) > 0}
	err = s.judged(ctx, w, func(q *gorm.DB) error {
		var locked userRow
		err := q.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
			Select("id").Where("username = ? AND deleted_at IS NULL", username).Take(&locked).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return failed(op, identity.ErrUserNotFound)
		}
		if err != nil {
			return scanFailed(op, err)
		}
		userID := locked.ID

		now := storekit.Time(s.c.clock.Now())

		// The rebuilt grants, with every new identifier, are settled before
		// the first write, so a generator that fails or panics finds nothing
		// written.
		var rebuilt []assignedRoleRow
		if len(roles) > 0 {
			if rebuilt, err = s.planGrants(q, op, userID, roles, now); err != nil {
				return err
			}
		}

		set := userColumns(u, org)
		if len(roles) > 0 {
			set["role"] = roles[0]
		}
		if len(set) > 0 {
			set["updated_at"] = now
			write := q.Model(&userRow{}).Where("id = ?", userID)
			if conditional {
				write = write.Where("password = ?", storekit.OrEmpty(expected))
			}
			res := write.Updates(set)
			if res.Error != nil {
				return dbFailed(op, res.Error)
			}
			if conditional && res.RowsAffected == 0 {
				return failed(op, identity.ErrNotUpdated)
			}
			if err := q.Exec(pgschema.BumpUserVersion, userID).Error; err != nil {
				return dbFailed(op, err)
			}
		}

		if len(rebuilt) > 0 {
			if err := q.Exec(pgschema.DeleteGrantsByUser, userID).Error; err != nil {
				return dbFailed(op, err)
			}
			if err := q.Create(&rebuilt).Error; err != nil {
				return dbFailed(op, err)
			}
		}

		out, err = load(q, op, pgschema.UserRecordByID, userID, "")

		return err
	})
	if err != nil {
		return nil, err
	}

	return out, nil
}

// refuseAnotherUsersEmail takes the advisory lock of username, inside the
// transaction q is, and refuses it with identity.ErrUserExists when it is the
// email of a live user, ignoring case. A check that returns no row refuses
// the write, as a reservation check does. Every write that sets an email
// takes the same lock before checking the other way, so a username and
// another user's email cannot be written to coincide by two writers racing.
// The lock is held until the transaction ends.
func refuseAnotherUsersEmail(q *gorm.DB, op, username string) error {
	if err := lockIdentifiers(q, op, username); err != nil {
		return err
	}

	var held bool
	found, err := queryRow(q, op, pgschema.EmailHeldByLiveUser, []any{username, nil}, &held)
	if err != nil {
		return err
	}
	if !found {
		return failed(op, errIdentifierCheckNoRow)
	}
	if held {
		return failed(op, identity.ErrUserExists)
	}

	return nil
}

// refuseTakenUsername refuses username with identity.ErrUserExists when a
// user, deleted or not, holds a username equal to it ignoring case
// (pgschema.UsernameTaken, excluding no user). Run it holding username's
// identifier lock, which refuseAnotherUsersEmail takes and which folds case
// the same way, so a writer of another case variant waits for this
// transaction.
func refuseTakenUsername(q *gorm.DB, op, username string) error {
	var taken bool
	found, err := queryRow(q, op, pgschema.UsernameTaken, []any{username, nil}, &taken)
	if err != nil {
		return err
	}
	if !found {
		return failed(op, errIdentifierCheckNoRow)
	}
	if taken {
		return failed(op, identity.ErrUserExists)
	}

	return nil
}

// refuseReservedUsername refuses username with identity.ErrUserExists when a
// reservation live at now, the store's clock, holds it
// (pgschema.UsernameReserved, excluding no user: a user being provisioned is
// new, so no reservation is its own). Run it holding username's identifier
// lock, which refuseAnotherUsersEmail takes: a rename takes the same lock for
// the username it releases, so a provisioning racing that rename either runs
// before it, and finds the name taken, or after its commit, and finds it
// reserved.
func refuseReservedUsername(q *gorm.DB, op, username string, now time.Time) error {
	var reserved bool
	found, err := queryRow(q, op, pgschema.UsernameReserved, []any{username, now, nil}, &reserved)
	if err != nil {
		return err
	}
	if !found {
		return failed(op, errReservationCheckNoRow)
	}
	if reserved {
		return failed(op, identity.ErrUserExists)
	}

	return nil
}

// lockIdentifiers takes, inside the transaction q is, the advisory lock of
// every one of values (usernames or emails) in the order the server gives
// their keys (see pgschema.IdentifierLockKeys), so two writers locking
// overlapping values cannot deadlock. The keys are read in full before the
// first lock is taken.
func lockIdentifiers(q *gorm.DB, op string, values ...string) error {
	rows, err := q.Raw(pgschema.IdentifierLockKeys, pgschema.TextArray(values)).Rows()
	if err != nil {
		return dbFailed(op, err)
	}
	defer func() { _ = rows.Close() }()

	var keys []int64
	for rows.Next() {
		var k int64
		if err := rows.Scan(&k); err != nil {
			return scanFailed(op, err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return dbFailed(op, err)
	}
	if err := rows.Close(); err != nil {
		return dbFailed(op, err)
	}

	for _, k := range keys {
		if err := q.Exec(pgschema.LockIdentifierKey, k).Error; err != nil {
			return dbFailed(op, err)
		}
	}

	return nil
}

// userColumns is the scrty_users columns an update writes for the fields u names,
// keyed by column. Column names come only from this allow-list, never from
// input. A field is written when it was named, whatever its value (a map, not
// a struct, so gorm never drops a zero value), and left alone otherwise. The
// email has no column and writes nothing; the roles are written by the grant
// rebuild. The password-changed-at time is its own field: naming the password
// alone never writes it.
func userColumns(u *identity.UserChange, org *id.ID) map[string]any {
	set := map[string]any{}
	if u.IsSet(identity.FieldName) {
		set["name"] = u.Name
	}
	if u.IsSet(identity.FieldPassword) {
		set["password"] = storekit.OrEmpty(u.Password)
	}
	if u.IsSet(identity.FieldOrganization) {
		set["organization_id"] = org
	}
	if u.IsSet(identity.FieldPasswordChangedAt) {
		set["password_changed_at"] = nullTs(u.PasswordChangedAt)
	}

	return set
}

// planGrants is the grants that replace those of userID for roles, in that
// order, the first primary. A name the user already holds keeps its stored
// grant's identifier, super-role flag, validity window and creation time;
// where the user holds a name more than once, the grant first in stored
// position is kept, whatever the identifiers. A name the user does not hold
// gets a new grant, its identifier minted here, with no super role and no
// window. It only reads; the caller holds the user's row lock.
func (s *IdentityStore) planGrants(
	q *gorm.DB, op string, userID id.ID, roles []string, now time.Time,
) ([]assignedRoleRow, error) {
	existing, err := grantsInPosition(q, op, userID)
	if err != nil {
		return nil, err
	}

	rebuilt := make([]assignedRoleRow, len(roles))
	for i, name := range roles {
		g, ok := existing[name]
		if !ok {
			fresh, err := idgen.New(s.c.ids)
			if err != nil {
				return nil, failed(op, err)
			}
			g = assignedRoleRow{ID: fresh, UserID: userID, RoleName: name, CreatedAt: now}
		}
		g.Position = int64(i)
		g.IsPrimary = i == 0
		g.UpdatedAt = now
		rebuilt[i] = g
	}

	return rebuilt, nil
}

// grantsInPosition returns the user's stored grants by name, keeping for each
// name the grant first in stored position.
func grantsInPosition(q *gorm.DB, op string, userID id.ID) (map[string]assignedRoleRow, error) {
	rows, err := q.Raw(pgschema.GrantsByUserInPosition, userID).Rows()
	if err != nil {
		return nil, dbFailed(op, err)
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string]assignedRoleRow)
	for rows.Next() {
		var (
			g         assignedRoleRow
			updatedAt time.Time
		)
		if err := rows.Scan(&g.ID, &g.RoleName, &g.Position, &g.IsPrimary, &g.SuperRole, &g.StartDate,
			&g.ValidUntil, &g.CreatedAt, &updatedAt); err != nil {
			return nil, scanFailed(op, err)
		}
		if _, seen := out[g.RoleName]; !seen {
			g.UserID = userID
			g.StartDate = tsPtr(g.StartDate)
			g.ValidUntil = tsPtr(g.ValidUntil)
			g.CreatedAt = storekit.Time(g.CreatedAt)
			out[g.RoleName] = g
		}
	}
	if err := rows.Err(); err != nil {
		return nil, dbFailed(op, err)
	}

	return out, nil
}

// queryRow runs query with args on q and scans its first row into dest,
// reporting false, with no error, when there is none. The rows are closed
// before it returns, so the connection is free for the next statement.
func queryRow(q *gorm.DB, op, query string, args []any, dest ...any) (bool, error) {
	return lookupRow(q, op, query, "", args, dest...)
}

// lookupRow is queryRow for a query selecting by typed, text the caller
// supplied, or "" when the query selects by nothing a caller supplied. A
// failure storekit.LookupMiss reports for typed, the database being unable to
// hold it, is no row: nothing stored can match it.
func lookupRow(q *gorm.DB, op, query, typed string, args []any, dest ...any) (bool, error) {
	// failure is err as a failed call of the database: a miss, with no
	// error, when err says the database cannot hold typed.
	failure := func(err error) (bool, error) {
		if storekit.LookupMiss(typed, err) {
			return false, nil
		}

		return false, dbFailed(op, err)
	}

	rows, err := q.Raw(query, args...).Rows()
	if err != nil {
		return failure(err)
	}
	defer func() { _ = rows.Close() }()

	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return failure(err)
		}
		return false, nil
	}
	if err := rows.Scan(dest...); err != nil {
		return false, scanFailed(op, err)
	}
	if err := rows.Close(); err != nil {
		return false, dbFailed(op, err)
	}

	return true, nil
}

// load reads the complete record of the user query selects with arg, through
// q: the user row, then its grants, organization and group.
//
// typed is the text the caller supplied as arg, or "" when arg is not text a
// caller supplied. A typed value the database cannot hold matches no user: the
// load reports identity.ErrUserNotFound for it, as it does for a user that is
// not there (see storekit.LookupMiss).
func load(q *gorm.DB, op, query string, arg any, typed string) (*identity.Details, error) {
	var (
		d                    identity.Details
		userID               id.ID
		role                 string
		orgID                *id.ID
		changedAt            *time.Time
		mfa                  bool
		createdAt, updatedAt time.Time
		email                *string
		verifiedAt           *time.Time
		emailChangedAt       *time.Time
	)
	found, err := lookupRow(q, op, query, typed, []any{arg}, &userID, &d.Name, &d.Username, &d.Password, &d.Active,
		&role, &orgID, &changedAt, &mfa, &createdAt, &updatedAt, &email, &verifiedAt, &emailChangedAt)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, failed(op, identity.ErrUserNotFound)
	}
	d.ID = identity.UserID(userID.String())
	d.PasswordChangedAt = fromNull(changedAt)
	if email != nil {
		d.Email = *email
	}
	d.EmailVerifiedAt = fromNull(verifiedAt)
	d.EmailChangedAt = fromNull(emailChangedAt)
	if d.Password == nil {
		d.Password = []byte{}
	}

	if d.Roles, err = grants(q, op, userID); err != nil {
		return nil, err
	}

	if orgID != nil {
		if d.Organization, err = organization(q, op, *orgID); err != nil {
			return nil, err
		}
	}

	return &d, nil
}

// grants reads the user's grants, primary first, then in stored position.
func grants(q *gorm.DB, op string, userID id.ID) ([]*identity.AssignedRole, error) {
	rows, err := q.Raw(pgschema.GrantsByUser, userID).Rows()
	if err != nil {
		return nil, dbFailed(op, err)
	}
	defer func() { _ = rows.Close() }()

	var out []*identity.AssignedRole
	for rows.Next() {
		var (
			g                    identity.AssignedRole
			grantID              id.ID
			position             int
			start, until         *time.Time
			createdAt, updatedAt time.Time
		)
		if err := rows.Scan(&grantID, &g.Name, &position, &g.Primary, &g.SuperRole, &start, &until,
			&createdAt, &updatedAt); err != nil {
			return nil, scanFailed(op, err)
		}
		g.ID = grantID.String()
		g.StartDate = fromNull(start)
		g.ValidUntil = fromNull(until)
		out = append(out, &g)
	}
	if err := rows.Err(); err != nil {
		return nil, dbFailed(op, err)
	}

	return out, nil
}

// organization reads the organization orgID names and its group. A reference
// naming no organization is none, and a group reference naming no group is an
// organization without one; neither is an error.
func organization(q *gorm.DB, op string, orgID id.ID) (*identity.Organization, error) {
	var (
		org                  identity.Organization
		rowID                id.ID
		groupID              *id.ID
		createdAt, updatedAt time.Time
	)
	found, err := queryRow(q, op, pgschema.OrganizationByID, []any{orgID},
		&rowID, &org.Name, &groupID, &createdAt, &updatedAt)
	if err != nil || !found {
		return nil, err
	}
	org.ID = rowID.String()

	if groupID == nil {
		return &org, nil
	}

	var (
		g   identity.Group
		gID id.ID
	)
	found, err = queryRow(q, op, pgschema.GroupByID, []any{*groupID}, &gID, &g.Name, &g.Internal, &createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	if !found {
		return &org, nil
	}
	g.ID = gID.String()
	org.Group = &g

	return &org, nil
}

// orgReference is the organization reference to store when the caller named
// one: nil (NULL) for none or one with no identifier, otherwise the parsed
// UUID. A reference that is not a UUID in canonical lowercase text, an
// upper-case spelling of one included, is refused before anything is written,
// with text that does not carry it. It matches byte for byte, as user
// references do, so every adapter stores the same references.
func orgReference(u *identity.UserChange) (*id.ID, error) {
	if !u.IsSet(identity.FieldOrganization) || u.Organization == nil || u.Organization.ID == "" {
		return nil, nil
	}

	org, err := id.Parse(u.Organization.ID)
	if err != nil || org.String() != u.Organization.ID {
		return nil, errOrgReference
	}

	return &org, nil
}

var (
	_ identity.UserLoader           = (*IdentityStore)(nil)
	_ identity.RoleLoader           = (*IdentityStore)(nil)
	_ identity.UserProvisioner      = (*IdentityStore)(nil)
	_ identity.MFARequirementLookup = (*IdentityStore)(nil)
	_ identity.EmailLoader          = (*IdentityStore)(nil)
	_ password.History              = (*IdentityStore)(nil)
)
