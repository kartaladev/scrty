package httpsec

import (
	"context"
	"maps"
	"net/http"
	"strconv"
	"time"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

// The user routes. A write is made at the version If-Match names
// (writeVersion), the store's rules for a user being Users.CheckTarget. What
// they share with the other routes is in admin_handlers.go.

// adminUserFields are the fields a user create or update body may name: the
// field allowlist of the user routes. Anything else, email_verified_at,
// password, active, version and id included, is refused with 422.
var adminUserFields = []string{"username", "name", "email", "organization", "attributes"}

// adminUserBody is a user create or update body. A field absent or null is not
// named. Organization is the organization's identifier: an empty one names no
// organization on create and removes it on update. Attributes replace the
// whole set; an empty object removes every attribute.
type adminUserBody struct {
	Username     *string           `json:"username"`
	Name         *string           `json:"name"`
	Email        *string           `json:"email"`
	Organization *string           `json:"organization"`
	Attributes   map[string]string `json:"attributes"`
}

// newUser is the body as a creation. The verification time is never set: an
// administrator creates an unverified email.
func (b *adminUserBody) newUser() admin.NewUser {
	nu := admin.NewUser{Attributes: b.Attributes}

	if b.Username != nil {
		nu.Username = *b.Username
	}

	if b.Name != nil {
		nu.Name = *b.Name
	}

	if b.Email != nil {
		nu.Email = *b.Email
	}

	if b.Organization != nil && *b.Organization != "" {
		nu.Organization = &identity.Organization{ID: *b.Organization}
	}

	return nu
}

// change is the body as an update, naming what the body named and never the
// verification time, which the store then clears on an email change.
func (b *adminUserBody) change() admin.UserChange {
	c := admin.UserChange{Username: b.Username, Name: b.Name, Email: b.Email, Attributes: b.Attributes}

	if b.Organization != nil {
		var org *identity.Organization
		if *b.Organization != "" {
			org = &identity.Organization{ID: *b.Organization}
		}

		c.Organization = &org
	}

	return c
}

// empty reports whether the body names nothing to change.
func (b *adminUserBody) empty() bool {
	return b.Username == nil && b.Name == nil && b.Email == nil && b.Organization == nil && b.Attributes == nil
}

// userHandlers is the handler of every user operation, by operation
// identifier.
func (a *adminFeature) userHandlers() map[string]adminHandler {
	return map[string]adminHandler{
		OperationAdminUsersList:       a.listUsers,
		OperationAdminUsersCreate:     a.createUser,
		OperationAdminUsersGet:        a.getUser,
		OperationAdminUsersUpdate:     a.updateUser,
		OperationAdminUsersDeactivate: a.deactivateUser,
		OperationAdminUsersReactivate: a.reactivateUser,
		OperationAdminUsersDelete:     a.deleteUser,
	}
}

// listUsers answers a page of users. The listing is charged to the caller's
// budget first, whatever the query then holds: a charge is never refunded.
func (a *adminFeature) listUsers(ex *Exchange, call adminCall) error {
	if err := a.chargeList(ex, callerID(ex)); err != nil {
		return answerAdminListThrottled(ex, err)
	}

	filter, err := adminUserFilter(ex.Request)
	if err != nil {
		return err
	}

	page, err := a.deps.Users.List(ex.Context(), filter)
	if err != nil {
		return a.storeRefusal(ex, call, err)
	}

	doc := adminUserPageDocument{Users: make([]adminUserDocument, 0, len(page.Users)), Next: page.Next}
	for i := range page.Users {
		if err := checkVersion(page.Users[i].Version); err != nil {
			return err
		}

		doc.Users = append(doc.Users, newAdminUserDocument(&page.Users[i]))
	}

	return answerAdmin(ex, http.StatusOK, nil, doc)
}

// The query parameters of the user list. Each may be given once; any other
// parameter is ignored.
const (
	adminQuerySearch         = "search"
	adminQueryActive         = "active"
	adminQueryRole           = "role"
	adminQueryOrganization   = "organization"
	adminQueryGroup          = "group"
	adminQueryAttributeName  = "attribute_name"
	adminQueryAttributeValue = "attribute_value"
	adminQueryPageSize       = "page_size"
	adminQueryOffset         = "offset"
	adminQueryCursor         = "cursor"
)

// adminUserFilter reads the list's filter from the query. A parameter given
// more than once, an active flag other than true or false, a page size or
// offset that is not a decimal integer within int, and an attribute name
// without its value or the reverse are ErrAdminFieldRefused naming the
// parameter, never its value. The bounds (page size and offset maxima, a
// cursor with an offset, a cursor that does not decode) are the service's
// own, judged by List.
func adminUserFilter(r Request) (admin.UserFilter, error) {
	var (
		f   admin.UserFilter
		err error
	)

	one := func(name string) (string, bool) {
		if err != nil {
			return "", false
		}

		values := r.QueryValues(name)

		switch len(values) {
		case 0:
			return "", false
		case 1:
			return values[0], true
		default:
			err = adminFieldRefused(name)

			return "", false
		}
	}

	number := func(name string) int {
		v, ok := one(name)
		if !ok {
			return 0
		}

		n, convErr := strconv.Atoi(v)
		if convErr != nil {
			// The parse error quotes the value; the refusal names only the
			// parameter, so the cause is deliberately not kept.
			err = adminFieldRefused(name)
		}

		return n
	}

	f.Search, _ = one(adminQuerySearch)
	f.Role, _ = one(adminQueryRole)
	f.Organization, _ = one(adminQueryOrganization)
	f.Group, _ = one(adminQueryGroup)
	f.Cursor, _ = one(adminQueryCursor)
	f.PageSize = number(adminQueryPageSize)
	f.Offset = number(adminQueryOffset)

	if v, ok := one(adminQueryActive); ok {
		var active bool

		switch v {
		case "true":
			active = true
		case "false":
		default:
			return admin.UserFilter{}, adminFieldRefused(adminQueryActive)
		}

		f.Active = &active
	}

	name, hasName := one(adminQueryAttributeName)
	value, hasValue := one(adminQueryAttributeValue)

	switch {
	case err != nil:
		return admin.UserFilter{}, err
	case hasName && !hasValue:
		return admin.UserFilter{}, adminFieldRefused(adminQueryAttributeValue)
	case hasValue && !hasName:
		return admin.UserFilter{}, adminFieldRefused(adminQueryAttributeName)
	case hasName:
		f.Attribute = &admin.AttributeMatch{Name: name, Value: value}
	}

	return f, nil
}

// createUser creates a user from the body and answers it with 201.
func (a *adminFeature) createUser(ex *Exchange, call adminCall) error {
	var body adminUserBody
	if err := decodeAdminBody(ex, a.cfg.bodyLimit, &body, adminUserFields); err != nil {
		return err
	}

	created, err := a.deps.Users.Create(ex.Context(), body.newUser())
	if err != nil {
		return a.storeRefusal(ex, call, err)
	}

	return answerUser(ex, http.StatusCreated, &created)
}

// getUser answers the user the path names.
func (a *adminFeature) getUser(ex *Exchange, call adminCall) error {
	u, err := a.deps.Users.Get(ex.Context(), adminUserID(call))
	if err != nil {
		return a.storeRefusal(ex, call, err)
	}

	return answerUser(ex, http.StatusOK, &u)
}

// updateUser changes the fields the body names, at the version If-Match
// names. A body that names nothing changes nothing: once the store's rules
// and If-Match have been judged against the current record, it answers that
// record and its ETag, the version unchanged, since the service refuses an empty
// change. A change that committed but whose sign-ins could not be ended
// (admin.ErrSessionsNotRevoked) answers 500 with the updated record's ETag,
// to be repeated with it.
func (a *adminFeature) updateUser(ex *Exchange, call adminCall) error {
	var body adminUserBody
	if err := decodeAdminBody(ex, a.cfg.bodyLimit, &body, adminUserFields); err != nil {
		return err
	}

	id := adminUserID(call)

	if body.empty() {
		header := adminIfMatch(ex)
		if err := requireIfMatch(header); err != nil {
			return err
		}

		current, _, err := a.currentMatching(ex, call, header, a.userRecord(id))
		if err != nil {
			return err
		}

		return answerUser(ex, http.StatusOK, &current)
	}

	version, err := a.writeVersion(ex, call, a.userRecord(id))
	if err != nil {
		return err
	}

	updated, err := a.deps.Users.Update(ex.Context(), id, version, body.change())
	if err != nil {
		return a.committedRefusal(ex, call, &updated, err)
	}

	return answerUser(ex, http.StatusOK, &updated)
}

// deactivateUser clears the active flag and ends the user's sign-ins. A user
// already inactive is not written, but the revocations run again, so
// repeating a deactivation whose revocation failed (500) retries it. That 500
// carries the ETag of the committed record (committedRefusal), so the repeat
// is made at the version now stored, not at the one If-Match named.
func (a *adminFeature) deactivateUser(ex *Exchange, call adminCall) error {
	return a.setUserActive(ex, call, false)
}

// reactivateUser sets the active flag; it ends nothing.
func (a *adminFeature) reactivateUser(ex *Exchange, call adminCall) error {
	return a.setUserActive(ex, call, true)
}

// setUserActive sets the user's active flag to active, at the version If-Match
// names, through Users.Reactivate or Users.Deactivate; the deactivation also
// ends the user's sign-ins, even for a user already inactive. A change that
// committed but whose sign-ins could not be ended answers 500 with the
// record's ETag (committedRefusal).
func (a *adminFeature) setUserActive(ex *Exchange, call adminCall, active bool) error {
	id := adminUserID(call)

	version, err := a.writeVersion(ex, call, a.userRecord(id))
	if err != nil {
		return err
	}

	set := a.deps.Users.Deactivate
	if active {
		set = a.deps.Users.Reactivate
	}

	u, err := set(ex.Context(), id, version)
	if err != nil {
		return a.committedRefusal(ex, call, &u, err)
	}

	return answerUser(ex, http.StatusOK, &u)
}

// deleteUser deletes the user, always deactivating first: the
// deactivation is made at the version If-Match names, whether the user is
// active or not, and ends the user's sign-ins (again, for a user already
// inactive); the deletion is then made at the version the deactivation
// returned.
//
//   - A revocation that fails in the first step answers 500, with the ETag of
//     the deactivated user, and deletes nothing; repeating the deletion with
//     that ETag revokes again and then deletes.
//   - A write between the two steps makes the deletion stale: 412, with the
//     user inactive, revoked and not deleted; repeating it with the new ETag
//     deletes.
//   - A revocation that fails after the deletion committed answers 500 with no
//     ETag, since no record remains to tag and the deletion is not repeated
//     (a repeat is 404): the first step already revoked, so sessions live only
//     if created in between.
//   - A deactivation that answers a version below 1 is an outage: the user is
//     deactivated and revoked, nothing is deleted, and the answer is 500
//     (checkVersion), since no record can have that version to delete at.
func (a *adminFeature) deleteUser(ex *Exchange, call adminCall) error {
	id := adminUserID(call)

	version, err := a.writeVersion(ex, call, a.userRecord(id))
	if err != nil {
		return err
	}

	inactive, err := a.deps.Users.Deactivate(ex.Context(), id, version)
	if err != nil {
		return a.committedRefusal(ex, call, &inactive, err)
	}

	// The deletion is not attempted at a version no record can have.
	if err := checkVersion(inactive.Version); err != nil {
		return err
	}

	if err := a.deps.Users.Delete(ex.Context(), id, inactive.Version); err != nil {
		return a.storeRefusal(ex, call, err)
	}

	return answerAdmin(ex, http.StatusNoContent, nil, nil)
}

// userRecord is the user id names as a conditional write reaches it: the
// store's rules judged by Users.CheckTarget, and the user read by Users.Get.
func (a *adminFeature) userRecord(id identity.UserID) adminRecord[admin.User] {
	return adminRecord[admin.User]{
		check: func(ctx context.Context) error { return a.deps.Users.CheckTarget(ctx, id) },
		read: func(ctx context.Context) (admin.User, int64, error) {
			u, err := a.deps.Users.Get(ctx, id)

			return u, u.Version, err
		},
	}
}

// adminUserDocument is a user as the user routes answer it. An unverified
// email's time is null; its grants have the one shape every route answers
// (adminGrantDocument).
type adminUserDocument struct {
	ID              string                `json:"id"`
	Username        string                `json:"username"`
	Name            string                `json:"name"`
	Email           string                `json:"email"`
	EmailVerifiedAt *time.Time            `json:"email_verified_at"`
	Active          bool                  `json:"active"`
	Attributes      map[string]string     `json:"attributes"`
	Organization    *adminUserOrgDocument `json:"organization"`
	Roles           []adminGrantDocument  `json:"roles"`
	Version         int64                 `json:"version"`
	CreatedAt       time.Time             `json:"created_at"`
	UpdatedAt       time.Time             `json:"updated_at"`
}

// adminUserOrgDocument is a user's organization.
type adminUserOrgDocument struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// adminUserPageDocument is a page of users; next continues the list by
// cursor and is left out on the last page.
type adminUserPageDocument struct {
	Users []adminUserDocument `json:"users"`
	Next  string              `json:"next,omitempty"`
}

// newAdminUserDocument is u as the user routes answer it: times in UTC, an
// attribute set that is never null and is a copy of u's, so the answer shares
// no map with the record, the organization only when u has one, and the grants
// as every route answers them (newAdminGrantDocuments).
func newAdminUserDocument(u *admin.User) adminUserDocument {
	doc := adminUserDocument{
		ID:              string(u.ID),
		Username:        u.Username,
		Name:            u.Name,
		Email:           u.Email,
		EmailVerifiedAt: adminTime(u.EmailVerifiedAt),
		Active:          u.Active,
		Attributes:      maps.Clone(u.Attributes),
		Roles:           newAdminGrantDocuments(u.Roles),
		Version:         u.Version,
		CreatedAt:       u.CreatedAt.UTC(),
		UpdatedAt:       u.UpdatedAt.UTC(),
	}

	if doc.Attributes == nil {
		doc.Attributes = map[string]string{}
	}

	if u.Organization != nil {
		doc.Organization = &adminUserOrgDocument{ID: u.Organization.ID, Name: u.Organization.Name}
	}

	return doc
}

// answerUser answers u with status and its version as the ETag.
func answerUser(ex *Exchange, status int, u *admin.User) error {
	return answerAdmin(ex, status, &u.Version, newAdminUserDocument(u))
}
