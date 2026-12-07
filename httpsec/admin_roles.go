package httpsec

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/kartaladev/scrty/admin"
)

// The role routes. What they share with the other routes is in
// admin_handlers.go.

// roleCreateFields and roleChangeFields are the top-level fields the role
// bodies accept: the field allowlist of the role routes. The name is the role's
// immutable key: it is given at creation and never patched.
var (
	roleCreateFields = []string{"name", "display_name", "description", "labels", "super_role"}
	roleChangeFields = []string{"display_name", "description", "labels", "super_role"}
)

// roleDocument is a role as the endpoints answer it. Its member names are
// the documented shape of the answer.
type roleDocument struct {
	Name        string   `json:"name"`
	DisplayName string   `json:"display_name"`
	Description string   `json:"description"`
	Labels      []string `json:"labels"`
	SuperRole   bool     `json:"super_role"`
	Version     int64    `json:"version"`
	UserCount   int      `json:"user_count"`
}

// newRoleDocument is r as it is answered: labels are always a list, never
// null, and never the store's own slice.
func newRoleDocument(r admin.Role) roleDocument {
	labels := slices.Clone(r.Labels)
	if labels == nil {
		labels = []string{}
	}

	return roleDocument{
		Name:        r.Name,
		DisplayName: r.DisplayName,
		Description: r.Description,
		Labels:      labels,
		SuperRole:   r.SuperRole,
		Version:     r.Version,
		UserCount:   r.Assigned,
	}
}

// roleCreateBody is what POST roles accepts.
type roleCreateBody struct {
	Name        string   `json:"name"`
	DisplayName string   `json:"display_name"`
	Description string   `json:"description"`
	Labels      []string `json:"labels"`
	SuperRole   bool     `json:"super_role"`
}

// roleChangeBody is what PATCH roles/{name} accepts: a field left out, or
// null, is unchanged.
type roleChangeBody struct {
	DisplayName *string   `json:"display_name"`
	Description *string   `json:"description"`
	Labels      *[]string `json:"labels"`
	SuperRole   *bool     `json:"super_role"`
}

// empty reports whether the body names nothing to change.
func (b *roleChangeBody) empty() bool {
	return b.DisplayName == nil && b.Description == nil && b.Labels == nil && b.SuperRole == nil
}

// roleHandlers is the handler of every role operation, by operation
// identifier.
func (a *adminFeature) roleHandlers() map[string]adminHandler {
	return map[string]adminHandler{
		OperationAdminRolesList:   a.rolesList,
		OperationAdminRolesCreate: a.rolesCreate,
		OperationAdminRolesGet:    a.rolesGet,
		OperationAdminRolesUpdate: a.rolesUpdate,
		OperationAdminRolesDelete: a.rolesDelete,
	}
}

// rolesList answers every role with its user count, after charging the
// listing to the administrator's budget. A spent budget answers 429 with
// Retry-After, one that cannot be decided 503, and neither reads a role.
func (a *adminFeature) rolesList(ex *Exchange, call adminCall) error {
	if err := a.chargeList(ex, callerID(ex)); err != nil {
		return answerAdminListThrottled(ex, err)
	}

	roles, err := a.deps.Roles.List(ex.Context(), "")
	if err != nil {
		return a.storeRefusal(ex, call, err)
	}

	docs := make([]roleDocument, len(roles))
	for i, r := range roles {
		if err := checkVersion(r.Version); err != nil {
			return err
		}

		docs[i] = newRoleDocument(r)
	}

	return answerAdmin(ex, http.StatusOK, nil, roleListDocument{Roles: docs})
}

// roleListDocument is the role list as rolesList answers it.
type roleListDocument struct {
	Roles []roleDocument `json:"roles"`
}

// rolesCreate creates a role from the body and answers 201 with it and its
// ETag. A name containing "/" is refused with 422 naming name: the chain
// refuses an encoded slash in a path value, so such a role could be created
// and never read, changed or deleted over HTTP. The two dot segments are
// refused for the same reason, since the chain refuses them in a path.
func (a *adminFeature) rolesCreate(ex *Exchange, call adminCall) error {
	var body roleCreateBody

	if err := decodeAdminBody(ex, a.cfg.bodyLimit, &body, roleCreateFields); err != nil {
		return err
	}

	if !roleNameRoutable(body.Name) {
		return adminFieldRefused("name")
	}

	created, err := a.deps.Roles.Create(ex.Context(), admin.Role{
		Name:        body.Name,
		DisplayName: body.DisplayName,
		Description: body.Description,
		Labels:      body.Labels,
		SuperRole:   body.SuperRole,
	})
	if err != nil {
		return a.storeRefusal(ex, call, err)
	}

	return answerAdmin(ex, http.StatusCreated, &created.Version, newRoleDocument(created))
}

// roleNameRoutable reports whether a role named name can be addressed by the
// routes that name a role in their path: it holds no "/", and is not a dot
// segment. Whether the name is otherwise acceptable is the service's to judge.
func roleNameRoutable(name string) bool {
	return !strings.Contains(name, "/") && name != "." && name != ".."
}

// rolesGet answers one role with its ETag.
func (a *adminFeature) rolesGet(ex *Exchange, call adminCall) error {
	role, err := a.deps.Roles.Get(ex.Context(), adminParam(call, 0))
	if err != nil {
		return a.storeRefusal(ex, call, err)
	}

	return answerAdmin(ex, http.StatusOK, &role.Version, newRoleDocument(role))
}

// rolesUpdate changes the fields the body names, conditional on the version
// If-Match carries, and answers the role with its new ETag. Clearing the
// super flag is judged by the store's last-holder protection (409). A body
// that names nothing changes nothing: once If-Match has been judged against
// the current role, it answers that role and its ETag, the version unchanged,
// and the service, which refuses an empty change, is not asked to write.
func (a *adminFeature) rolesUpdate(ex *Exchange, call adminCall) error {
	var body roleChangeBody

	if err := decodeAdminBody(ex, a.cfg.bodyLimit, &body, roleChangeFields); err != nil {
		return err
	}

	name := adminParam(call, 0)

	if body.empty() {
		header := adminIfMatch(ex)
		if err := requireIfMatch(header); err != nil {
			return err
		}

		current, version, err := a.currentMatching(ex, call, header, a.roleRecord(name))
		if err != nil {
			return err
		}

		return answerAdmin(ex, http.StatusOK, &version, newRoleDocument(current))
	}

	version, err := a.writeVersion(ex, call, a.roleRecord(name))
	if err != nil {
		return err
	}

	updated, err := a.deps.Roles.Update(ex.Context(), name, version, admin.RoleChange{
		DisplayName: body.DisplayName,
		Description: body.Description,
		Labels:      body.Labels,
		SuperRole:   body.SuperRole,
	})
	if err != nil {
		return a.storeRefusal(ex, call, err)
	}

	return answerAdmin(ex, http.StatusOK, &updated.Version, newRoleDocument(updated))
}

// rolesDelete deletes the role, conditional on the version If-Match carries,
// and answers 204. ?force=true also removes the role from its holders; a role
// still assigned, without it, is 409, and any other force value is 422.
func (a *adminFeature) rolesDelete(ex *Exchange, call adminCall) error {
	force, err := parseForce(ex.Request.QueryValues("force"))
	if err != nil {
		return err
	}

	name := adminParam(call, 0)

	version, err := a.writeVersion(ex, call, a.roleRecord(name))
	if err != nil {
		return err
	}

	if err := a.deps.Roles.Delete(ex.Context(), name, version, force); err != nil {
		return a.storeRefusal(ex, call, err)
	}

	return answerAdmin(ex, http.StatusNoContent, nil, nil)
}

// roleRecord is the role name names as a conditional write reaches it. A role
// has no target check of its own: the caller's super role is judged before
// any handler, and the store judges it again inside the write, so reading the
// role (Roles.Get) is what tells an unknown one (404) before the version.
func (a *adminFeature) roleRecord(name string) adminRecord[admin.Role] {
	return adminRecord[admin.Role]{
		read: func(ctx context.Context) (admin.Role, int64, error) {
			role, err := a.deps.Roles.Get(ctx, name)

			return role, role.Version, err
		},
	}
}
