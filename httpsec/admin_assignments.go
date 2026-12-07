package httpsec

import (
	"context"
	"net/http"
	"time"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

// The assignment routes. A user's role grants share the user's version, so
// every write is conditional on the user's If-Match (writeVersion, the store's
// rules for the user being Users.CheckTarget) and answers the user's new
// ETag, and the list answers the user's current one. What they share with
// the other routes is in admin_handlers.go.

// assignmentAddFields are the top-level fields POST users/{id}/roles accepts:
// the field allowlist of the grant route.
var assignmentAddFields = []string{"role", "primary", "start", "end"}

// assignmentAddBody is what POST users/{id}/roles accepts. A start or end
// left out, or null, leaves that side unbounded; a value that is not an
// RFC 3339 time is refused with 422 naming the field.
type assignmentAddBody struct {
	Role    string    `json:"role"`
	Primary bool      `json:"primary"`
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
}

// assignmentHandlers is the handler of every assignment operation, by
// operation identifier.
func (a *adminFeature) assignmentHandlers() map[string]adminHandler {
	return map[string]adminHandler{
		OperationAdminAssignmentsList:    a.assignmentsList,
		OperationAdminAssignmentsAdd:     a.assignmentsAdd,
		OperationAdminAssignmentsRemove:  a.assignmentsRemove,
		OperationAdminAssignmentsPrimary: a.assignmentsPrimary,
	}
}

// assignmentsList answers the user's grants with their dates and primary
// mark, and the user's ETag.
func (a *adminFeature) assignmentsList(ex *Exchange, call adminCall) error {
	grants, version, err := a.deps.Assignments.List(ex.Context(), adminUserID(call))
	if err != nil {
		return a.storeRefusal(ex, call, err)
	}

	return answerAdmin(ex, http.StatusOK, &version, adminGrantListDocument{Roles: newAdminGrantDocuments(grants)})
}

// adminGrantListDocument is a user's grants as the assignment list answers
// them.
type adminGrantListDocument struct {
	Roles []adminGrantDocument `json:"roles"`
}

// assignmentsAdd grants the role to the user, conditional on the user's
// version, and answers 201 with the user's new ETag.
func (a *adminFeature) assignmentsAdd(ex *Exchange, call adminCall) error {
	var body assignmentAddBody

	if err := decodeAdminBody(ex, a.cfg.bodyLimit, &body, assignmentAddFields); err != nil {
		return err
	}

	userID := adminUserID(call)

	version, err := a.writeVersion(ex, call, a.grantsRecord(userID))
	if err != nil {
		return err
	}

	next, err := a.deps.Assignments.Add(ex.Context(), userID, version, admin.Assignment{
		Role:    body.Role,
		Primary: body.Primary,
		Start:   body.Start,
		End:     body.End,
	})
	if err != nil {
		return a.storeRefusal(ex, call, err)
	}

	return answerAdmin(ex, http.StatusCreated, &next, nil)
}

// assignmentsRemove removes the grant, conditional on the user's version, and
// answers 204 with the user's new ETag.
func (a *adminFeature) assignmentsRemove(ex *Exchange, call adminCall) error {
	userID := adminUserID(call)

	version, err := a.writeVersion(ex, call, a.grantsRecord(userID))
	if err != nil {
		return err
	}

	next, err := a.deps.Assignments.Remove(ex.Context(), userID, version, adminParam(call, 1))
	if err != nil {
		return a.storeRefusal(ex, call, err)
	}

	return answerAdmin(ex, http.StatusNoContent, &next, nil)
}

// assignmentsPrimary makes the grant the user's only primary grant,
// conditional on the user's version, and answers 204 with the user's new ETag.
func (a *adminFeature) assignmentsPrimary(ex *Exchange, call adminCall) error {
	userID := adminUserID(call)

	version, err := a.writeVersion(ex, call, a.grantsRecord(userID))
	if err != nil {
		return err
	}

	next, err := a.deps.Assignments.SetPrimary(ex.Context(), userID, version, adminParam(call, 1))
	if err != nil {
		return a.storeRefusal(ex, call, err)
	}

	return answerAdmin(ex, http.StatusNoContent, &next, nil)
}

// grantsRecord is the user's grants as a conditional write to them reaches
// them: the store's rules for the user judged by Users.CheckTarget, and the
// user's version read with the grants (Assignments.List).
func (a *adminFeature) grantsRecord(userID identity.UserID) adminRecord[[]*identity.AssignedRole] {
	return adminRecord[[]*identity.AssignedRole]{
		check: func(ctx context.Context) error { return a.deps.Users.CheckTarget(ctx, userID) },
		read: func(ctx context.Context) ([]*identity.AssignedRole, int64, error) {
			return a.deps.Assignments.List(ctx, userID)
		},
	}
}
