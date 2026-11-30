package httpsectest

import (
	"context"
	"fmt"

	"github.com/kartaladev/scrty/identity"
)

var _ identity.RoleLoader = (*Realm)(nil)

// LoadPrivileges returns the privileges the named role grants. It makes a
// Realm the identity.RoleLoader that a consumer's authorizer, built with
// authorize.NewPrivilegeAuthorizer, loads through, so the consumer's real
// authorization judges a realm user.
//
// A role the realm does not declare, a role that grants nothing, and the nil
// realm of a failed build all answer an error matching
// identity.ErrPrivilegesNotFound, so the authorizer refuses with 403. A
// realm whose test has ended answers an error matching ErrRealmClosed, which is
// no ErrPrivilegesNotFound: an authorizer built over a closed realm reports an
// outage (the role's privileges could not be loaded), never a 403 denial. The
// error matches httpsec.ErrConfig, so the chain answers 500 (a configuration
// error), never 403, to a request that outlives its test. A cancelled ctx
// answers its own error instead, which is an outage and no decision about the
// caller.
//
// Every call returns slices of its own: nothing the caller edits reaches the
// realm or a later result.
func (r *Realm) LoadPrivileges(ctx context.Context, role string) ([]*identity.ResourcePrivileges, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	if r != nil && r.closed.Load() {
		return nil, ErrRealmClosed
	}

	var declared *declaredRole
	if r != nil {
		declared = r.roles[role]
	}

	if declared == nil || len(declared.grants) == 0 {
		return nil, fmt.Errorf("httpsectest: role %q grants no privileges: %w", role, identity.ErrPrivilegesNotFound)
	}

	out := make([]*identity.ResourcePrivileges, 0, len(declared.grants))

	for _, g := range declared.grants {
		rp := &identity.ResourcePrivileges{
			Group:      g.group,
			Resource:   g.resource,
			Privileges: make([]identity.Privilege, 0, len(g.privileges)),
		}

		for _, name := range g.privileges {
			rp.Privileges = append(rp.Privileges, identity.Privilege{Name: name, Granted: true})
		}

		out = append(out, rp)
	}

	return out, nil
}
