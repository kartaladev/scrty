package httpsectest

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kartaladev/scrty/identity"
)

// implicitRolePrefix starts the name of the role a user holds on its own
// behalf: its inline grants, or a role that grants nothing. The realm names
// that role, never the consumer.
const implicitRolePrefix = "httpsectest:user:"

// reservedPrefix is what no declared role's name may start with. It keeps every
// implicit role's name clear of the consumer's roles.
const reservedPrefix = "httpsectest:"

// UserOption configures one declared user. The package's options are Grants,
// Roles, ActiveRole, ID, DisplayName, Username, Organization, SuperRole,
// Service and Scopes, and the session options SignedInAgo,
// PendingSecondFactor and PendingPasswordChange.
type UserOption interface {
	applyUser(*userConfig) error
}

// RoleOption configures one declared role. Grants is the option a role takes.
type RoleOption interface {
	applyRole(*roleConfig) error
}

// userOptionFunc adapts a function to UserOption.
type userOptionFunc func(*userConfig) error

func (f userOptionFunc) applyUser(c *userConfig) error { return f(c) }

// grant is one declared grant, kept in the order it was given.
type grant struct {
	group      string
	resource   string
	privileges []string
}

// userConfig collects one User entry's options before the realm validates
// them. A fresh one is built each time the entry is applied, so an Entry value
// can be reused by several realms.
type userConfig struct {
	key         string
	id          identity.UserID
	displayName string
	username    string
	org         *identity.Organization
	roles       []string
	activeRole  string
	super       bool
	service     bool
	scopes      []string
	grants      []grant
	session     sessionState

	// seen records the single-valued options already applied, so an option
	// given twice is a wiring mistake and not a silent last-wins.
	seen map[string]bool
}

// once reports a mistake when the named single-valued option was already
// applied to this user.
func (c *userConfig) once(option string) error {
	if c.seen[option] {
		return fmt.Errorf("%s given twice", option)
	}

	c.seen[option] = true

	return nil
}

// roleConfig collects one Role entry's options.
type roleConfig struct {
	name   string
	grants []grant
}

// GrantOption is what Grants returns. It is both a UserOption, giving the user
// an implicit role of its own, and a RoleOption.
type GrantOption struct {
	group      string
	resource   string
	privileges []string
}

// Grants grants the named privileges on one resource, to a user's implicit
// role or to a declared role. It may be given several times; the grants are
// kept in the order given.
//
// Group, resource and every privilege name must be non-empty, and at least
// one privilege must be named. A mistake fails the realm's construction.
func Grants(group, resource string, privileges ...string) GrantOption {
	return GrantOption{
		group:      group,
		resource:   resource,
		privileges: slices.Clone(privileges),
	}
}

func (g GrantOption) check() (grant, error) {
	switch {
	case strings.TrimSpace(g.group) == "":
		return grant{}, errors.New("Grants has an empty group")
	case strings.TrimSpace(g.resource) == "":
		return grant{}, errors.New("Grants has an empty resource")
	case len(g.privileges) == 0:
		return grant{}, fmt.Errorf("Grants on %s/%s names no privilege", g.group, g.resource)
	}

	for _, p := range g.privileges {
		if strings.TrimSpace(p) == "" {
			return grant{}, fmt.Errorf("Grants on %s/%s has an empty privilege name", g.group, g.resource)
		}
	}

	return grant{group: g.group, resource: g.resource, privileges: slices.Clone(g.privileges)}, nil
}

func (g GrantOption) applyUser(c *userConfig) error {
	gr, err := g.check()
	if err != nil {
		return err
	}

	c.grants = append(c.grants, gr)

	return nil
}

func (g GrantOption) applyRole(c *roleConfig) error {
	gr, err := g.check()
	if err != nil {
		return err
	}

	c.grants = append(c.grants, gr)

	return nil
}

// User declares a user, selected by key. The key must be non-empty and
// unique in the realm.
//
// Defaults, each replaced by an option:
//   - the key is the user's identifier, username and display name;
//   - the user has no organization, the user kind and no scopes;
//   - the user holds its implicit role when it has inline Grants or names no
//     role through Roles, and the roles Roles names after it. The first role is
//     the active role.
//
// A user declared with no role and no grant therefore holds a role that
// grants nothing, so every privilege check refuses it. An implicit role is
// listed first, so a user with both Roles and Grants acts under its inline
// grants unless ActiveRole says otherwise.
//
// An entry holds no state of its own: the same User value may be passed to
// several realms.
func User(key string, opts ...UserOption) Entry {
	opts = slices.Clone(opts)

	return entryFunc(func(cfg *realmConfig) error {
		c := &userConfig{key: key, seen: map[string]bool{}}

		var errs []error

		for i, o := range opts {
			if o == nil {
				errs = append(errs, fmt.Errorf("user %q: option %d is nil", key, i))

				continue
			}

			if err := o.applyUser(c); err != nil {
				errs = append(errs, fmt.Errorf("user %q: %w", key, err))
			}
		}

		cfg.users = append(cfg.users, c)

		return errors.Join(errs...)
	})
}

// Role declares a role that users share through Roles. Its name must be
// non-empty, unique among declared roles, and must not start with
// "httpsectest:", which the realm keeps for the roles it names itself.
//
// A role with no Grants grants nothing: the realm answers a request for its
// privileges with identity.ErrPrivilegesNotFound.
func Role(name string, opts ...RoleOption) Entry {
	opts = slices.Clone(opts)

	return entryFunc(func(cfg *realmConfig) error {
		c := &roleConfig{name: name}

		var errs []error

		for i, o := range opts {
			if o == nil {
				errs = append(errs, fmt.Errorf("role %q: option %d is nil", name, i))

				continue
			}

			if err := o.applyRole(c); err != nil {
				errs = append(errs, fmt.Errorf("role %q: %w", name, err))
			}
		}

		cfg.roles = append(cfg.roles, c)

		return errors.Join(errs...)
	})
}

// Roles gives the user the named declared roles, in order. The first is the
// user's active role unless ActiveRole names another. A name that no Role
// declares, or one listed twice, fails the realm's construction.
func Roles(names ...string) UserOption {
	names = slices.Clone(names)

	return userOptionFunc(func(c *userConfig) error {
		if err := c.once("Roles"); err != nil {
			return err
		}

		c.roles = names

		return nil
	})
}

// ActiveRole makes the named role the user's active role, replacing the first
// role. The user must hold it, through Roles or as its implicit role, or the
// realm's construction fails.
func ActiveRole(name string) UserOption {
	return userOptionFunc(func(c *userConfig) error {
		if err := c.once("ActiveRole"); err != nil {
			return err
		}

		if strings.TrimSpace(name) == "" {
			return errors.New("ActiveRole is empty")
		}

		c.activeRole = name

		return nil
	})
}

// ID sets the user's identifier, replacing the key. It must be non-empty.
func ID(id identity.UserID) UserOption {
	return userOptionFunc(func(c *userConfig) error {
		if err := c.once("ID"); err != nil {
			return err
		}

		if strings.TrimSpace(string(id)) == "" {
			return errors.New("ID is empty")
		}

		c.id = id

		return nil
	})
}

// DisplayName sets the user's display name, replacing the key. It must be
// non-empty.
func DisplayName(name string) UserOption {
	return userOptionFunc(func(c *userConfig) error {
		if err := c.once("DisplayName"); err != nil {
			return err
		}

		if strings.TrimSpace(name) == "" {
			return errors.New("DisplayName is empty")
		}

		c.displayName = name

		return nil
	})
}

// Username sets the user's username, replacing the key. It must be non-empty.
func Username(name string) UserOption {
	return userOptionFunc(func(c *userConfig) error {
		if err := c.once("Username"); err != nil {
			return err
		}

		if strings.TrimSpace(name) == "" {
			return errors.New("Username is empty")
		}

		c.username = name

		return nil
	})
}

// Organization gives the user an organization, replacing the default of none.
// The realm keeps its own copy, group included, so later writes through org
// reach no user.
func Organization(org *identity.Organization) UserOption {
	return userOptionFunc(func(c *userConfig) error {
		if err := c.once("Organization"); err != nil {
			return err
		}

		c.org = cloneOrganization(org)

		return nil
	})
}

// SuperRole marks every role the user holds as a super role, the
// consumer's statement that the role is not subject to privilege checks. The
// default is that no role is.
func SuperRole() UserOption {
	return userOptionFunc(func(c *userConfig) error {
		if err := c.once("SuperRole"); err != nil {
			return err
		}

		c.super = true

		return nil
	})
}

// Service makes the user a service principal, replacing the default user kind.
func Service() UserOption {
	return userOptionFunc(func(c *userConfig) error {
		if err := c.once("Service"); err != nil {
			return err
		}

		c.service = true

		return nil
	})
}

// Scopes sets the scopes the user is granted, replacing the default of none.
// A scope must be non-empty.
func Scopes(scopes ...string) UserOption {
	scopes = slices.Clone(scopes)

	return userOptionFunc(func(c *userConfig) error {
		if err := c.once("Scopes"); err != nil {
			return err
		}

		for _, s := range scopes {
			if strings.TrimSpace(s) == "" {
				return errors.New("Scopes has an empty scope")
			}
		}

		c.scopes = scopes

		return nil
	})
}

// cloneOrganization copies an organization and the group it points at.
func cloneOrganization(o *identity.Organization) *identity.Organization {
	if o == nil {
		return nil
	}

	out := *o

	if o.Group != nil {
		g := *o.Group
		out.Group = &g
	}

	return &out
}

// declaredUser is a user as the realm resolved it. It is immutable once the
// realm is built.
type declaredUser struct {
	key          string
	id           identity.UserID
	name         string
	username     string
	organization *identity.Organization
	kind         identity.Kind
	scopes       []string
	roles        []string // held role names, in order
	active       string   // one of roles
	superRole    bool
	session      sessionState // no session unless a session option declared one
}

// principal returns the identity the user signs in as. Each call builds a new
// value that shares nothing with the declaration or with an earlier call, so a
// handler that edits its principal changes no other request's.
func (d *declaredUser) principal() *identity.Principal {
	if d == nil {
		return nil
	}

	p := &identity.Principal{
		ID:           d.id,
		Name:         d.name,
		Username:     d.username,
		Organization: cloneOrganization(d.organization),
		Kind:         d.kind,
		Scopes:       slices.Clone(d.scopes),
	}

	p.Roles = make([]*identity.AssignedRole, 0, len(d.roles))

	for _, name := range d.roles {
		ar := &identity.AssignedRole{
			ID:        name,
			Name:      name,
			Primary:   name == d.active,
			SuperRole: d.superRole,
		}

		p.Roles = append(p.Roles, ar)

		if name == d.active {
			p.ActiveRole = ar
		}
	}

	return p
}
