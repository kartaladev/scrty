package httpsec

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/ratelimit"
)

// check refuses every wiring the administration endpoints cannot serve
// safely, then settles what they need from the assembled chain: the
// handlers and the listing budget. It runs once every option has been applied
// and the paths resolved, so where the option stands among the others changes
// nothing. Route collisions are judged over the whole inventory by the chain's
// collision check.
func (a *adminFeature) check(c *config) error {
	checks := []func(*config) error{
		a.checkServices,
		a.checkRevocation,
		a.checkPasswordReset,
		a.checkRequirements,
		a.checkAudit,
		a.checkCookieChain,
		a.checkCSRFExemptions,
		a.checkCredentials,
		a.checkListBudget,
	}

	for _, check := range checks {
		if err := check(c); err != nil {
			return err
		}
	}

	if err := a.checkOptIns(); err != nil {
		return err
	}

	a.handlers = a.operationHandlers()

	for _, op := range a.operations() {
		if a.handlers[op.id] == nil {
			// The library's own invariant, not a consumer's mistake.
			return newConfigError("%s: internal: the operation %s has no handler", optionAdmin, op.id)
		}
	}

	return nil
}

// adminService is what the construction checks read of each service.
type adminService interface {
	Guards() admin.GuardReport
	AuditRequired() bool
	CanOpenAuditedTx() bool
}

// adminNamedService is one service of AdminDeps and the field that holds it.
type adminNamedService struct {
	name    string
	service adminService
}

// services is each service of deps, by field. A missing one is a nil
// interface, never one holding a nil pointer, so it is seen as missing.
func (a *adminFeature) services() []adminNamedService {
	return []adminNamedService{
		namedService("Users", a.deps.Users),
		namedService("Roles", a.deps.Roles),
		namedService("Assignments", a.deps.Assignments),
	}
}

// namedService is the service s under the field name. A nil s is held as a
// nil interface, not as an interface holding a nil pointer, so the checks see
// it as missing.
func namedService[S any, P interface {
	*S
	adminService
}](name string, s P) adminNamedService {
	if s == nil {
		return adminNamedService{name: name}
	}

	return adminNamedService{name: name, service: s}
}

// checkServices refuses a missing service, and one whose store does not
// report the write guards on: the endpoints rely on the store judging every
// write again, inside its own transaction.
func (a *adminFeature) checkServices(*config) error {
	for _, s := range a.services() {
		if s.service == nil {
			return newConfigError("%s needs AdminDeps.%s", optionAdmin, s.name)
		}
	}

	for _, s := range a.services() {
		if !s.service.Guards().Enabled {
			return newConfigError("%s needs AdminDeps.%s over a store with the write guards on (Guards().Enabled), "+
				"so the store judges every administration write again inside its transaction; turn the guards on "+
				"for the identity store the service writes through", optionAdmin, s.name)
		}
	}

	return nil
}

// checkRevocation refuses Users that would leave a deactivated or deleted
// user's sessions, or beside the provider its grants, alive.
func (a *adminFeature) checkRevocation(c *config) error {
	if !a.deps.Users.RevokesSessions() {
		return newConfigError("%s needs AdminDeps.Users built with admin.WithSessionRevocation, so a deactivated "+
			"or deleted user's sessions end", optionAdmin)
	}

	if c.oidcProvider != nil && !a.deps.Users.RevokesGrants() {
		return newConfigError("%s on a chain with EnableOIDCProvider needs AdminDeps.Users built with "+
			"admin.WithGrantRevocation, so a deactivated or deleted user's provider grants end", optionAdmin)
	}

	return nil
}

// checkPasswordReset refuses the reset trigger (WithAdminPasswordReset) over
// a Users that sends no email-change notice, since the cool-down protects an
// account only if its owner hears of the change, and, beside the provider,
// over a reset manager that left the user's grants undecided, as
// EnablePasswordReset refuses it.
func (a *adminFeature) checkPasswordReset(c *config) error {
	if a.cfg.resets == nil {
		return nil
	}

	if !a.deps.Users.SendsEmailChangeNotice() {
		return newConfigError("%s was given WithAdminPasswordReset, and AdminDeps.Users sends no email-change "+
			"notice; build it with admin.WithEmailChangeNotice (the reset manager's EmailChangeNotifier is one), "+
			"so the owner of an account whose email an administrator changed is told before a reset can follow",
			optionAdmin)
	}

	return checkResetGrants(c, a.cfg.resets, optionAdmin+" with WithAdminPasswordReset")
}

// checkRequirements refuses an added requirement (WithAdminOperation) for an
// operation the endpoints do not serve: it would guard nothing.
func (a *adminFeature) checkRequirements(*config) error {
	served := make(map[string]bool, len(adminOperations)+len(adminOptInOperations))
	for _, op := range a.operations() {
		served[op.id] = true
	}

	for _, op := range adminOptInOperations {
		if _, required := a.cfg.requirements[op.id]; required && !served[op.id] {
			return newConfigError("%s was given WithAdminOperation for %s, which it does not serve; give "+
				"%s to serve it, or remove the requirement", optionAdmin, op.id, op.optIn)
		}
	}

	return nil
}

// checkAudit refuses WithAdminAuditRequired over a service that delivers its
// audit fail-open, where the option would promise what nothing enforces, and
// over a service whose store cannot open its own audited transaction
// (admin.AuditTxOpener): the endpoints never run inside a caller's
// transaction, so such a store, one answering through a consumer's
// transaction resolver, would refuse every write. A store that does not
// implement the capability is taken at its word.
func (a *adminFeature) checkAudit(*config) error {
	if !a.cfg.auditRequired {
		return nil
	}

	for _, s := range a.services() {
		if !s.service.AuditRequired() {
			return newConfigError("%s was given WithAdminAuditRequired, and AdminDeps.%s is built without "+
				"admin.WithAuditRequired, so its audit failures would not undo its writes; build all three "+
				"services with it", optionAdmin, s.name)
		}
	}

	for _, s := range a.services() {
		if !s.service.CanOpenAuditedTx() {
			return newConfigError("%s was given WithAdminAuditRequired, and AdminDeps.%s is over a store that "+
				"cannot open its own audited transaction (admin.AuditTxOpener), such as one configured with a "+
				"transaction resolver; the endpoints never run inside a caller's transaction, so every write "+
				"would fail: build the service over a store without the resolver", optionAdmin, s.name)
		}
	}

	return nil
}

// checkCookieChain refuses a cookie chain that opted out of CSRF protection or
// of the framing-forbidding headers: an administrator's cookie would then
// carry a cross-site or framed request to the endpoints. A cookie chain with
// neither the layer nor the opt-out is refused by the chain's own checks.
func (a *adminFeature) checkCookieChain(c *config) error {
	if !hasCookieAuthenticator(c) {
		return nil
	}

	switch {
	case c.csrfOptOut:
		return newConfigError("%s on a chain that authenticates by a cookie needs CSRF protection, and the chain "+
			"was given WithoutCSRFProtection; give EnableCSRFProtection instead", optionAdmin)
	case c.headersOptOut:
		return newConfigError("%s on a chain that authenticates by a cookie needs framing-forbidding security "+
			"headers, and the chain was given WithoutSecurityHeaders; give EnableSecurityHeaders instead", optionAdmin)
	}

	return nil
}

// checkCSRFExemptions refuses a CSRF exemption that covers an administration
// operation: a cross-site request could then carry an administrator's cookie
// to it.
func (a *adminFeature) checkCSRFExemptions(c *config) error {
	ops := a.operations()

	return eachInterceptor(c, func(l *csrfLayer) error {
		for _, e := range l.exemptions {
			for _, op := range ops {
				path := withTemplate(a.cfg.prefix.at(), op.segments...)

				if e.method != op.method {
					continue
				}

				meets, err := exemptionMeetsTemplate(e, path)
				if err != nil {
					return err
				}

				if meets {
					return newConfigError("%s: WithCSRFExemption(%q, %q) covers %s at %q; an administration "+
						"operation is never exempt from CSRF protection, so narrow or remove the exemption",
						optionAdmin, e.method, e.pattern, op.id, path)
				}
			}
		}

		return nil
	})
}

// exemptionMeetsTemplate reports whether some request matches both e and
// path, an administration path whose {name} segments are template parameters.
// They are compared segment by segment, each literal of e as it decodes: e
// matches the path as sent, while the fixed routes match the decoded path, and
// the router a consumer puts behind the chain may decode as well, so an
// exemption spelled with an escape ("/admin/%75sers") lets through a request
// that is answered as "/admin/users". A literal of e meets the path's literal
// it decodes to, and any parameter, which matches any one segment; a "*" of e,
// recognised before decoding, meets anything. Decoding is done once, as the
// routes decode a request once. The back-channel exemption, a literal prefix
// followed by one segment, is compared as that prefix's segments and a "*".
//
// A literal that does not decode cannot be judged, and is a configuration
// error rather than a guess either way. WithCSRFExemption refuses such a
// literal already, so the error guards exemptions built inside the package.
func exemptionMeetsTemplate(e csrfExemption, path string) (bool, error) {
	var segments []string

	switch {
	case e.prefix != "":
		segments = append(strings.Split(strings.Trim(e.prefix, "/"), "/"), csrfWildcard)
	case e.segments != nil:
		segments = e.segments
	default:
		segments = strings.Split(strings.TrimPrefix(e.pattern, "/"), "/")
	}

	tmpl := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(segments) != len(tmpl) {
		return false, nil
	}

	meets := true

	for i, seg := range segments {
		if seg == csrfWildcard {
			continue
		}

		// Every literal is decoded, even past a mismatch, so one that does
		// not decode is refused wherever it stands.
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			return false, newConfigError("%s: WithCSRFExemption(%q, %q) holds the segment %q, which is not a "+
				"well-formed percent-encoding, so whether it covers an administration operation cannot be judged",
				optionAdmin, e.method, e.pattern, seg)
		}

		switch {
		case isTemplateParam(tmpl[i]):
			// A parameter matches one non-empty segment; an exemption's
			// literal is one, as WithCSRFExemption refused every other.
			if decoded == "" {
				meets = false
			}
		case decoded != tmpl[i]:
			meets = false
		}
	}

	return meets, nil
}

// checkCredentials refuses a chain on which the endpoints could admit no
// caller, and the session-bearer opt-in where it could admit none either.
func (a *adminFeature) checkCredentials(c *config) error {
	reference, hasReference := findInterceptor[*sessionBearer](c)
	_, hasSigned := findInterceptor[*bearerToken](c)
	// A chain has at most one session bearer, so this is the one that
	// confines references (WithSessionBearerRequests), if any does.
	confining := hasReference && reference.admitted != nil

	if a.cfg.sessionBearer {
		switch {
		case !hasReference && !hasSigned:
			return newConfigError("%s was given WithAdminSessionBearer on a chain with neither EnableSessionBearer "+
				"nor EnableBearerToken, so it admits nothing; remove it, or enable a session bearer", optionAdmin)
		case confining:
			return newConfigError("%s was given WithAdminSessionBearer on a chain that confines session references "+
				"(WithSessionBearerRequests), where a reference is never admitted on the administration endpoints, "+
				"so it admits nothing; remove one of the two", optionAdmin)
		}
	}

	if hasCookieAuthenticator(c) || a.cfg.sessionBearer || a.providerCovers(c) {
		return nil
	}

	return newConfigError("%s is enabled on a chain with no credential its endpoints admit: give the chain a "+
		"cookie session (EnableSessionCookie), a resource server whose FromProvider source covers every "+
		"administration path, or a session bearer admitted with WithAdminSessionBearer", optionAdmin)
}

// providerCovers reports whether a resource server with a FromProvider source
// covers every administration path, so the provider's access tokens can reach
// each operation.
func (a *adminFeature) providerCovers(c *config) bool {
	set, ok := findInterceptor[*resourceServers](c)
	if !ok {
		return false
	}

	for _, rs := range set.modes {
		if !rs.hasProviderSource() {
			continue
		}

		covered := true

		for i := range a.paths {
			if !rs.covers(a.paths[i].path) {
				covered = false

				break
			}
		}

		if covered {
			return true
		}
	}

	return false
}

// hasProviderSource reports whether rs trusts a provider in this binary
// (FromProvider).
func (rs *resourceServer) hasProviderSource() bool {
	for _, src := range rs.sources {
		if _, ok := src.(*providerSource); ok {
			return true
		}
	}

	return false
}

// checkListBudget refuses WithAdminListLimiter beside WithoutAdminListLimit,
// and settles the budget: the consumer's charger, or the default in-memory
// limiter on the chain's clock, or none.
func (a *adminFeature) checkListBudget(c *config) error {
	switch {
	case a.cfg.listGiven && a.cfg.listOff:
		return newConfigError("%s was given both WithAdminListLimiter and WithoutAdminListLimit; give one or the other",
			optionAdmin)
	case a.cfg.listOff:
		a.list = nil

		return nil
	case a.cfg.listGiven:
		a.list = a.cfg.listCharger

		return nil
	}

	limiter, err := ratelimit.NewMemoryLimiter(DefaultAdminListLimit, DefaultAdminListWindow,
		ratelimit.WithMemoryLimiterClock(c.clock))
	if err != nil {
		// Both ErrConfig and the limiter's own error stay matchable.
		return fmt.Errorf("%w: %s could not build its default list budget: %w", ErrConfig, optionAdmin, err)
	}

	a.list = limiter

	return nil
}
