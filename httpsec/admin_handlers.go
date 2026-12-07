package httpsec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/errwalk"
)

// What every administration route handler shares: the path values and the
// caller, the version an If-Match names for a write, the answer's framing, one
// grant's shape, and the report of a store's refusal of the actor.
//
// A handler runs once the caller, the super role, the added requirements and
// recency have been judged (adminFeature.judge), and judges the rest of the
// check order itself: the list budget, the body, the presence and form of
// If-Match, and then the service call, inside whose store write the guards'
// rules (403), existence (404), the version (412) and last-holder protection
// (409) are judged. The service's error is returned for the chain's status
// table to answer.

// adminParam is the i-th path value of call, and "" when the route has none,
// which the services refuse as blank.
func adminParam(call adminCall, i int) string {
	if i < 0 || i >= len(call.params) {
		return ""
	}

	return call.params[i]
}

// adminUserID is the user identifier the route names, as sent (decoded once);
// the service and the store judge it.
func adminUserID(call adminCall) identity.UserID {
	return identity.UserID(adminParam(call, 0))
}

// callerID is the identifier of the principal the request is served for, and
// "" when there is none (which the list budget refuses with admin.ErrNoActor).
func callerID(ex *Exchange) string {
	if p, ok := identity.PrincipalFromContext(ex.Context()); ok && p != nil {
		return string(p.ID)
	}

	return ""
}

// escalationCause is the cause an AdminAccessDenied carries for a store's
// refusal that names no rule.
const escalationCause = "escalation"

// storeRefusal returns the service's refusal of call unchanged, after
// reporting a refusal by the store's rules (admin.ErrEscalation) as an
// AdminAccessDenied. The cause is the rule an admin.EscalationError names, as
// a value or as a pointer, when it is one of the library's own
// (admin.RuleSuperActor, admin.RuleSelf); a store that answers the sentinel
// without such an error, one whose rule is blank, or one that names a rule of
// its own is reported all the same, with the cause "escalation", so the event
// never depends on a consumer's store keeping the documented error shape and
// never carries a consumer's text. The error may come from a consumer's store,
// so it is read through one bounded walk; one the walk gives up on emits
// nothing and is returned as it came. An error that matches
// admin.ErrSessionsNotRevoked also emits nothing, whatever it wraps: the
// change committed and only ending the sign-ins failed, so a refusal its
// revoker's error happens to wrap is no access denial. Any other error passes
// through untouched.
func (a *adminFeature) storeRefusal(ex *Exchange, call adminCall, err error) error {
	var buf [walkBuffer]error

	chain, flattenAbort := errwalk.FlattenInto(buf[:], err)
	if flattenAbort != nil {
		return err
	}

	if committed, matchAbort := errwalk.Is(chain, admin.ErrSessionsNotRevoked); matchAbort != nil || committed {
		return err
	}

	if cause, refused := escalationOf(chain); refused {
		a.emitDenied(ex, call, cause)
	}

	return err
}

// committedRefusal is storeRefusal for a write that answered the record it
// committed alongside its error. When the error is admin.ErrSessionsNotRevoked
// the change took effect and only ending the user's sign-ins failed, so the
// 500 carries the record's ETag: the client repeats the request with it, since
// its own If-Match names a version that no longer exists. A version below one
// is no ETag (checkVersion), and any other error leaves the answer as the
// store's refusal makes it. The error is read through one bounded walk; one
// the walk gives up on carries no tag. A committed change is answered without
// storeRefusal, so it never emits an AdminAccessDenied.
func (a *adminFeature) committedRefusal(ex *Exchange, call adminCall, u *admin.User, err error) error {
	var buf [walkBuffer]error

	chain, flattenAbort := errwalk.FlattenInto(buf[:], err)
	if flattenAbort != nil {
		return a.storeRefusal(ex, call, err)
	}

	revoked, matchAbort := errwalk.Is(chain, admin.ErrSessionsNotRevoked)
	if matchAbort != nil || !revoked {
		return a.storeRefusal(ex, call, err)
	}

	// The change committed: the tag is set, and the answer is the 500 as it
	// came, with no access denial whatever the revoker's error wraps.
	if checkVersion(u.Version) == nil {
		ex.Writer.SetHeader("ETag", adminETag(u.Version))
	}

	return err
}

// escalationOf is the cause of the escalation chain holds, and whether it
// holds one: the rule of the first admin.EscalationError in it, a value or a
// pointer, else "escalation" when the chain only matches admin.ErrEscalation.
// Only the library's own rules, admin.RuleSuperActor and admin.RuleSelf, are
// reported by name; any other rule a consumer's store names is "escalation", so
// the event's cause is one of a fixed set and a consumer's text never reaches
// it. A walk that aborts is no escalation.
func escalationOf(chain errwalk.Chain) (cause string, refused bool) {
	rule := ""

	if esc, found, abort := errwalk.As[admin.EscalationError](chain); abort == nil && found {
		rule = string(esc.Rule)
	} else if esc, found, abort := errwalk.As[*admin.EscalationError](chain); abort == nil && found {
		rule = string(esc.Rule)
	}

	switch admin.EscalationRule(rule) {
	case admin.RuleSuperActor, admin.RuleSelf:
		return rule, true
	}

	if rule != "" {
		return escalationCause, true
	}

	if matched, abort := errwalk.Is(chain, admin.ErrEscalation); abort == nil && matched {
		return escalationCause, true
	}

	return "", false
}

// noVersion is a version no record has (versions start at one), so judging an
// If-Match against it tells a well-formed header from a malformed or missing
// one without matching anything.
const noVersion int64 = -1

// requireIfMatch judges the presence and form of an If-Match header before
// anything of the record is read: missing or "*" is
// ErrAdminPreconditionRequired (428), and a list that is not one of canonical
// version tags ErrAdminMalformed (400).
func requireIfMatch(header string) error {
	if err := parseIfMatch(header, noVersion); !errors.Is(err, admin.ErrStaleUpdate) {
		return err
	}

	return nil
}

// strongVersions is the first two distinct versions of the strong tags of
// header, which requireIfMatch has accepted, in order, leaving out weak tags
// and any version below one: versions start at one, so such a tag can never
// match. A write needs only none, one, or more than one, so the scan stops
// at the second distinct version, and it is linear in the header however
// many distinct tags it holds. A well-formed tag holds no comma, so the list
// splits on commas; an element that is not a quoted version is
// ErrAdminMalformed rather than skipped (up to where the scan stops: the
// whole header was judged by requireIfMatch first).
func strongVersions(header string) ([]int64, error) {
	var versions []int64

	for element := range strings.SplitSeq(header, ",") {
		tag := strings.Trim(element, " \t")
		if tag == "" || strings.HasPrefix(tag, "W/") {
			continue
		}

		if len(tag) < 2 || tag[0] != '"' || tag[len(tag)-1] != '"' {
			return nil, ErrAdminMalformed
		}

		v, ok := parseETagVersion(tag[1 : len(tag)-1])
		if !ok {
			return nil, ErrAdminMalformed
		}

		switch {
		case v < 1:
		case len(versions) == 0:
			versions = append(versions, v)
		case versions[0] != v:
			return append(versions, v), nil
		}
	}

	return versions, nil
}

// adminRecord is the record a conditional write names, as a handler reaches
// it ahead of the write.
type adminRecord[T any] struct {
	// check asks the store's rules whether the caller may act on the record,
	// writing nothing: nil, an admin.EscalationError (403), admin.ErrNotFound
	// (404) or a storage error. Nil when the resource has no such check, and
	// read judges the record's existence instead.
	check func(ctx context.Context) error

	// read is the record now, and its version.
	read func(ctx context.Context) (T, int64, error)
}

// judge asks the store's rules about the record (check), or, for a resource
// without them, reads it.
func (r adminRecord[T]) judge(ctx context.Context) error {
	if r.check != nil {
		return r.check(ctx)
	}

	_, _, err := r.read(ctx)

	return err
}

// writeVersion is the version the request's If-Match names for a write to
// rec, the store judging the guard's rules before the version, as the check
// order has it:
//
//   - a missing or "*" precondition is ErrAdminPreconditionRequired, and one
//     that is no list of version tags ErrAdminMalformed, before anything is
//     read;
//   - one strong tag is the version the write is made at, and the store
//     compares it inside the write;
//   - with no strong tag a record can match (weak tags only, or "0"), the
//     store's rules are asked first (rec.judge), so a refused or unknown
//     target answers 403 or 404, and only then admin.ErrStaleUpdate (412),
//     with nothing written;
//   - several strong tags are matched against the record's current version
//     (currentMatching), after the store's rules: the one equal to it is the
//     version, and none is admin.ErrStaleUpdate, with nothing written.
//
// A refusal by the store's rules is reported (storeRefusal); any error is
// returned as it came.
func (a *adminFeature) writeVersion[T any](ex *Exchange, call adminCall, rec adminRecord[T]) (int64, error) {
	header := adminIfMatch(ex)
	if err := requireIfMatch(header); err != nil {
		return 0, err
	}

	versions, err := strongVersions(header)
	if err != nil {
		return 0, err
	}

	switch len(versions) {
	case 1:
		return versions[0], nil
	case 0:
		if err := rec.judge(ex.Context()); err != nil {
			return 0, a.storeRefusal(ex, call, err)
		}

		return 0, admin.ErrStaleUpdate
	}

	_, version, err := a.currentMatching(ex, call, header, rec)

	return version, err
}

// currentMatching is rec as it is now, with its version, once the store's
// rules allow the caller to act on it (rec.check), when header, an If-Match
// requireIfMatch accepts, matches that version; admin.ErrStaleUpdate otherwise.
// A refusal by the store's rules is reported (storeRefusal).
func (a *adminFeature) currentMatching[T any](
	ex *Exchange,
	call adminCall,
	header string,
	rec adminRecord[T],
) (T, int64, error) {
	var zero T

	if rec.check != nil {
		if err := rec.check(ex.Context()); err != nil {
			return zero, 0, a.storeRefusal(ex, call, err)
		}
	}

	current, version, err := rec.read(ex.Context())
	if err != nil {
		return zero, 0, a.storeRefusal(ex, call, err)
	}

	if err := parseIfMatch(header, version); err != nil {
		return zero, 0, err
	}

	return current, version, nil
}

// adminETag is the strong entity tag of version: the decimal version, quoted.
func adminETag(version int64) string {
	return `"` + strconv.FormatInt(version, 10) + `"`
}

// errAdminVersion reports a store that answered a version no record can have
// (versions start at one). The answer is an outage, 500: the version would be
// sent as an ETag no client could echo, and a write that follows it would be
// refused as the client's invalid input, which it is not. The error names no
// value.
var errAdminVersion = errors.New("httpsec: the store answered a version below one")

// checkVersion is nil for a version a record can have, and errAdminVersion
// for one below one.
func checkVersion(version int64) error {
	if version < 1 {
		return errAdminVersion
	}

	return nil
}

// answerAdmin answers status. A non-nil version is the record's ETag, a strong
// tag of it; one below one is errAdminVersion, answered before anything is
// written. A non-nil doc is the JSON body; encoding happens before any
// header is set, so a document that cannot be encoded leaves a clean refusal.
// Cache-Control: no-store is set by the dispatch for every answer under the
// prefix and is set here too, so no handler's answer depends on it.
func answerAdmin(ex *Exchange, status int, version *int64, doc any) error {
	if version != nil {
		if err := checkVersion(*version); err != nil {
			return err
		}
	}

	var encoded []byte

	if doc != nil {
		var err error

		encoded, err = json.Marshal(doc)
		if err != nil {
			return fmt.Errorf("httpsec: encoding the administration answer: %w", err)
		}
	}

	ex.Writer.SetHeader("Cache-Control", "no-store")

	if version != nil {
		ex.Writer.SetHeader("ETag", adminETag(*version))
	}

	if doc != nil {
		ex.Writer.SetHeader("Content-Type", "application/json")
	}

	ex.Writer.WriteHeader(status)

	if doc == nil {
		return nil
	}

	if _, err := ex.Writer.Write(encoded); err != nil {
		return fmt.Errorf("httpsec: writing the administration answer: %w", err)
	}

	return nil
}

// adminTime is t in UTC, the one zone every time is answered in, or nil when
// t is not set.
func adminTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}

	t = t.UTC()

	return &t
}

// adminGrantDocument is one role grant as every route answers it, in a user's
// roles and in the assignment list alike: the grant's identifier, the role,
// the primary mark, the role's super flag and the grant's dates in UTC. An
// unbounded side is left out.
type adminGrantDocument struct {
	ID        string     `json:"id"`
	Role      string     `json:"role"`
	Primary   bool       `json:"primary"`
	SuperRole bool       `json:"super_role"`
	Start     *time.Time `json:"start,omitempty"`
	End       *time.Time `json:"end,omitempty"`
}

// newAdminGrantDocuments is grants as they are answered: never null, and a
// nil grant, a store's slip rather than a grant, left out rather than
// answered as an empty one.
func newAdminGrantDocuments(grants []*identity.AssignedRole) []adminGrantDocument {
	docs := make([]adminGrantDocument, 0, len(grants))

	for _, g := range grants {
		if g == nil {
			continue
		}

		docs = append(docs, adminGrantDocument{
			ID: g.ID, Role: g.Name, Primary: g.Primary, SuperRole: g.SuperRole,
			Start: adminTime(g.StartDate), End: adminTime(g.ValidUntil),
		})
	}

	return docs
}
