package httpsec

import (
	"slices"
	"strconv"
	"strings"
)

// checkCollisions refuses a chain on which two operations of eps would answer
// one request path, reporting the first such pair in eps's order, which is the
// chain's, so the error is the same on every run.
//
// Two operations collide when:
//   - some request path is matched by both, given how each matches, and they
//     share a method; an operation whose endpoint answers 405 to other methods
//     claims its path for every method;
//   - or they sit on one path, whatever their methods: the same exact path, the
//     same prefix, or an exact path equal to a prefix with or without its
//     trailing slash (onePath). A reader, a proxy rule or a route map cannot
//     tell such operations apart.
//
// Template endpoints are judged by their segment lists instead of onePath:
//   - two templates of the same shape (same segment count, literals and
//     parameters at the same positions, parameter names aside) sit on one path,
//     and collide unless they are declared sharers answering different methods;
//   - otherwise two operations collide when their claims meet segment by
//     segment (a literal meets an equal literal or a parameter, a parameter
//     meets any non-empty segment, a subtree's tail meets whatever is left) and
//     a method is common;
//   - a template whose claim meets that of another feature's segment or
//     subtree endpoint collides whatever the methods, so only one feature may
//     split a path by method.
//
// The one exemption is declared: two operations of one feature that declare
// the same SharesPath do not collide when they answer different methods, or
// when one matches a path exactly and the other that path followed by one
// segment. Sharing is never inferred from the setting that placed them.
//
// A missed collision lets one endpoint silently answer the other's requests,
// so every pair is judged, within a feature and across features.
func checkCollisions(eps []Endpoint) error {
	claims := make([]pathClaim, len(eps))
	for i, e := range eps {
		claims[i] = claimOf(e)
	}

	for i := range eps {
		for j := i + 1; j < len(eps); j++ {
			if collide(eps[i], eps[j], claims[i], claims[j]) {
				return collisionError(eps[i], eps[j], claims[i], claims[j])
			}
		}
	}

	return nil
}

// pathClaim is the set of request paths an operation matches: its base alone
// (MatchExact), its base followed by one non-empty segment (MatchSegment), its
// base and everything beneath it (MatchSubtree), or the paths of its base's
// segment count whose literals match and whose parameters are non-empty
// (MatchTemplate).
type pathClaim struct {
	match PathMatch

	// base is the operation's Path for MatchExact and MatchTemplate. For the
	// prefix kinds it is the part of Path before its first {…} segment,
	// without a trailing slash, which is the path every request it matches
	// starts with.
	base string
}

// claimSeg is one position of a claim's segment list: a literal compared as
// written, or a parameter, which matches any one non-empty segment.
type claimSeg struct {
	literal string
	param   bool
}

// claimOf reads the request paths e matches from its Path and Match.
func claimOf(e Endpoint) pathClaim {
	if e.Match == MatchTemplate {
		return pathClaim{match: e.Match, base: e.Path}
	}

	base := e.Path
	if i := strings.Index(base, "/{"); i >= 0 {
		base = base[:i]
	}

	if e.Match != MatchExact {
		base = strings.TrimSuffix(base, "/")
	}

	return pathClaim{match: e.Match, base: base}
}

// segments is c as a segment list, and whether everything beneath the last
// segment is claimed too (MatchSubtree). A segment endpoint's list ends in a
// parameter; a template's holds a parameter at each {…} segment. An empty
// base, the root as a prefix, has no segments of its own; "/" as an exact path
// is one empty segment, which no parameter matches.
func (c pathClaim) segments() (segs []claimSeg, subtree bool) {
	if rest, ok := strings.CutPrefix(c.base, "/"); ok {
		for seg := range strings.SplitSeq(rest, "/") {
			if c.match == MatchTemplate && strings.HasPrefix(seg, "{") {
				segs = append(segs, claimSeg{param: true})

				continue
			}

			segs = append(segs, claimSeg{literal: seg})
		}
	}

	switch c.match {
	case MatchSegment:
		segs = append(segs, claimSeg{param: true})
	case MatchSubtree:
		subtree = true
	}

	return segs, subtree
}

// collide reports whether a and b, whose claims are ca and cb, collide.
func collide(a, b Endpoint, ca, cb pathClaim) bool {
	if ca.match == MatchTemplate || cb.match == MatchTemplate {
		return collideTemplate(a, b, ca, cb)
	}

	if declaredSharers(a, b) {
		if !shareMethod(a, b) {
			return false
		}

		if exactBesideSegment(ca, cb) || exactBesideSegment(cb, ca) {
			return false
		}
	}

	if onePath(ca, cb) {
		return true
	}

	return methodsMeet(a, b) && claimsMeet(ca, cb)
}

// collideTemplate is collide for a pair at least one of which is a template.
// Two operations of the same shape sit on one path, so they collide unless
// they are declared sharers answering different methods. A template whose claim
// meets that of another feature's segment or subtree endpoint collides whatever
// the methods, as a segment endpoint does under onePath: a segment endpoint is
// a one-parameter template, so turning one into the other must not let a
// second feature split a path by method. That rule covers segment and subtree
// endpoints only. A template beside another feature's exact path, like every
// other pair of different shapes, is judged by claims and methods: it collides
// only when some request would reach both and a method is common, so paths of
// different segment counts never collide on that account.
func collideTemplate(a, b Endpoint, ca, cb pathClaim) bool {
	if sameShape(ca, cb) {
		return !declaredSharers(a, b) || shareMethod(a, b)
	}

	otherFeature := a.feature != b.feature
	templateAgainstPrefix := ca.match == MatchTemplate && isPrefixKind(cb) ||
		cb.match == MatchTemplate && isPrefixKind(ca)

	if otherFeature && templateAgainstPrefix && claimsMeet(ca, cb) {
		return true
	}

	return methodsMeet(a, b) && claimsMeet(ca, cb)
}

// isPrefixKind reports whether c claims a base and what lies beneath it: a
// segment endpoint or a subtree.
func isPrefixKind(c pathClaim) bool {
	return c.match == MatchSegment || c.match == MatchSubtree
}

// sameShape reports whether a and b have the same segment count, the same
// literals at the same positions and parameters at the same positions,
// whatever the parameters are named. A subtree has no shape that matches
// another's, since it claims every depth beneath its root.
func sameShape(a, b pathClaim) bool {
	as, aSub := a.segments()
	bs, bSub := b.segments()

	return !aSub && !bSub && slices.Equal(as, bs)
}

// shareMethod reports whether a and b list a method in common.
func shareMethod(a, b Endpoint) bool {
	return slices.ContainsFunc(a.Methods, func(m string) bool { return slices.Contains(b.Methods, m) })
}

// declaredSharers reports whether a and b are operations of one feature that
// declare the same shared path.
func declaredSharers(a, b Endpoint) bool {
	return a.feature == b.feature && a.SharesPath != "" && a.SharesPath == b.SharesPath
}

// exactBesideSegment reports whether exact matches a path exactly and segment
// that same path followed by one segment.
func exactBesideSegment(exact, segment pathClaim) bool {
	return exact.match == MatchExact && segment.match == MatchSegment &&
		strings.TrimSuffix(exact.base, "/") == segment.base
}

// onePath reports whether a and b sit on one path: two exact paths that are
// equal, or a prefix equal to the other's path or prefix, a trailing slash set
// aside.
func onePath(a, b pathClaim) bool {
	if a.match == MatchExact && b.match == MatchExact {
		return a.base == b.base
	}

	return strings.TrimSuffix(a.base, "/") == strings.TrimSuffix(b.base, "/")
}

// methodsMeet reports whether some request method is answered by both a and b.
// An endpoint that answers 405 to the methods it does not serve answers every
// method.
func methodsMeet(a, b Endpoint) bool {
	if a.OtherMethods == OtherMethodsRefused || b.OtherMethods == OtherMethodsRefused {
		return true
	}

	return shareMethod(a, b)
}

// claimsMeet reports whether some request path is matched by both a and b. The
// two are compared position by position: two literals meet when they are equal,
// as written, case included; a parameter meets any non-empty literal and any
// parameter; and a subtree's tail meets whatever the other has left, nothing
// included. Without a tail on either side, the counts must be equal.
func claimsMeet(a, b pathClaim) bool {
	as, aSub := a.segments()
	bs, bSub := b.segments()

	n := min(len(as), len(bs))
	for i := range n {
		if !segsMeet(as[i], bs[i]) {
			return false
		}
	}

	switch {
	case len(as) == len(bs):
		return true
	case len(as) < len(bs):
		return aSub
	default:
		return bSub
	}
}

// segsMeet reports whether some one path segment is matched by both a and b.
func segsMeet(a, b claimSeg) bool {
	switch {
	case a.param && b.param:
		return true
	case a.param:
		return b.literal != ""
	case b.param:
		return a.literal != ""
	default:
		return a.literal == b.literal
	}
}

// oneSegmentBelow returns the segment path carries after prefix, given without
// a trailing slash, and reports whether path is prefix followed by exactly one
// non-empty segment. The bare prefix, a trailing slash, an empty segment, a
// deeper path and a path that only starts with prefix's characters are refused.
// It compares as written, case included; a caller that matches without regard
// to case lower-cases both operands first.
//
// It is the one definition of a one-segment match, used by the endpoints that
// answer one segment under a prefix (MFA enrolment and verification,
// re-authentication, session management, OIDC providers and consents) and by
// the base-path route check, so what they answer and what the checks judge
// cannot drift apart. The collision check does not use it: it compares claims
// segment by segment (claimsMeet).
func oneSegmentBelow(path, prefix string) (segment string, ok bool) {
	rest, ok := strings.CutPrefix(path, prefix+"/")
	if !ok || rest == "" || strings.Contains(rest, "/") {
		return "", false
	}

	return rest, true
}

// collisionError names both settings, both operations with their paths, and
// what the collision would break.
func collisionError(a, b Endpoint, ca, cb pathClaim) error {
	return newConfigError("two endpoints collide: %s, while %s, so %s; give each its own path",
		placement(a), placement(b), consequence(a, b, ca, cb))
}

// placement names the setting that placed e, the feature it belongs to, the
// operation and where it answers.
func placement(e Endpoint) string {
	setting := e.PlacedBy
	if e.PlacedBy != e.feature {
		setting += " (" + e.feature + ")"
	}

	where := strings.Join(e.Methods, ", ")
	if e.OtherMethods == OtherMethodsRefused {
		where = "every method, answering 405 to all but " + where
	}

	at := strconv.Quote(e.Path)
	if e.Match == MatchSubtree {
		at += " (everything beneath " + strconv.Quote(claimOf(e).base) + ")"
	}

	return setting + " places " + e.OperationID + " (" + where + ") at " + at
}

// consequence says what the collision of a and b would break.
func consequence(a, b Endpoint, ca, cb pathClaim) string {
	if !claimsMeet(ca, cb) {
		return "one path would name both, as an exact path and a prefix, and a reader, a proxy " +
			"rule or a route map could not tell the two apart"
	}

	if !methodsMeet(a, b) {
		return "one path would carry two operations told apart only by method, which only " +
			"operations of one feature that declare a shared path may do"
	}

	signOut, other := a, b
	if b.OperationID == OperationSignOut {
		signOut, other = b, a
	}

	if signOut.OperationID == OperationSignOut {
		switch {
		case other.Requires == RequiresPendingSecondFactor:
			return "a session owing a second factor could not sign out"
		case other.Requires == RequiresPendingEnrolment:
			return "an enrolment-only session could not sign out"
		case other.OperationID == OperationSessionRenewal:
			return "a sign-out could renew the session it meant to end"
		default:
			return "a sign-out could be answered by " + other.OperationID + ", so a session might not sign out"
		}
	}

	return "whichever matches first would answer the other's requests, and the other would never be reached"
}
