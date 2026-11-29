// Package ratelimittest is the conformance suite every ratelimit.Limiter
// scrty ships must pass: the in-memory limiter and each shared limiter.
//
// A backend adapts itself to a Harness and calls Run. The suite pins the
// threshold, key separation, the strictly-after window boundary, boundary
// straddling, the newest-stamp cap, ended contexts and concurrent use. It
// also pins charging: concurrent charges released together stop exactly at
// the limit, a refused charge records nothing, and a refund removes its own
// failure and no other. It pins the two answers a limiter gives about itself:
// the policy it was built with, and whether a key has a failure in its window
// however far below the limit, which records nothing and fails closed on an
// ended context. When
// the Harness can build a second instance over the same backend scope, Run
// also checks the cross-instance scenarios that make a limiter shared:
// two replicas sharing one limit, a shorter-window replica never disarming a
// longer-window one, and namespaces keeping flows apart.
//
// The suite steps time by whole microseconds at the smallest, because a shared
// limiter may store stamps at microsecond resolution.
package ratelimittest
