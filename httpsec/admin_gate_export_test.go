package httpsec

// This file exposes what the administration tests need and consumers must not
// have. It is a test file, so nothing here reaches a production build.

// ServeAdminWithForTest replaces the handler of every administration operation
// with h once the chain is built, so a test sees which requests the checks
// before the handler let through, without depending on what a route's own
// handler does. h is handed the operation's identifier and the route's path
// values, in path order.
func ServeAdminWithForTest(h func(ex *Exchange, operation string, params []string) error) Option {
	return func(c *config) error {
		// Wiring runs after every construction check, so the handlers check
		// built are the ones replaced.
		c.wire(func(*Chain) {
			_ = eachInterceptor(c, func(a *adminFeature) error {
				for id := range a.handlers {
					a.handlers[id] = func(ex *Exchange, call adminCall) error {
						return h(ex, call.op.id, call.params)
					}
				}

				return nil
			})
		})

		return nil
	}
}

// AdminOperationsForTest is the identifier of every administration operation,
// in the inventory's order, so a test can show it covers each one.
func AdminOperationsForTest() []string {
	ids := make([]string, len(adminOperations))
	for i, op := range adminOperations {
		ids[i] = op.id
	}

	return ids
}

// MsgAdminRequirementOutageForTest is the record an added requirement that
// could not judge leaves.
const MsgAdminRequirementOutageForTest = msgAdminRequirementOutage
