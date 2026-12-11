package httpsec

// orderAuthorizationRepeat is the slot of the chain-wide refusal of a
// repeated Authorization header (authorizationRepeat): just outside Basic
// authentication, the outermost built-in that reads the header, so it runs
// before every one of them.
const orderAuthorizationRepeat = OrderBasicAuth - 1

// authorizationRepeat refuses a request that carries the Authorization header
// more than once, whatever its lines hold, empty ones included, with
// errRepeatedAuthorization: a malformed request, answered 400. The field
// carries one credential (RFC 9110 §11.6.2), so which line a credential mode
// would read is a guess, and two modes reading different lines could judge
// one request twice; RFC 6750 §3.1 answers it as invalid_request. Nothing is
// judged, recorded or charged for the request.
//
// It runs once, before every built-in that reads the header (Basic, API key
// and both bearers), so each gains the refusal without a check of its own. On
// a chain with a built-in bearer the refusal carries the challenge the
// resource server answers the same request with, Bearer error="invalid_request"
// (DPoP's when the chain requires DPoP), written by the bearer challenge
// unless WithoutBearerChallenge turned it off; on any other chain it carries
// none.
type authorizationRepeat struct {
	// bearer is whether the chain has a built-in bearer, whose challenge
	// answers the refusal, and dpop whether that challenge is DPoP's.
	bearer, dpop bool
}

func (a authorizationRepeat) Intercept(ex *Exchange, next Next) error {
	if len(ex.Request.HeaderValues(oidcAuthorizationHeader)) <= 1 {
		return next(ex)
	}

	if a.bearer {
		return &accessTokenRefusal{err: errRepeatedAuthorization, dpop: a.dpop, code: codeInvalidRequest}
	}

	return errRepeatedAuthorization
}

// wireAuthorizationRepeat registers the refusal of a repeated Authorization
// header when the chain enables a built-in that reads the header outside the
// resource server (readsAuthorization), and nothing otherwise: a chain that
// reads no Authorization header has no credential to protect, and its
// consumer's own interceptors judge the header as they choose. The resource
// server keeps its own refusal, on the paths it covers, and passes the request
// on elsewhere; with any other reader on the chain this refusal answers first,
// on every path, as that reader would otherwise read the first line. There is
// no option to turn it off: a repeated header is malformed whatever the chain
// is configured to do.
func (c *config) wireAuthorizationRepeat() {
	if !readsAuthorization(c) {
		return
	}

	c.register(authorizationRepeat{
		bearer: hasBuiltInBearer(c),
		dpop:   c.dpop != nil && c.dpop.cfg.Require,
	}, orderAuthorizationRepeat)
}

// readsAuthorization reports whether the chain enables a built-in other than
// the resource server that reads the Authorization header: Basic, API key, or
// a bearer of either mode.
func readsAuthorization(c *config) bool {
	found := false
	mark := func() { found = true }

	_ = eachInterceptor(c, func(*basicAuth) error { mark(); return nil })
	_ = eachInterceptor(c, func(*apiKeyInterceptor) error { mark(); return nil })
	_ = eachInterceptor(c, func(*sessionBearer) error { mark(); return nil })
	_ = eachInterceptor(c, func(*bearerToken) error { mark(); return nil })

	return found
}
