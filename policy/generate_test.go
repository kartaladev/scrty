package policy_test

// MockLockoutStore stands in for lockout.Store in this package's tests. Only
// policy's tests consume it, so it lives here, in a _test.go file, and never
// reaches a production build.
//
//go:generate mockgen -typed -source=lockout/attempts.go -destination=lockoutstore_mock_test.go -package=policy_test -exclude_interfaces=AttemptReaper -mock_names=Store=MockLockoutStore
