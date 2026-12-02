// Package timing is a test-only, opt-in measurement harness that asks whether
// a login-time difference between a known and an unknown account can be
// observed. The PostgreSQL measurement runs only with SCRTY_TIMING=1; the
// statistics in this package are ungated and tested on synthetic data.
package timing
