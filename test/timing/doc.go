// Package timing is a test-only, opt-in account-enumeration timing
// measurement: it asks whether a caller can tell a known account from an
// unknown one by response time, across recovery Start and Recover (with a
// wrong code), password reset (through the library and over HTTP), magic link
// and password login (with a wrong password). The PostgreSQL measurement runs
// only with SCRTY_TIMING=1; the statistics and the measurement loop's checks
// in this package are ungated and tested on synthetic data and stub flows.
package timing
