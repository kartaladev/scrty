//go:build !race

package timing

// raceEnabled reports a -race build, which the measurement refuses.
const raceEnabled = false
