// Package throttle provides pipeline load-to-capacity throttling calculations.
package throttle

// Factor returns a throttling factor in [0, 1] for the given current rate and
// pipeline capacity. Non-positive rate or capacity returns 0.
func Factor(rate, capacity float64) float64 {
	if capacity <= 0 || rate <= 0 {
		return 0
	}
	f := rate / capacity
	if f > 1 {
		return 1
	}
	return f
}
