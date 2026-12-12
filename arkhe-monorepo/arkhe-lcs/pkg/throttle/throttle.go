// Package throttle computes pipeline load-shedding factors from observed
// transaction rates and configured capacity.
package throttle

// Factor returns the normalized throttle factor in [0, 1] for the observed
// transaction rate relative to the configured capacity.
func Factor(rate, capacity float64) float64 {
	if capacity <= 0 {
		return 1.0
	}
	if rate <= 0 {
		return 0.0
	}
	f := rate / capacity
	if f > 1.0 {
		return 1.0
	}
	return f
}
