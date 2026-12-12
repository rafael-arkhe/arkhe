package throttle

import "testing"

func TestFactor(t *testing.T) {
	tests := []struct {
		name     string
		rate     float64
		capacity float64
		want     float64
	}{
		{"zero rate", 0, 1000, 0},
		{"negative rate", -5, 1000, 0},
		{"half load", 500, 1000, 0.5},
		{"at capacity", 1000, 1000, 1.0},
		{"over capacity", 2500, 1000, 1.0},
		{"zero capacity", 10, 0, 1.0},
		{"negative capacity", 0, -1, 1.0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Factor(tc.rate, tc.capacity); got != tc.want {
				t.Errorf("Factor(%v, %v) = %v, want %v", tc.rate, tc.capacity, got, tc.want)
			}
		})
	}
}
