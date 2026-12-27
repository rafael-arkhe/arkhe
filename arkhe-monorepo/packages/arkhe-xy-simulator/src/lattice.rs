//! Periodic 2D square lattice with 4-nearest-neighbour stencils.

/// Periodic `n x n` phase-field lattice.
pub struct Lattice {
    /// Side length (number of sites per dimension). Total size `= n*n`.
    pub n: usize,
    /// Neighbour indices for every site: `[up, down, left, right]`.
    pub nbr: Vec<[usize; 4]>,
}

impl Lattice {
    /// Build the periodic lattice of side `n` (at least 2).
    pub fn new(n: usize) -> Self {
        assert!(n >= 2, "lattice side must be >= 2");
        let nbr = (0..n * n)
            .map(|i| {
                let y = i / n;
                let x = i % n;
                let up = ((y + 1) % n) * n + x;
                let down = ((y + n - 1) % n) * n + x;
                let left = y * n + (x + n - 1) % n;
                let right = y * n + (x + 1) % n;
                [up, down, left, right]
            })
            .collect();
        Self { n, nbr }
    }

    /// Total number of sites.
    pub fn size(&self) -> usize {
        self.n * self.n
    }

    /// Periodic Manhattan (taxicab) distance between two flat indices.
    pub fn dist(&self, a: usize, b: usize) -> usize {
        let a_y = a / self.n;
        let a_x = a % self.n;
        let b_y = b / self.n;
        let b_x = b % self.n;
        let dy_raw = a_y.abs_diff(b_y);
        let dx_raw = a_x.abs_diff(b_x);
        let dy = dy_raw.min(self.n - dy_raw);
        let dx = dx_raw.min(self.n - dx_raw);
        dx + dy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neighbours_are_symmetric() {
        let lat = Lattice::new(4);
        for i in 0..lat.size() {
            for &j in &lat.nbr[i] {
                assert!(
                    lat.nbr[j].contains(&i),
                    "neighbour relation must be symmetric: {i}->{j}"
                );
            }
        }
    }

    #[test]
    fn four_neighbours_per_site() {
        let lat = Lattice::new(5);
        assert!(lat.nbr.iter().all(|n| n.len() == 4));
    }

    #[test]
    fn test_periodic_neighbours_have_unit_distance() {
        for n in [2, 3, 4, 5, 8, 9] {
            let lat = Lattice::new(n);
            assert_eq!(
                lat.dist(0, n - 1),
                1,
                "horizontal periodic boundary (0, {}) must have distance 1 for n={n}",
                n - 1
            );
            assert_eq!(
                lat.dist(0, n * (n - 1)),
                1,
                "vertical periodic boundary (0, {}) must have distance 1 for n={n}",
                n * (n - 1)
            );
            for i in 0..lat.size() {
                for &j in &lat.nbr[i] {
                    assert_eq!(
                        lat.dist(i, j),
                        1,
                        "neighbour {j} of {i} must have periodic distance 1 for n={n}"
                    );
                }
            }
        }
    }

    #[test]
    fn metric_axioms_hold_on_torus() {
        for n in [4, 5] {
            let lat = Lattice::new(n);
            let max_dist = 2 * (n / 2);
            let size = lat.size();

            for a in 0..size {
                assert_eq!(lat.dist(a, a), 0, "dist(a, a) must be 0 for a={a}, n={n}");
                for b in 0..size {
                    let dab = lat.dist(a, b);
                    let dba = lat.dist(b, a);
                    assert_eq!(dab, dba, "symmetry failed for ({a}, {b}), n={n}");
                    assert!(
                        dab <= max_dist,
                        "dist({a}, {b}) = {dab} exceeds torus diameter {max_dist} for n={n}"
                    );
                    if a != b {
                        assert!(dab > 0, "distinct sites ({a}, {b}) must have dist > 0");
                    }
                    for c in 0..size {
                        let dac = lat.dist(a, c);
                        let dbc = lat.dist(b, c);
                        assert!(
                            dac <= dab + dbc,
                            "triangle inequality failed for ({a}, {b}, {c}) on n={n}: {dac} > {dab} + {dbc}"
                        );
                    }
                }
            }
        }
    }
}
