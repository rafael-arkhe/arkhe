//! Periodic 2D square lattice with 4-nearest-neighbour stencils.

/// Menor deslocamento periódico 1D entre duas coordenadas (`a, b < n`) em um anel de tamanho `n`.
#[inline]
pub fn periodic_delta(a: usize, b: usize, n: usize) -> usize {
    let d = a.abs_diff(b);
    d.min(n - d)
}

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

    #[inline]
    fn periodic_deltas(&self, a: usize, b: usize) -> (usize, usize) {
        let a_y = a / self.n;
        let a_x = a % self.n;
        let b_y = b / self.n;
        let b_x = b % self.n;
        let dx = periodic_delta(a_x, b_x, self.n);
        let dy = periodic_delta(a_y, b_y, self.n);
        (dx, dy)
    }

    /// Periodic Manhattan (taxicab) distance (`dx + dy`) between two flat indices.
    pub fn dist(&self, a: usize, b: usize) -> usize {
        let (dx, dy) = self.periodic_deltas(a, b);
        dx + dy
    }

    /// Distância euclidiana periódica ao quadrado (`dx * dx + dy * dy`) entre dois índices lineares.
    pub fn dist_squared(&self, a: usize, b: usize) -> usize {
        let (dx, dy) = self.periodic_deltas(a, b);
        dx * dx + dy * dy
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

    #[test]
    fn periodic_delta_wraps_across_boundary() {
        // Lado par (n = 8)
        assert_eq!(periodic_delta(0, 0, 8), 0);
        assert_eq!(periodic_delta(0, 7, 8), 1);
        assert_eq!(periodic_delta(7, 0, 8), 1);
        assert_eq!(periodic_delta(1, 6, 8), 3);
        assert_eq!(periodic_delta(0, 4, 8), 4);
        assert_eq!(periodic_delta(0, 5, 8), 3);

        // Lado ímpar (n = 5)
        assert_eq!(periodic_delta(0, 4, 5), 1);
        assert_eq!(periodic_delta(4, 0, 5), 1);
        assert_eq!(periodic_delta(0, 3, 5), 2);
        assert_eq!(periodic_delta(0, 2, 5), 2);
    }

    #[test]
    fn boundary_neighbours_have_unit_distance() {
        for n in [2, 3, 4, 5, 8] {
            let lat = Lattice::new(n);
            for i in 0..lat.size() {
                assert_eq!(lat.dist(i, i), 0);
                assert_eq!(lat.dist_squared(i, i), 0);
                for &j in &lat.nbr[i] {
                    assert_eq!(
                        lat.dist(i, j),
                        1,
                        "vizinho periódico {i}->{j} em n={n} deve ter dist == 1"
                    );
                    assert_eq!(
                        lat.dist_squared(i, j),
                        1,
                        "vizinho periódico {i}->{j} em n={n} deve ter dist_squared == 1"
                    );
                }
            }

            // Cantos opostos (0, 0) e (n - 1, n - 1) têm dx = 1, dy = 1 no toro.
            let opposite_corner = n * n - 1;
            assert_eq!(lat.dist(0, opposite_corner), 2);
            assert_eq!(lat.dist_squared(0, opposite_corner), 2);
        }
    }

    #[test]
    fn dist_squared_supports_isotropic_radial_queries() {
        let lat = Lattice::new(8);
        // (0, 0) -> (2, 2): dx=2, dy=2 => dist=4, dist_squared=8
        let diag = 2 * 8 + 2;
        // (0, 0) -> (3, 0): dx=3, dy=0 => dist=3, dist_squared=9
        let axis = 3;
        assert_eq!(lat.dist(0, diag), 4);
        assert_eq!(lat.dist_squared(0, diag), 8);
        assert_eq!(lat.dist(0, axis), 3);
        assert_eq!(lat.dist_squared(0, axis), 9);
        // Consulta radial isotrópica (r^2 <= 8) inclui (2, 2) mas exclui (3, 0).
        assert!(lat.dist_squared(0, diag) < lat.dist_squared(0, axis));

        // Envolvimento diagonal pela borda: (0, 0) -> (6, 6) tem dx=2, dy=2 => dist_squared=8
        let wrapped_diag = 6 * 8 + 6;
        assert_eq!(lat.dist(0, wrapped_diag), 4);
        assert_eq!(lat.dist_squared(0, wrapped_diag), 8);
    }

    #[test]
    fn dist_satisfies_triangle_inequality() {
        for n in [3, 4, 5] {
            let lat = Lattice::new(n);
            let sz = lat.size();
            for a in 0..sz {
                for b in 0..sz {
                    let dab = lat.dist(a, b);
                    assert_eq!(dab, lat.dist(b, a), "simetria violada em n={n}: ({a}, {b})");
                    assert_eq!(
                        lat.dist_squared(a, b),
                        lat.dist_squared(b, a),
                        "simetria de dist_squared violada em n={n}: ({a}, {b})"
                    );
                    for c in 0..sz {
                        assert!(
                            lat.dist(a, c) <= dab + lat.dist(b, c),
                            "desigualdade triangular violada em n={n}: ({a}, {b}, {c})"
                        );
                    }
                }
            }
        }
    }
}
