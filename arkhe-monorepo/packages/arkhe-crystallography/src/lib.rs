//! Cristalografia eletrônica — densidade eletrônica via fatores de estrutura e IDFT 3D (#6).
//!
//! O pipeline: fatores de estrutura computados por transformada de Fourier de
//! distribuições Gaussianas sobre sítios atômicos → densidade real reconstruída
//! via IDFT 3D → verificação de consistência (normalização = carga total, checagem de sinal).

use serde::{Deserialize, Serialize};
use std::f64::consts::TAU;

/// Sítio atômico na célula unitária em coordenadas cartesianas `(x, y, z)`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct AtomSite {
    /// Coordenada cartesiana ao longo do eixo `a`.
    pub x: f64,
    /// Coordenada cartesiana ao longo do eixo `b`.
    pub y: f64,
    /// Coordenada cartesiana ao longo do eixo `c`.
    pub z: f64,
    /// Número atômico (escala a ocupação da densidade).
    pub atomic_number: f64,
}

/// Fração padrão da menor aresta da célula usada como largura gaussiana `sigma`.
pub const DEFAULT_GAUSSIAN_WIDTH_FRACTION: f64 = 0.12;

/// Número complexo em precisão dupla (`f64`) para fatores de estrutura no espaço recíproco.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Complex {
    pub re: f64,
    pub im: f64,
}

impl Complex {
    /// Elemento neutro aditivo `0 + 0i`.
    pub const fn zero() -> Self {
        Self { re: 0.0, im: 0.0 }
    }

    /// Constrói `r * e^(i * theta)` a partir da forma polar.
    pub fn from_polar(r: f64, theta: f64) -> Self {
        let (sin_t, cos_t) = theta.sin_cos();
        Self {
            re: r * cos_t,
            im: r * sin_t,
        }
    }

    /// Conjugado complexo `re - i * im`.
    pub const fn conj(self) -> Self {
        Self {
            re: self.re,
            im: -self.im,
        }
    }

    /// Soma complexa `self + other`.
    pub const fn add(self, other: Self) -> Self {
        Self {
            re: self.re + other.re,
            im: self.im + other.im,
        }
    }

    /// Multiplicação complexa `self * other`.
    pub const fn mul(self, other: Self) -> Self {
        Self {
            re: self.re * other.re - self.im * other.im,
            im: self.re * other.im + self.im * other.re,
        }
    }

    /// Escala por um fator real.
    pub const fn scale(self, factor: f64) -> Self {
        Self {
            re: self.re * factor,
            im: self.im * factor,
        }
    }
}

/// Grade 3D de fatores de estrutura `F(h, k, l)` no espaço recíproco.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructureFactors {
    pub nx: usize,
    pub ny: usize,
    pub nz: usize,
    /// Fatores `F(h, k, l)` armazenados em ordem de bins DFT (`iz * ny * nx + iy * nx + ix`).
    pub values: Vec<Complex>,
}

impl StructureFactors {
    /// Retorna o fator de estrutura `F(h, k, l)` para índices de Miller com sinal.
    pub fn get(&self, h: isize, k: isize, l: isize) -> Complex {
        let ix = h.rem_euclid(self.nx as isize) as usize;
        let iy = k.rem_euclid(self.ny as isize) as usize;
        let iz = l.rem_euclid(self.nz as isize) as usize;
        self.values[(iz * self.ny + iy) * self.nx + ix]
    }

    /// Retorna o componente DC `F(0, 0, 0)`, igual à carga eletrônica total `sum Z_j`.
    pub fn dc_component(&self) -> Complex {
        self.get(0, 0, 0)
    }
}

/// Grade da célula unitária ortorrômbica com dimensões físicas `(a, b, c)`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Cell {
    pub a: f64,
    pub b: f64,
    pub c: f64,
    pub nx: usize,
    pub ny: usize,
    pub nz: usize,
}

impl Cell {
    /// Volume físico total da célula unitária: `V = a * b * c`.
    pub fn volume(&self) -> f64 {
        self.a * self.b * self.c
    }

    /// Número total de voxels da grade: `nx * ny * nz`.
    pub fn grid_len(&self) -> usize {
        self.nx * self.ny * self.nz
    }

    /// Volume de cada voxel da grade: `dV = V / (nx * ny * nz)`.
    pub fn voxel_volume(&self) -> f64 {
        self.volume() / self.grid_len() as f64
    }

    /// Largura gaussiana padrão proporcional à menor aresta da célula.
    pub fn default_sigma(&self) -> f64 {
        DEFAULT_GAUSSIAN_WIDTH_FRACTION * self.a.min(self.b).min(self.c)
    }
}

/// Resultado da análise de densidade eletrônica.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DensityResult {
    pub grid_size: usize,
    pub total_electrons: f64,
    pub max_density: f64,
    pub min_density: f64,
    pub avg_density: f64,
    pub finite: bool,
}

fn validate_cell(cell: &Cell) {
    assert!(
        cell.a.is_finite() && cell.a > 0.0,
        "parâmetro de rede 'a' deve ser finito e positivo"
    );
    assert!(
        cell.b.is_finite() && cell.b > 0.0,
        "parâmetro de rede 'b' deve ser finito e positivo"
    );
    assert!(
        cell.c.is_finite() && cell.c > 0.0,
        "parâmetro de rede 'c' deve ser finito e positivo"
    );
    assert!(
        cell.nx > 0 && cell.ny > 0 && cell.nz > 0,
        "dimensões da grade (nx, ny, nz) devem ser positivas"
    );
}

fn miller_index(bin: usize, n: usize) -> isize {
    if bin <= n / 2 {
        bin as isize
    } else {
        bin as isize - n as isize
    }
}

fn build_idft_twiddles(n: usize) -> Vec<Complex> {
    let mut tw = Vec::with_capacity(n * n);
    let n_f = n as f64;
    for r in 0..n {
        let u = (r as f64 + 0.5) / n_f;
        for m in 0..n {
            let g = miller_index(m, n) as f64;
            tw.push(Complex::from_polar(1.0, TAU * g * u));
        }
    }
    tw
}

/// Calcula os fatores de estrutura `F(h, k, l)` no espaço recíproco com fator de forma gaussiano:
/// `F(G) = sum_j Z_j * exp(-i G . r_j) * exp(-0.5 * sigma^2 * |G|^2)`.
pub fn compute_structure_factors(sites: &[AtomSite], cell: &Cell, sigma: f64) -> StructureFactors {
    validate_cell(cell);
    assert!(
        sigma.is_finite() && sigma >= 0.0,
        "largura gaussiana sigma deve ser finita e não-negativa"
    );

    let gauss_x: Vec<f64> = (0..cell.nx)
        .map(|mh| {
            let gx = TAU * miller_index(mh, cell.nx) as f64 / cell.a;
            (-0.5 * sigma * sigma * gx * gx).exp()
        })
        .collect();
    let gauss_y: Vec<f64> = (0..cell.ny)
        .map(|mk| {
            let gy = TAU * miller_index(mk, cell.ny) as f64 / cell.b;
            (-0.5 * sigma * sigma * gy * gy).exp()
        })
        .collect();
    let gauss_z: Vec<f64> = (0..cell.nz)
        .map(|ml| {
            let gz = TAU * miller_index(ml, cell.nz) as f64 / cell.c;
            (-0.5 * sigma * sigma * gz * gz).exp()
        })
        .collect();

    let mut values = vec![Complex::zero(); cell.grid_len()];

    for site in sites {
        assert!(
            site.x.is_finite()
                && site.y.is_finite()
                && site.z.is_finite()
                && site.atomic_number.is_finite(),
            "sítio atômico deve conter coordenadas e número atômico finitos"
        );

        let phase_x: Vec<Complex> = (0..cell.nx)
            .map(|mh| {
                let h = miller_index(mh, cell.nx) as f64;
                Complex::from_polar(gauss_x[mh], -TAU * h * site.x / cell.a)
            })
            .collect();
        let phase_y: Vec<Complex> = (0..cell.ny)
            .map(|mk| {
                let k = miller_index(mk, cell.ny) as f64;
                Complex::from_polar(gauss_y[mk], -TAU * k * site.y / cell.b)
            })
            .collect();
        let phase_z: Vec<Complex> = (0..cell.nz)
            .map(|ml| {
                let l = miller_index(ml, cell.nz) as f64;
                Complex::from_polar(site.atomic_number * gauss_z[ml], -TAU * l * site.z / cell.c)
            })
            .collect();

        for (ml, &pz) in phase_z.iter().enumerate() {
            let z_offset = ml * cell.ny;
            for (mk, &py) in phase_y.iter().enumerate() {
                let zy = pz.mul(py);
                let row_offset = (z_offset + mk) * cell.nx;
                for (mh, &px) in phase_x.iter().enumerate() {
                    let idx = row_offset + mh;
                    values[idx] = values[idx].add(zy.mul(px));
                }
            }
        }
    }

    StructureFactors {
        nx: cell.nx,
        ny: cell.ny,
        nz: cell.nz,
        values,
    }
}

/// Reconstrói a densidade eletrônica `rho(r) = (1 / V) * sum_G F(G) * exp(i G . r)`
/// no espaço real via IDFT 3D separável a partir de `F(h, k, l)`.
pub fn reconstruct_density(factors: &StructureFactors, cell: &Cell) -> Vec<f64> {
    validate_cell(cell);
    assert_eq!(
        factors.nx, cell.nx,
        "dimensão nx dos fatores de estrutura diverge da célula"
    );
    assert_eq!(
        factors.ny, cell.ny,
        "dimensão ny dos fatores de estrutura diverge da célula"
    );
    assert_eq!(
        factors.nz, cell.nz,
        "dimensão nz dos fatores de estrutura diverge da célula"
    );
    assert_eq!(
        factors.values.len(),
        cell.nx * cell.ny * cell.nz,
        "tamanho do buffer de fatores de estrutura diverge de nx * ny * nz"
    );

    let nx = cell.nx;
    let ny = cell.ny;
    let nz = cell.nz;
    let total = nx * ny * nz;

    let tw_x = build_idft_twiddles(nx);
    let tw_y = build_idft_twiddles(ny);
    let tw_z = build_idft_twiddles(nz);

    // Passagem 1: IDFT 1D ao longo de x (h -> ix).
    let mut buf1 = vec![Complex::zero(); total];
    for ml in 0..nz {
        for mk in 0..ny {
            let row = (ml * ny + mk) * nx;
            for ix in 0..nx {
                let tw_row = &tw_x[ix * nx..(ix + 1) * nx];
                let mut acc = Complex::zero();
                for mh in 0..nx {
                    acc = acc.add(factors.values[row + mh].mul(tw_row[mh]));
                }
                buf1[row + ix] = acc;
            }
        }
    }

    // Passagem 2: IDFT 1D ao longo de y (k -> iy).
    let mut buf2 = vec![Complex::zero(); total];
    for ml in 0..nz {
        let plane = ml * ny * nx;
        for iy in 0..ny {
            let tw_row = &tw_y[iy * ny..(iy + 1) * ny];
            let dst_row = plane + iy * nx;
            for ix in 0..nx {
                let mut acc = Complex::zero();
                for mk in 0..ny {
                    acc = acc.add(buf1[plane + mk * nx + ix].mul(tw_row[mk]));
                }
                buf2[dst_row + ix] = acc;
            }
        }
    }

    // Passagem 3: IDFT 1D ao longo de z (l -> iz) e normalização por 1 / V.
    let inv_vol = 1.0 / cell.volume();
    let mut out = vec![0.0; total];
    for iz in 0..nz {
        let tw_row = &tw_z[iz * nz..(iz + 1) * nz];
        let dst_plane = iz * ny * nx;
        for iy in 0..ny {
            let row_in_plane = iy * nx;
            for ix in 0..nx {
                let mut acc = Complex::zero();
                for ml in 0..nz {
                    acc = acc.add(buf2[ml * ny * nx + row_in_plane + ix].mul(tw_row[ml]));
                }
                out[dst_plane + row_in_plane + ix] = acc.re * inv_vol;
            }
        }
    }

    out
}

/// Calcula a densidade eletrônica em grade `cell` dado o conjunto de sítios,
/// computando fatores de estrutura no espaço recíproco e reconstruindo via IDFT 3D.
pub fn compute_electron_density(sites: &[AtomSite], cell: &Cell) -> Vec<f64> {
    let factors = compute_structure_factors(sites, cell, cell.default_sigma());
    reconstruct_density(&factors, cell)
}

fn analyze_density_with_volume(
    density: &[f64],
    volume: f64,
    total_electrons_expected: f64,
) -> DensityResult {
    assert!(!density.is_empty());
    assert!(
        volume.is_finite() && volume > 0.0,
        "volume da célula deve ser finito e positivo"
    );
    let mut max_density = f64::NEG_INFINITY;
    let mut min_density = f64::INFINITY;
    let mut sum = 0.0;
    for &v in density {
        max_density = max_density.max(v);
        min_density = min_density.min(v);
        sum += v;
    }
    let avg = sum / density.len() as f64;
    let total_electrons = avg * volume;
    let tol = 1e-6 * total_electrons_expected.abs().max(1.0);
    DensityResult {
        grid_size: density.len(),
        total_electrons,
        max_density,
        min_density,
        avg_density: avg,
        finite: density.iter().all(|v| v.is_finite())
            && (total_electrons_expected <= 0.0 || max_density > 0.0)
            && (total_electrons - total_electrons_expected).abs() <= tol,
    }
}

/// Diante da grade e da célula unitária, produz um resumo estatístico e checa conservação de carga.
pub fn analyze_density_in_cell(
    density: &[f64],
    cell: &Cell,
    total_electrons_expected: f64,
) -> DensityResult {
    validate_cell(cell);
    assert_eq!(
        density.len(),
        cell.grid_len(),
        "tamanho da densidade diverge da grade da célula"
    );
    analyze_density_with_volume(density, cell.volume(), total_electrons_expected)
}

/// Diante da grade (assumindo célula de volume unitário `V = 1.0`), produz um resumo estatístico e checa consistência.
pub fn analyze_density(density: &[f64], total_electrons_expected: f64) -> DensityResult {
    analyze_density_with_volume(density, 1.0, total_electrons_expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_gaussian_center_peaks() {
        let cell = Cell {
            a: 1.0,
            b: 1.0,
            c: 1.0,
            nx: 32,
            ny: 32,
            nz: 32,
        };
        let sites = vec![AtomSite {
            x: 0.5,
            y: 0.5,
            z: 0.5,
            atomic_number: 8.0,
        }];
        let rho = compute_electron_density(&sites, &cell);
        let res = analyze_density(&rho, 8.0);
        assert!(
            res.finite,
            "densidade deve ser finita e consistente com Z=8"
        );
        assert!(
            res.max_density > res.avg_density * 4.0,
            "pico central deve dominar"
        );
    }

    #[test]
    fn more_atoms_more_charge() {
        let cell = Cell {
            a: 1.0,
            b: 1.0,
            c: 1.0,
            nx: 16,
            ny: 16,
            nz: 16,
        };
        let mono = compute_electron_density(
            &[AtomSite {
                x: 0.5,
                y: 0.5,
                z: 0.5,
                atomic_number: 8.0,
            }],
            &cell,
        );
        let di = compute_electron_density(
            &[
                AtomSite {
                    x: 0.25,
                    y: 0.5,
                    z: 0.5,
                    atomic_number: 8.0,
                },
                AtomSite {
                    x: 0.75,
                    y: 0.5,
                    z: 0.5,
                    atomic_number: 8.0,
                },
            ],
            &cell,
        );
        let sum_mono: f64 = mono.iter().sum();
        let sum_di: f64 = di.iter().sum();
        assert!(sum_di > sum_mono * 1.5, "dois sítios devem exceder um");
    }

    #[test]
    fn empty_grid_sanity() {
        let cell = Cell {
            a: 1.0,
            b: 1.0,
            c: 1.0,
            nx: 4,
            ny: 4,
            nz: 4,
        };
        let rho = compute_electron_density(&[], &cell);
        let sum: f64 = rho.iter().sum();
        assert!(sum.abs() < 1e-12);
    }

    #[test]
    fn charge_conservation_independent_of_grid_and_cell_size() {
        let configs = [
            (
                Cell {
                    a: 1.0,
                    b: 1.0,
                    c: 1.0,
                    nx: 8,
                    ny: 8,
                    nz: 8,
                },
                vec![AtomSite {
                    x: 0.5,
                    y: 0.5,
                    z: 0.5,
                    atomic_number: 8.0,
                }],
            ),
            (
                Cell {
                    a: 4.2,
                    b: 5.5,
                    c: 6.8,
                    nx: 12,
                    ny: 16,
                    nz: 10,
                },
                vec![
                    AtomSite {
                        x: 1.1,
                        y: 2.3,
                        z: 3.4,
                        atomic_number: 6.0,
                    },
                    AtomSite {
                        x: 3.0,
                        y: 4.1,
                        z: 1.2,
                        atomic_number: 8.0,
                    },
                ],
            ),
            (
                Cell {
                    a: 10.0,
                    b: 3.5,
                    c: 7.25,
                    nx: 17,
                    ny: 13,
                    nz: 11,
                },
                vec![
                    AtomSite {
                        x: 0.25,
                        y: 1.75,
                        z: 5.0,
                        atomic_number: 14.0,
                    },
                    AtomSite {
                        x: 7.5,
                        y: 0.5,
                        z: 2.25,
                        atomic_number: 14.0,
                    },
                ],
            ),
        ];

        for (cell, sites) in configs {
            let expected_charge: f64 = sites.iter().map(|s| s.atomic_number).sum();
            let rho = compute_electron_density(&sites, &cell);
            let integrated_charge: f64 = rho.iter().sum::<f64>() * cell.voxel_volume();
            assert!(
                (integrated_charge - expected_charge).abs() < 1e-10,
                "carga integrada {integrated_charge} diverge de {expected_charge} para célula {cell:?}"
            );
        }
    }

    #[test]
    fn charge_conservation_and_peak_location_across_resolutions() {
        let cases = [
            (1.0, 8usize),
            (1.0, 16usize),
            (1.0, 32usize),
            (5.0, 8usize),
            (5.0, 16usize),
            (5.0, 32usize),
        ];

        for (side, n) in cases {
            let cell = Cell {
                a: side,
                b: side,
                c: side,
                nx: n,
                ny: n,
                nz: n,
            };
            let site = AtomSite {
                x: 0.5 * side,
                y: 0.5 * side,
                z: 0.5 * side,
                atomic_number: 8.0,
            };
            let rho = compute_electron_density(&[site], &cell);
            let res = analyze_density_in_cell(&rho, &cell, 8.0);
            assert!(
                res.finite,
                "densidade deve conservar carga e ser finita para side={side}, n={n} (total_electrons={})",
                res.total_electrons
            );
            assert!(
                (res.total_electrons - 8.0).abs() < 1e-10,
                "conservação de carga violada para side={side}, n={n}: obtido {}, esperado 8.0",
                res.total_electrons
            );
            assert!(
                res.max_density > res.avg_density * 4.0,
                "pico deve dominar a densidade média para side={side}, n={n}"
            );

            // Verifica que o pico máximo está localizado no sítio atômico (dentro de 0.5 voxel).
            let (max_idx, _) = rho
                .iter()
                .enumerate()
                .max_by(|(_, a), (_, b)| a.total_cmp(b))
                .expect("grade não vazia");
            let ix = max_idx % cell.nx;
            let iy = (max_idx / cell.nx) % cell.ny;
            let iz = max_idx / (cell.nx * cell.ny);
            let rx = (ix as f64 + 0.5) * cell.a / cell.nx as f64;
            let ry = (iy as f64 + 0.5) * cell.b / cell.ny as f64;
            let rz = (iz as f64 + 0.5) * cell.c / cell.nz as f64;
            let half_voxel = 0.5 * side / n as f64 + 1e-12;
            assert!(
                (rx - site.x).abs() <= half_voxel
                    && (ry - site.y).abs() <= half_voxel
                    && (rz - site.z).abs() <= half_voxel,
                "pico em ({rx}, {ry}, {rz}) deslocado do sítio ({}, {}, {}) para side={side}, n={n}",
                site.x,
                site.y,
                site.z
            );
        }
    }

    #[test]
    fn analyze_density_rejects_broken_charge_conservation() {
        let cell = Cell {
            a: 5.0,
            b: 5.0,
            c: 5.0,
            nx: 16,
            ny: 16,
            nz: 16,
        };
        let site = AtomSite {
            x: 1.25,
            y: 3.75,
            z: 2.5,
            atomic_number: 8.0,
        };
        let rho = compute_electron_density(&[site], &cell);
        let scaled: Vec<f64> = rho.iter().map(|v| v * 2.0).collect();
        let res = analyze_density_in_cell(&scaled, &cell, 8.0);
        assert!(
            !res.finite,
            "densidade com carga total dobrada deve falhar na verificação de consistência"
        );
    }

    #[test]
    fn structure_factor_zero_equals_total_charge() {
        let cell = Cell {
            a: 5.43,
            b: 5.43,
            c: 5.43,
            nx: 9,
            ny: 9,
            nz: 9,
        };
        let sites = [
            AtomSite {
                x: 0.0,
                y: 0.0,
                z: 0.0,
                atomic_number: 14.0,
            },
            AtomSite {
                x: 1.3575,
                y: 1.3575,
                z: 1.3575,
                atomic_number: 14.0,
            },
        ];
        let sf = compute_structure_factors(&sites, &cell, 0.5);
        let f0 = sf.dc_component();
        assert!((f0.re - 28.0).abs() < 1e-12);
        assert!(f0.im.abs() < 1e-12);
    }

    #[test]
    fn structure_factor_hermitian_symmetry() {
        let cell = Cell {
            a: 3.0,
            b: 4.0,
            c: 5.0,
            nx: 7,
            ny: 9,
            nz: 11,
        };
        let sites = [
            AtomSite {
                x: 0.7,
                y: 1.9,
                z: 2.3,
                atomic_number: 6.0,
            },
            AtomSite {
                x: 2.1,
                y: 0.4,
                z: 4.2,
                atomic_number: 8.0,
            },
        ];
        let sf = compute_structure_factors(&sites, &cell, 0.4);
        for h in -3..=3 {
            for k in -4..=4 {
                for l in -5..=5 {
                    let f_pos = sf.get(h, k, l);
                    let f_neg = sf.get(-h, -k, -l);
                    let conj = f_pos.conj();
                    assert!(
                        (f_neg.re - conj.re).abs() < 1e-12 && (f_neg.im - conj.im).abs() < 1e-12,
                        "simetria hermitiana violada em ({h}, {k}, {l})"
                    );
                }
            }
        }
    }

    #[test]
    fn analyze_density_in_cell_arbitrary_volume() {
        let cell = Cell {
            a: 3.5,
            b: 4.2,
            c: 5.1,
            nx: 12,
            ny: 12,
            nz: 12,
        };
        let sites = [
            AtomSite {
                x: 1.0,
                y: 2.0,
                z: 2.5,
                atomic_number: 7.0,
            },
            AtomSite {
                x: 2.5,
                y: 1.1,
                z: 3.8,
                atomic_number: 8.0,
            },
        ];
        let rho = compute_electron_density(&sites, &cell);
        let res = analyze_density_in_cell(&rho, &cell, 15.0);
        assert!(res.finite);
        assert!((res.total_electrons - 15.0).abs() < 1e-10);
    }

    #[test]
    fn periodic_atom_wrap_invariance() {
        let cell = Cell {
            a: 4.0,
            b: 5.0,
            c: 6.0,
            nx: 10,
            ny: 10,
            nz: 10,
        };
        let base = compute_electron_density(
            &[AtomSite {
                x: 1.2,
                y: 2.3,
                z: 3.4,
                atomic_number: 8.0,
            }],
            &cell,
        );
        let shifted = compute_electron_density(
            &[AtomSite {
                x: 1.2 + cell.a,
                y: 2.3 - 2.0 * cell.b,
                z: 3.4 + 3.0 * cell.c,
                atomic_number: 8.0,
            }],
            &cell,
        );
        for (a, b) in base.iter().zip(shifted.iter()) {
            assert!((a - b).abs() < 1e-11, "periodicidade violada: {a} vs {b}");
        }
    }
}
