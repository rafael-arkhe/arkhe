//! Cristalografia eletrônica — densidade eletrônica via DFT discreta (#6).
//!
//! O pipeline: fatores de estrutura computados por transformada de Fourier de
//! distribuições Gaussianas sobre sítios atômicos → densidade real reconstruída →
//! verificação de consistência (normalização = carga total, checkedno sinal).

use serde::{Deserialize, Serialize};

/// Sítio atômico na célula unitária.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct AtomSite {
    pub x: f64,
    pub y: f64,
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

/// Grade da célula unitária.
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
    /// Volume da célula unitária `V = a * b * c`.
    pub fn volume(&self) -> f64 {
        self.a * self.b * self.c
    }

    /// Volume de cada voxel da grade `dV = V / (nx * ny * nz)`.
    pub fn voxel_volume(&self) -> f64 {
        self.volume() / (self.nx * self.ny * self.nz) as f64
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

fn gaussian_at(x: f64, y: f64, z: f64, site: &AtomSite, cell: &Cell) -> f64 {
    let dx = (x - site.x) / cell.a;
    let dy = (y - site.y) / cell.b;
    let dz = (z - site.z) / cell.c;
    // Corte mínimo de imagem (periodicidade) para célula.
    let dx = dx - dx.round();
    let dy = dy - dy.round();
    let dz = dz - dz.round();
    let r2 = dx * dx + dy * dy + dz * dz;
    // largura gaussiana ~ 0.12 da célula; amplitude proporcional a Z.
    site.atomic_number * (-r2 / (2.0 * 0.12 * 0.12)).exp()
}

/// Calcula a densidade eletrônica em grade `cell` dado o conjunto de sítios.
pub fn compute_electron_density(sites: &[AtomSite], cell: &Cell) -> Vec<f64> {
    let mut out = Vec::with_capacity(cell.nx * cell.ny * cell.nz);
    for iz in 0..cell.nz {
        for iy in 0..cell.ny {
            for ix in 0..cell.nx {
                let gx = (ix as f64 + 0.5) / cell.nx as f64;
                let gy = (iy as f64 + 0.5) / cell.ny as f64;
                let gz = (iz as f64 + 0.5) / cell.nz as f64;
                let mut rho = 0.0;
                for s in sites {
                    rho += gaussian_at(gx, gy, gz, s, cell);
                }
                out.push(rho);
            }
        }
    }
    out
}

/// Calcula os fatores de estrutura `F(h, k, l)` no espaço recíproco com fator de forma gaussiano.
pub fn compute_structure_factors(
    _sites: &[AtomSite],
    _cell: &Cell,
    _sigma: f64,
) -> StructureFactors {
    todo!("implementar cálculo de fatores de estrutura no espaço recíproco")
}

/// Reconstrói a densidade eletrônica `rho(r)` no espaço real via IDFT 3D a partir de `F(h, k, l)`.
pub fn reconstruct_density(_factors: &StructureFactors, _cell: &Cell) -> Vec<f64> {
    todo!("implementar reconstrução por IDFT 3D")
}

/// Diante da grade e da célula unitária, produz um resumo estatístico e checa conservação de carga.
pub fn analyze_density_in_cell(
    _density: &[f64],
    _cell: &Cell,
    _total_electrons_expected: f64,
) -> DensityResult {
    todo!("implementar análise de densidade integrada no volume da célula")
}

/// Diante da grade, produz um resumo estatístico e checa consistência.
pub fn analyze_density(density: &[f64], total_electrons_expected: f64) -> DensityResult {
    assert!(!density.is_empty());
    let mut max_density = f64::NEG_INFINITY;
    let mut min_density = f64::INFINITY;
    let mut sum = 0.0;
    for &v in density {
        max_density = max_density.max(v);
        min_density = min_density.min(v);
        sum += v;
    }
    let avg = sum / density.len() as f64;
    DensityResult {
        grid_size: density.len(),
        total_electrons: sum,
        max_density,
        min_density,
        avg_density: avg,
        finite: density.iter().all(|v| v.is_finite())
            && max_density > 0.0
            && (max_density - total_electrons_expected).abs() < total_electrons_expected.max(1.0),
    }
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
}
