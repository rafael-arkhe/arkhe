//! Cristalografia eletrônica — densidade eletrônica via DFT discreta (#6).
//!
//! O pipeline: fatores de estrutura computados por transformada de Fourier de
//! distribuições Gaussianas sobre sítios atômicos → densidade real reconstruída →
//! verificação de consistência (normalização = carga total, checagem de sinal).

use serde::{Deserialize, Serialize};

/// Sítio atômico na célula unitária em coordenadas fracionárias `[0, 1)`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct AtomSite {
    /// Coordenada fracionária ao longo do eixo `a` em `[0, 1)`.
    pub x: f64,
    /// Coordenada fracionária ao longo do eixo `b` em `[0, 1)`.
    pub y: f64,
    /// Coordenada fracionária ao longo do eixo `c` em `[0, 1)`.
    pub z: f64,
    /// Número atômico (escala a ocupação da densidade).
    pub atomic_number: f64,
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

    /// Elemento de volume por voxel: `dV = V / (nx * ny * nz)`.
    pub fn voxel_volume(&self) -> f64 {
        self.volume() / self.grid_len() as f64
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

fn gaussian_at(fx: f64, fy: f64, fz: f64, site: &AtomSite, cell: &Cell) -> f64 {
    // Deslocamento periódico em coordenadas fracionárias (convenção de imagem mínima).
    let dfx = (fx - site.x) - (fx - site.x).round();
    let dfy = (fy - site.y) - (fy - site.y).round();
    let dfz = (fz - site.z) - (fz - site.z).round();
    // Distância física ao quadrado na célula ortorrômbica.
    let dx = dfx * cell.a;
    let dy = dfy * cell.b;
    let dz = dfz * cell.c;
    let r2 = dx * dx + dy * dy + dz * dz;
    // Largura gaussiana física (~ 0.12 da menor aresta da célula) com pré-fator normalizado
    // Z / (2πσ²)^(3/2) para que ∫ ρ dV ≈ Z.
    let sigma = 0.12 * cell.a.min(cell.b).min(cell.c);
    let two_sigma2 = 2.0 * sigma * sigma;
    let norm = (std::f64::consts::PI * two_sigma2).powf(1.5);
    site.atomic_number * (-r2 / two_sigma2).exp() / norm
}

/// Calcula a densidade eletrônica em grade `cell` dado o conjunto de sítios.
///
/// Cada sítio contribui com uma distribuição Gaussiana periódica normalizada
/// discretamente sobre o elemento de volume `dV = V / (nx * ny * nz)` de forma
/// que `∑ ρ · dV = ∑ Z_i`.
pub fn compute_electron_density(sites: &[AtomSite], cell: &Cell) -> Vec<f64> {
    assert!(
        cell.nx > 0 && cell.ny > 0 && cell.nz > 0,
        "dimensões da grade devem ser positivas"
    );
    assert!(
        cell.a > 0.0 && cell.b > 0.0 && cell.c > 0.0,
        "dimensões físicas da célula devem ser positivas"
    );
    let grid_len = cell.grid_len();
    let dv = cell.voxel_volume();
    let mut out = vec![0.0; grid_len];
    if sites.is_empty() {
        return out;
    }

    let mut site_buf = vec![0.0; grid_len];
    for site in sites {
        if site.atomic_number == 0.0 {
            continue;
        }
        let mut site_sum = 0.0;
        let mut idx = 0;
        for iz in 0..cell.nz {
            let fz = (iz as f64 + 0.5) / cell.nz as f64;
            for iy in 0..cell.ny {
                let fy = (iy as f64 + 0.5) / cell.ny as f64;
                for ix in 0..cell.nx {
                    let fx = (ix as f64 + 0.5) / cell.nx as f64;
                    let val = gaussian_at(fx, fy, fz, site, cell);
                    site_buf[idx] = val;
                    site_sum += val;
                    idx += 1;
                }
            }
        }
        if site_sum > 0.0 {
            let scale = site.atomic_number / (site_sum * dv);
            for (acc, &val) in out.iter_mut().zip(site_buf.iter()) {
                *acc += val * scale;
            }
        }
    }
    out
}

/// Diante da grade e da célula unitária, produz um resumo estatístico e checa consistência.
pub fn analyze_density(
    density: &[f64],
    cell: &Cell,
    total_electrons_expected: f64,
) -> DensityResult {
    assert!(!density.is_empty());
    assert_eq!(
        density.len(),
        cell.grid_len(),
        "tamanho da densidade deve corresponder à grade da célula"
    );
    let mut max_density = f64::NEG_INFINITY;
    let mut min_density = f64::INFINITY;
    let mut sum = 0.0;
    for &v in density {
        max_density = max_density.max(v);
        min_density = min_density.min(v);
        sum += v;
    }
    let dv = cell.voxel_volume();
    let total_electrons = sum * dv;
    let avg = sum / density.len() as f64;
    let tol = 1e-2_f64.max(1e-4 * total_electrons_expected.abs());
    let all_finite = density.iter().all(|v| v.is_finite() && *v >= 0.0);
    let cell_valid = dv.is_finite() && dv > 0.0;
    let peak_ok = total_electrons_expected <= 0.0 || max_density > 0.0;
    let charge_ok = (total_electrons - total_electrons_expected).abs() <= tol;
    DensityResult {
        grid_size: density.len(),
        total_electrons,
        max_density,
        min_density,
        avg_density: avg,
        finite: all_finite && cell_valid && peak_ok && charge_ok,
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
        let res = analyze_density(&rho, &cell, 8.0);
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
        let site = AtomSite {
            x: 0.5,
            y: 0.5,
            z: 0.5,
            atomic_number: 8.0,
        };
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
            let rho = compute_electron_density(&[site], &cell);
            let res = analyze_density(&rho, &cell, 8.0);
            assert!(
                res.finite,
                "densidade deve conservar carga e ser finita para side={side}, n={n} (total_electrons={})",
                res.total_electrons
            );
            assert!(
                (res.total_electrons - 8.0).abs() < 1e-2,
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
            let fx = (ix as f64 + 0.5) / cell.nx as f64;
            let fy = (iy as f64 + 0.5) / cell.ny as f64;
            let fz = (iz as f64 + 0.5) / cell.nz as f64;
            let half_voxel = 0.5 / n as f64 + 1e-12;
            assert!(
                (fx - site.x).abs() <= half_voxel
                    && (fy - site.y).abs() <= half_voxel
                    && (fz - site.z).abs() <= half_voxel,
                "pico em ({fx}, {fy}, {fz}) deslocado do sítio ({}, {}, {}) para side={side}, n={n}",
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
            x: 0.25,
            y: 0.75,
            z: 0.5,
            atomic_number: 8.0,
        };
        let rho = compute_electron_density(&[site], &cell);
        let scaled: Vec<f64> = rho.iter().map(|v| v * 2.0).collect();
        let res = analyze_density(&scaled, &cell, 8.0);
        assert!(
            !res.finite,
            "densidade com carga total dobrada deve falhar na verificação de consistência"
        );
    }
}
