//! A Bitcoin-style UTXO ledger mapped onto field topology.
//!
//! Each unspent output is a **flux tube**: it carries an amount and a flux
//! `Φ` (a `ℕ` from the phase field). Spending a UTXO *is* the reconnection of
//! the tubes it references — the inputs merge and split into new tubes. The
//! transaction is only valid when **flux is conserved** across the reconnection
//! (matching helicity/magnetic flux conservation in the MHD layer).

use std::cmp::Ordering;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

const TXID_DOMAIN_SEPARATOR: &[u8] = b"arkhe-timechain:utxo:txid:v1";

fn is_valid_amount_and_flux(amount: f64, flux: f64) -> bool {
    amount.is_finite() && amount > 0.0 && flux.is_finite() && flux >= 0.0
}

fn within_tolerance(diff: f64, eff_tol: f64) -> bool {
    matches!(
        diff.partial_cmp(&eff_tol),
        Some(Ordering::Less | Ordering::Equal)
    )
}

fn canonical_f64_bits(value: f64) -> u64 {
    if value == 0.0 {
        0.0_f64.to_bits()
    } else {
        value.to_bits()
    }
}

/// Failure modes of a flux-tube spend or mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UtxoError {
    /// An input index does not exist.
    UnknownInput,
    /// An input was already spent (double-spend via reconnection).
    AlreadySpent,
    /// An input index appeared more than once in the same transaction.
    DuplicateInput,
    /// No inputs were provided for a spend.
    EmptyInputs,
    /// An amount or flux value is non-finite, negative, or (for amount) non-positive.
    InvalidAmountOrFlux,
    /// Tolerance is non-finite or negative.
    InvalidTolerance,
    /// Sum of input flux differs from the sum of output flux.
    FluxMismatch,
}

impl std::fmt::Display for UtxoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// A single unspent flux tube.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Utxo {
    /// Transaction id of the producing spend.
    pub txid: [u8; 32],
    /// Output position within that transaction.
    pub out_index: u32,
    /// Block height it was created.
    pub height: u64,
    /// The ledger amount.
    pub amount: f64,
    /// The topological flux Φ carried by the tube.
    pub flux: f64,
    /// Whether the tube has been reconnected (spent).
    pub spent: bool,
}

/// The canonical flux-tube UTXO ledger.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FluxLedger {
    /// All known outputs, oldest first.
    pub utxos: Vec<Utxo>,
}

impl FluxLedger {
    /// Create it empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently-unspent outputs.
    pub fn unspent_count(&self) -> usize {
        self.utxos.iter().filter(|u| !u.spent).count()
    }

    /// Create a brand-new output (e.g. a genesis/coinbase flux tube) with fail-closed validation.
    pub fn try_mint(
        &mut self,
        txid: [u8; 32],
        out_index: u32,
        amount: f64,
        flux: f64,
        height: u64,
    ) -> Result<(), UtxoError> {
        if !is_valid_amount_and_flux(amount, flux) {
            return Err(UtxoError::InvalidAmountOrFlux);
        }
        self.utxos.push(Utxo {
            txid,
            out_index,
            height,
            amount,
            flux,
            spent: false,
        });
        Ok(())
    }

    /// Create a brand-new output (e.g. a genesis/coinbase flux tube).
    ///
    /// # Panics
    /// Panics if `amount` is not finite and strictly positive, or if `flux` is
    /// not finite and non-negative. Prefer [`Self::try_mint`] for fallible
    /// validation.
    pub fn mint(&mut self, txid: [u8; 32], out_index: u32, amount: f64, flux: f64, height: u64) {
        assert!(
            self.try_mint(txid, out_index, amount, flux, height).is_ok(),
            "FluxLedger::mint requires finite amount > 0.0 and finite flux >= 0.0"
        );
    }

    /// Spend a set of input tubes into new outputs, verifying flux conservation.
    ///
    /// `inputs` are indices into [`Self::utxos`]. `outputs` is `(amount, flux)`
    /// per new tube. The sum of *input flux* must agree with the sum of *output
    /// flux* within `tolerance` — the reconnection conserves `Φ`.
    ///
    /// Returns the new transaction id (`txid`).
    pub fn spend(
        &mut self,
        inputs: &[usize],
        outputs: &[(f64, f64)],
        height: u64,
        tolerance: f64,
    ) -> Result<[u8; 32], UtxoError> {
        if inputs.is_empty() {
            return Err(UtxoError::EmptyInputs);
        }
        if !tolerance.is_finite() || tolerance < 0.0 {
            return Err(UtxoError::InvalidTolerance);
        }

        let mut seen_inputs = BTreeSet::new();
        let mut in_flux = 0.0_f64;
        let mut in_total = 0.0_f64;
        for &idx in inputs {
            if !seen_inputs.insert(idx) {
                return Err(UtxoError::DuplicateInput);
            }
            let u = self.utxos.get(idx).ok_or(UtxoError::UnknownInput)?;
            if u.spent {
                return Err(UtxoError::AlreadySpent);
            }
            if !is_valid_amount_and_flux(u.amount, u.flux) {
                return Err(UtxoError::InvalidAmountOrFlux);
            }
            in_flux += u.flux;
            in_total += u.amount;
        }

        if outputs.is_empty() {
            return Err(UtxoError::FluxMismatch);
        }
        if u32::try_from(outputs.len()).is_err() {
            return Err(UtxoError::InvalidAmountOrFlux);
        }

        let mut out_flux = 0.0_f64;
        let mut out_total = 0.0_f64;
        for &(amount, flux) in outputs {
            if !is_valid_amount_and_flux(amount, flux) {
                return Err(UtxoError::InvalidAmountOrFlux);
            }
            out_flux += flux;
            out_total += amount;
        }

        if !in_flux.is_finite()
            || !in_total.is_finite()
            || !out_flux.is_finite()
            || !out_total.is_finite()
        {
            return Err(UtxoError::InvalidAmountOrFlux);
        }

        let eff_tol = tolerance.max(1e-12);
        let flux_diff = (in_flux - out_flux).abs();
        let amount_diff = (in_total - out_total).abs();
        if !within_tolerance(flux_diff, eff_tol) || !within_tolerance(amount_diff, eff_tol) {
            return Err(UtxoError::FluxMismatch);
        }

        // Deterministic fixed-width preimage with explicit domain separation.
        let mut preimage = Vec::with_capacity(
            TXID_DOMAIN_SEPARATOR.len() + 40 + inputs.len() * 36 + outputs.len() * 16,
        );
        preimage.extend_from_slice(TXID_DOMAIN_SEPARATOR);
        preimage.extend_from_slice(&height.to_le_bytes());
        preimage.extend_from_slice(&canonical_f64_bits(in_flux).to_le_bytes());
        preimage.extend_from_slice(&canonical_f64_bits(in_total).to_le_bytes());
        preimage.extend_from_slice(&(inputs.len() as u64).to_le_bytes());
        for &idx in inputs {
            let u = &self.utxos[idx];
            preimage.extend_from_slice(&u.txid);
            preimage.extend_from_slice(&u.out_index.to_le_bytes());
        }
        preimage.extend_from_slice(&(outputs.len() as u64).to_le_bytes());
        for &(amount, flux) in outputs {
            preimage.extend_from_slice(&canonical_f64_bits(amount).to_le_bytes());
            preimage.extend_from_slice(&canonical_f64_bits(flux).to_le_bytes());
        }
        let txid = crypto_hash(&preimage);

        // Mark inputs spent.
        for &idx in inputs {
            self.utxos[idx].spent = true;
        }
        // Create outputs.
        for (i, &(amount, flux)) in outputs.iter().enumerate() {
            self.utxos.push(Utxo {
                txid,
                out_index: i as u32,
                height,
                amount,
                flux,
                spent: false,
            });
        }
        Ok(txid)
    }
}

fn crypto_hash(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spend_reconnects_conserving_flux() {
        let mut ledger = FluxLedger::new();
        let coinbase = [1u8; 32];
        ledger.mint(coinbase, 0, 100.0, 0.33, 0);
        ledger.mint(coinbase, 1, 50.0, 0.15, 0);

        let txid = ledger
            .spend(&[0, 1], &[(90.0, 0.30), (60.0, 0.18)], 2, 1e-9)
            .unwrap();
        assert_eq!(txid.len(), 32);
        // Two inputs (idx 0,1) spent; two new outputs added.
        assert!(ledger.utxos[0].spent && ledger.utxos[1].spent);
        assert_eq!(ledger.unspent_count(), 2);
    }

    #[test]
    fn double_spend_rejected() {
        let mut ledger = FluxLedger::new();
        ledger.mint([2u8; 32], 0, 10.0, 0.1, 0);
        ledger.spend(&[0], &[(10.0, 0.1)], 1, 1e-9).unwrap();
        let err = ledger.spend(&[0], &[(10.0, 0.1)], 2, 1e-9);
        assert!(matches!(err, Err(UtxoError::AlreadySpent)));
    }

    #[test]
    fn flux_mismatch_rejected() {
        let mut ledger = FluxLedger::new();
        ledger.mint([3u8; 32], 0, 10.0, 0.1, 0);
        let err = ledger.spend(&[0], &[(10.0, 0.4)], 1, 1e-9);
        // 0.1 in -> 0.4 out => mismatch.
        assert!(matches!(err, Err(UtxoError::FluxMismatch)));
    }
}
