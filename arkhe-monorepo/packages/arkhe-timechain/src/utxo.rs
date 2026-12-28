//! A Bitcoin-style UTXO ledger mapped onto field topology.
//!
//! Each unspent output is a **flux tube**: it carries an amount and a flux
//! `Φ` (a `ℕ` from the phase field). Spending a UTXO *is* the reconnection of
//! the tubes it references — the inputs merge and split into new tubes. The
//! transaction is only valid when **flux is conserved** across the reconnection
//! (matching helicity/magnetic flux conservation in the MHD layer).

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const TXID_DOMAIN_SEPARATOR: &[u8] = b"arkhe-timechain:utxo-tx:v1";

/// Failure modes of a flux-tube mint or spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UtxoError {
    /// An input index does not exist.
    UnknownInput,
    /// An input was already spent (double-spend via reconnection).
    AlreadySpent,
    /// The same input index appeared more than once in a single spend.
    DuplicateInput,
    /// A spend was attempted without any input tubes.
    EmptyInputs,
    /// An output list was empty or carried a zero amount/flux tube.
    ZeroOutput,
    /// Integer addition overflowed `u128` bounds.
    ArithmeticOverflow,
    /// Sum of input amount or flux differs from the sum of output amount or flux.
    ConservationMismatch,
}

impl std::fmt::Display for UtxoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for UtxoError {}

/// Ledger amount in fixed-point atomic integer units.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct AmountUnits(pub u128);

impl AmountUnits {
    /// Zero atomic units.
    pub const ZERO: Self = Self(0);

    /// Return the underlying integer value.
    pub const fn get(self) -> u128 {
        self.0
    }

    /// Whether the amount is zero.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Checked addition returning `None` on `u128` overflow.
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }

    /// Canonical little-endian byte encoding for transaction preimages.
    pub const fn to_le_bytes(self) -> [u8; 16] {
        self.0.to_le_bytes()
    }
}

/// Topological flux `Φ` in fixed-point micro-flux integer units.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct FluxUnits(pub u128);

impl FluxUnits {
    /// Zero micro-flux units.
    pub const ZERO: Self = Self(0);

    /// Return the underlying integer value.
    pub const fn get(self) -> u128 {
        self.0
    }

    /// Whether the flux is zero.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Checked addition returning `None` on `u128` overflow.
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }

    /// Canonical little-endian byte encoding for transaction preimages.
    pub const fn to_le_bytes(self) -> [u8; 16] {
        self.0.to_le_bytes()
    }
}

/// A single unspent flux tube.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utxo {
    /// Transaction id of the producing spend.
    pub txid: [u8; 32],
    /// Output position within that transaction.
    pub out_index: u32,
    /// Block height it was created.
    pub height: u64,
    /// The ledger amount in fixed-point atomic units.
    pub amount: AmountUnits,
    /// The topological flux Φ carried by the tube in fixed-point micro-flux units.
    pub flux: FluxUnits,
    /// Whether the tube has been reconnected (spent).
    pub spent: bool,
}

impl Utxo {
    fn is_spendable(&self) -> bool {
        !self.spent
    }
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

    /// Create a brand-new output (e.g. a genesis/coinbase flux tube).
    pub fn mint(
        &mut self,
        txid: [u8; 32],
        out_index: u32,
        amount: AmountUnits,
        flux: FluxUnits,
        height: u64,
    ) -> Result<(), UtxoError> {
        if amount.is_zero() || flux.is_zero() {
            return Err(UtxoError::ZeroOutput);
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

    /// Spend a set of input tubes into new outputs, verifying exact amount and
    /// flux conservation with checked integer arithmetic.
    ///
    /// `inputs` are unique indices into [`Self::utxos`]. `outputs` is
    /// `(amount, flux)` per new tube. The exact sums of input amount and input
    /// flux must match the exact sums of output amount and output flux.
    ///
    /// Returns the new transaction id (`txid`).
    pub fn spend(
        &mut self,
        inputs: &[usize],
        outputs: &[(AmountUnits, FluxUnits)],
        height: u64,
    ) -> Result<[u8; 32], UtxoError> {
        if inputs.is_empty() {
            return Err(UtxoError::EmptyInputs);
        }
        if outputs.is_empty() {
            return Err(UtxoError::ZeroOutput);
        }
        u32::try_from(outputs.len()).map_err(|_| UtxoError::ArithmeticOverflow)?;

        let mut seen_inputs = HashSet::with_capacity(inputs.len());
        let mut in_total = AmountUnits::ZERO;
        let mut in_flux = FluxUnits::ZERO;
        for &idx in inputs {
            if !seen_inputs.insert(idx) {
                return Err(UtxoError::DuplicateInput);
            }
            let u = self.utxos.get(idx).ok_or(UtxoError::UnknownInput)?;
            if !u.is_spendable() {
                return Err(UtxoError::AlreadySpent);
            }
            if u.amount.is_zero() || u.flux.is_zero() {
                return Err(UtxoError::ZeroOutput);
            }
            in_total = in_total
                .checked_add(u.amount)
                .ok_or(UtxoError::ArithmeticOverflow)?;
            in_flux = in_flux
                .checked_add(u.flux)
                .ok_or(UtxoError::ArithmeticOverflow)?;
        }

        let mut out_total = AmountUnits::ZERO;
        let mut out_flux = FluxUnits::ZERO;
        for &(amount, flux) in outputs {
            if amount.is_zero() || flux.is_zero() {
                return Err(UtxoError::ZeroOutput);
            }
            out_total = out_total
                .checked_add(amount)
                .ok_or(UtxoError::ArithmeticOverflow)?;
            out_flux = out_flux
                .checked_add(flux)
                .ok_or(UtxoError::ArithmeticOverflow)?;
        }

        if in_total != out_total || in_flux != out_flux {
            return Err(UtxoError::ConservationMismatch);
        }

        // Build a complete, domain-separated canonical preimage without truncating
        // `out_index` or `height`.
        let mut preimage = Vec::with_capacity(
            TXID_DOMAIN_SEPARATOR.len() + 56 + inputs.len() * 36 + outputs.len() * 32,
        );
        preimage.extend_from_slice(TXID_DOMAIN_SEPARATOR);
        preimage.extend_from_slice(&height.to_le_bytes());
        preimage.extend_from_slice(&in_total.to_le_bytes());
        preimage.extend_from_slice(&in_flux.to_le_bytes());
        preimage.extend_from_slice(&(inputs.len() as u64).to_le_bytes());
        for &idx in inputs {
            let u = &self.utxos[idx];
            preimage.extend_from_slice(&u.txid);
            preimage.extend_from_slice(&u.out_index.to_le_bytes());
        }
        preimage.extend_from_slice(&(outputs.len() as u64).to_le_bytes());
        for &(amount, flux) in outputs {
            preimage.extend_from_slice(&amount.to_le_bytes());
            preimage.extend_from_slice(&flux.to_le_bytes());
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
        ledger
            .mint(coinbase, 0, AmountUnits(100_000_000), FluxUnits(330_000), 0)
            .unwrap();
        ledger
            .mint(coinbase, 1, AmountUnits(50_000_000), FluxUnits(150_000), 0)
            .unwrap();

        let txid = ledger
            .spend(
                &[0, 1],
                &[
                    (AmountUnits(90_000_000), FluxUnits(300_000)),
                    (AmountUnits(60_000_000), FluxUnits(180_000)),
                ],
                2,
            )
            .unwrap();
        assert_eq!(txid.len(), 32);
        // Two inputs (idx 0,1) spent; two new outputs added.
        assert!(ledger.utxos[0].spent && ledger.utxos[1].spent);
        assert_eq!(ledger.unspent_count(), 2);
    }

    #[test]
    fn double_spend_rejected() {
        let mut ledger = FluxLedger::new();
        ledger
            .mint([2u8; 32], 0, AmountUnits(10_000_000), FluxUnits(100_000), 0)
            .unwrap();
        ledger
            .spend(&[0], &[(AmountUnits(10_000_000), FluxUnits(100_000))], 1)
            .unwrap();
        let err = ledger.spend(&[0], &[(AmountUnits(10_000_000), FluxUnits(100_000))], 2);
        assert_eq!(err, Err(UtxoError::AlreadySpent));
    }

    #[test]
    fn conservation_mismatch_rejected() {
        let mut ledger = FluxLedger::new();
        ledger
            .mint([3u8; 32], 0, AmountUnits(10_000_000), FluxUnits(100_000), 0)
            .unwrap();
        // 100_000 in -> 100_001 out => exact mismatch (no tolerance).
        let err = ledger.spend(&[0], &[(AmountUnits(10_000_000), FluxUnits(100_001))], 1);
        assert_eq!(err, Err(UtxoError::ConservationMismatch));
        // Amount off by 1 atomic unit => exact mismatch.
        let err = ledger.spend(&[0], &[(AmountUnits(10_000_001), FluxUnits(100_000))], 1);
        assert_eq!(err, Err(UtxoError::ConservationMismatch));
    }

    #[test]
    fn duplicate_input_rejected_atomically() {
        let mut ledger = FluxLedger::new();
        ledger
            .mint([4u8; 32], 0, AmountUnits(100), FluxUnits(10), 0)
            .unwrap();
        let err = ledger.spend(&[0, 0], &[(AmountUnits(200), FluxUnits(20))], 1);
        assert_eq!(err, Err(UtxoError::DuplicateInput));
        assert!(!ledger.utxos[0].spent);
        assert_eq!(ledger.unspent_count(), 1);
    }

    #[test]
    fn empty_inputs_and_zero_outputs_rejected() {
        let mut ledger = FluxLedger::new();
        assert_eq!(
            ledger.mint([5u8; 32], 0, AmountUnits::ZERO, FluxUnits(1), 0),
            Err(UtxoError::ZeroOutput)
        );
        assert_eq!(
            ledger.mint([5u8; 32], 0, AmountUnits(1), FluxUnits::ZERO, 0),
            Err(UtxoError::ZeroOutput)
        );
        ledger
            .mint([5u8; 32], 0, AmountUnits(100), FluxUnits(10), 0)
            .unwrap();

        assert_eq!(
            ledger.spend(&[], &[(AmountUnits(100), FluxUnits(10))], 1),
            Err(UtxoError::EmptyInputs)
        );
        assert_eq!(ledger.spend(&[0], &[], 1), Err(UtxoError::ZeroOutput));
        assert_eq!(
            ledger.spend(
                &[0],
                &[
                    (AmountUnits(100), FluxUnits(10)),
                    (AmountUnits::ZERO, FluxUnits(1)),
                ],
                1,
            ),
            Err(UtxoError::ZeroOutput)
        );
        assert_eq!(
            ledger.spend(
                &[0],
                &[
                    (AmountUnits(100), FluxUnits(10)),
                    (AmountUnits(1), FluxUnits::ZERO),
                ],
                1,
            ),
            Err(UtxoError::ZeroOutput)
        );
        assert!(!ledger.utxos[0].spent);
    }

    #[test]
    fn checked_add_overflow_rejected_for_inputs_and_outputs() {
        let mut ledger = FluxLedger::new();
        ledger
            .mint([6u8; 32], 0, AmountUnits(u128::MAX), FluxUnits(10), 0)
            .unwrap();
        ledger
            .mint([6u8; 32], 1, AmountUnits(1), FluxUnits(10), 0)
            .unwrap();
        assert_eq!(
            ledger.spend(&[0, 1], &[(AmountUnits(u128::MAX), FluxUnits(20))], 1),
            Err(UtxoError::ArithmeticOverflow)
        );
        assert_eq!(
            ledger.spend(
                &[0],
                &[
                    (AmountUnits(u128::MAX), FluxUnits(5)),
                    (AmountUnits(1), FluxUnits(5)),
                ],
                1,
            ),
            Err(UtxoError::ArithmeticOverflow)
        );
        assert_eq!(ledger.unspent_count(), 2);
    }

    #[test]
    fn txid_preimage_uses_full_height_and_out_index() {
        let mut a = FluxLedger::new();
        a.mint([8u8; 32], 0, AmountUnits(50), FluxUnits(5), 0)
            .unwrap();
        let tx_h1 = a
            .spend(&[0], &[(AmountUnits(50), FluxUnits(5))], 1)
            .unwrap();

        let mut b = FluxLedger::new();
        b.mint([8u8; 32], 0, AmountUnits(50), FluxUnits(5), 0)
            .unwrap();
        // 1 and 257 have the same low byte (`as u8 == 1`), so full-width encoding
        // must yield distinct txids.
        let tx_h257 = b
            .spend(&[0], &[(AmountUnits(50), FluxUnits(5))], 257)
            .unwrap();
        assert_ne!(tx_h1, tx_h257);

        let mut c = FluxLedger::new();
        c.mint([8u8; 32], 256, AmountUnits(50), FluxUnits(5), 0)
            .unwrap();
        // out_index 0 and 256 share the same low byte (`as u8 == 0`).
        let tx_out256 = c
            .spend(&[0], &[(AmountUnits(50), FluxUnits(5))], 1)
            .unwrap();
        assert_ne!(tx_h1, tx_out256);
    }
}
