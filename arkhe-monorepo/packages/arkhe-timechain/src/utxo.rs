//! A Bitcoin-style UTXO ledger mapped onto field topology.
//!
//! Each unspent output is a **flux tube**: it carries an amount and a flux
//! `Φ` (a `ℕ` from the phase field). Spending a UTXO *is* the reconnection of
//! the tubes it references — the inputs merge and split into new tubes. The
//! transaction is only valid when **flux is conserved** across the reconnection
//! (matching helicity/magnetic flux conservation in the MHD layer).

use serde::{Deserialize, Serialize};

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
        let _ = (txid, out_index, amount, flux, height);
        unimplemented!("implemented in Commit 2")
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
        let _ = (inputs, outputs, height);
        unimplemented!("implemented in Commit 2")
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
