//! End-to-end Timechain integration tests: simulate + finality + UTXO + UDP.

use arkhe_timechain::block::TimeBlock;
use arkhe_timechain::encode_echo;
use arkhe_timechain::retro::EchoSignal;
use arkhe_timechain::utxo::{FluxLedger, UtxoError};
use arkhe_timechain::{consensus, simulate_network, BlockHash};

#[test]
fn full_network_simulates_and_echoes() {
    let (overlay, _coherent) = simulate_network(6, 7);
    assert_eq!(overlay.peers.len(), 6, "six nodes register");
    assert_eq!(overlay.echos().len(), 6, "each node shares one echo");
}

#[test]
fn loop_closure_finality_in_network() {
    let candidate = TimeBlock::new(
        3,
        BlockHash([0u8; 32]),
        1,
        1.0,
        1.4,
        0.3,
        1.0,
        vec![0.1, 0.04],
    );
    // All 5 echoed nodes agree with the candidate's phase -> majority final.
    let echoes: Vec<EchoSignal> = (0..5)
        .map(|i| EchoSignal::new(i, 3, 3, 0.0, 4.0, 0.31, 0.4, 0.5, vec![]))
        .collect();
    let res = consensus::loop_closure(&candidate, &echoes, 0.5, 0.6);
    assert!(
        res.block_final,
        "5/5 constructive majority finalises: {res:?}"
    );
    assert_eq!(res.total_echoes, 5);
}

#[test]
fn utxo_ledger_reconnects_flux() {
    let mut ledger = FluxLedger::new();
    ledger.mint([9u8; 32], 0, 200.0, 0.40, 10);
    let txid = ledger
        .spend(&[0], &[(120.0, 0.25), (80.0, 0.15)], 11, 1e-9)
        .unwrap();
    assert_eq!(txid.len(), 32);
    assert_eq!(ledger.unspent_count(), 2);
}

#[test]
fn utxo_rejects_intra_tx_duplicate_input() {
    let mut ledger = FluxLedger::new();
    ledger.try_mint([11u8; 32], 0, 100.0, 0.25, 1).unwrap();

    // Intra-transaction double-spend using the same UTXO index twice must fail closed.
    let err = ledger.spend(&[0, 0], &[(200.0, 0.50)], 2, 1e-9);
    assert_eq!(err, Err(UtxoError::DuplicateInput));
    assert!(!ledger.utxos[0].spent);
    assert_eq!(ledger.unspent_count(), 1);
    assert_eq!(ledger.utxos.len(), 1);

    // Empty inputs must also be rejected fail-closed.
    let empty_err = ledger.spend(&[], &[(100.0, 0.25)], 2, 1e-9);
    assert_eq!(empty_err, Err(UtxoError::EmptyInputs));
    assert_eq!(ledger.unspent_count(), 1);
}

#[test]
fn utxo_rejects_nan_and_negative_outputs_or_tolerance() {
    let mut ledger = FluxLedger::new();

    // try_mint must reject NaN, Infinity, zero/negative amount, and negative flux.
    assert_eq!(
        ledger.try_mint([12u8; 32], 0, f64::NAN, 0.1, 1),
        Err(UtxoError::InvalidAmountOrFlux)
    );
    assert_eq!(
        ledger.try_mint([12u8; 32], 0, f64::INFINITY, 0.1, 1),
        Err(UtxoError::InvalidAmountOrFlux)
    );
    assert_eq!(
        ledger.try_mint([12u8; 32], 0, 0.0, 0.1, 1),
        Err(UtxoError::InvalidAmountOrFlux)
    );
    assert_eq!(
        ledger.try_mint([12u8; 32], 0, -5.0, 0.1, 1),
        Err(UtxoError::InvalidAmountOrFlux)
    );
    assert_eq!(
        ledger.try_mint([12u8; 32], 0, 10.0, f64::NAN, 1),
        Err(UtxoError::InvalidAmountOrFlux)
    );
    assert_eq!(
        ledger.try_mint([12u8; 32], 0, 10.0, -0.01, 1),
        Err(UtxoError::InvalidAmountOrFlux)
    );
    assert_eq!(ledger.unspent_count(), 0);

    // Mint a valid UTXO and verify spend rejects NaN/Inf/negative outputs and tolerances.
    ledger.try_mint([12u8; 32], 0, 100.0, 0.25, 1).unwrap();

    for bad_outputs in [
        vec![(f64::NAN, 0.25)],
        vec![(100.0, f64::NAN)],
        vec![(f64::INFINITY, 0.25)],
        vec![(100.0, f64::INFINITY)],
        vec![(0.0, 0.25)],
        vec![(110.0, 0.25), (-10.0, 0.0)],
        vec![(50.0, 0.30), (50.0, -0.05)],
    ] {
        assert_eq!(
            ledger.spend(&[0], &bad_outputs, 2, 1e-9),
            Err(UtxoError::InvalidAmountOrFlux),
            "expected InvalidAmountOrFlux for outputs {bad_outputs:?}"
        );
    }

    for bad_tolerance in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1e-9] {
        assert_eq!(
            ledger.spend(&[0], &[(100.0, 0.25)], 2, bad_tolerance),
            Err(UtxoError::InvalidTolerance),
            "expected InvalidTolerance for tolerance {bad_tolerance:?}"
        );
    }

    assert!(!ledger.utxos[0].spent);
    assert_eq!(ledger.unspent_count(), 1);
}

#[test]
fn utxo_txid_distinguishes_high_height_and_outputs() {
    let base_txid = [13u8; 32];

    // Heights differing by 256 (same low byte) must yield distinct txids.
    let mut ledger_h1 = FluxLedger::new();
    ledger_h1.try_mint(base_txid, 1, 100.0, 0.25, 0).unwrap();
    let txid_h1 = ledger_h1.spend(&[0], &[(100.0, 0.25)], 1, 1e-9).unwrap();

    let mut ledger_h257 = FluxLedger::new();
    ledger_h257.try_mint(base_txid, 1, 100.0, 0.25, 0).unwrap();
    let txid_h257 = ledger_h257
        .spend(&[0], &[(100.0, 0.25)], 257, 1e-9)
        .unwrap();
    assert_ne!(txid_h1, txid_h257);

    // Input out_index values differing by 256 (same low byte) must yield distinct txids.
    let mut ledger_out257 = FluxLedger::new();
    ledger_out257
        .try_mint(base_txid, 257, 100.0, 0.25, 0)
        .unwrap();
    let txid_out257 = ledger_out257
        .spend(&[0], &[(100.0, 0.25)], 1, 1e-9)
        .unwrap();
    assert_ne!(txid_h1, txid_out257);

    // Distinct output splits conserving the same totals at the same height must yield distinct txids.
    let mut ledger_split_a = FluxLedger::new();
    ledger_split_a
        .try_mint(base_txid, 1, 100.0, 0.25, 0)
        .unwrap();
    let txid_split_a = ledger_split_a
        .spend(&[0], &[(60.0, 0.15), (40.0, 0.10)], 5, 1e-9)
        .unwrap();

    let mut ledger_split_b = FluxLedger::new();
    ledger_split_b
        .try_mint(base_txid, 1, 100.0, 0.25, 0)
        .unwrap();
    let txid_split_b = ledger_split_b
        .spend(&[0], &[(50.0, 0.125), (50.0, 0.125)], 5, 1e-9)
        .unwrap();
    assert_ne!(txid_split_a, txid_split_b);
}

#[tokio::test]
async fn udp_echo_roundtrip_loopback() {
    use arkhe_mhd::PlasmaConfig;
    use arkhe_timechain::Node;
    use arkhe_timechain::{decode_echo, udp_recv_echo, udp_send_echo};

    let config = PlasmaConfig::new(10, 8, 1.0, 0.8, 1e-3).unwrap();
    let node = Node::new(0, config, 1);
    let echo = node.emit_echo(0.0, 8.0, 0.5);

    let sa = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sb = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b_addr = sb.local_addr().unwrap();

    udp_send_echo(&sa, &b_addr, &echo).await.unwrap();
    let (got, _from) = udp_recv_echo(&sb).await.unwrap();

    assert_eq!(got.node_id, echo.node_id);
    assert_eq!(got.strength, echo.strength);
    assert_eq!(got.wavenumber, echo.wavenumber);
    assert_eq!(decode_echo(&encode_echo(&echo)).unwrap().phase, echo.phase);
}
