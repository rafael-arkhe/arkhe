//! End-to-end Timechain integration tests: simulate + finality + UTXO + UDP.

use arkhe_timechain::block::TimeBlock;
use arkhe_timechain::encode_echo;
use arkhe_timechain::retro::EchoSignal;
use arkhe_timechain::utxo::{AmountUnits, FluxLedger, FluxUnits, UtxoError};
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
    ledger
        .mint(
            [9u8; 32],
            0,
            AmountUnits(200_000_000),
            FluxUnits(400_000),
            10,
        )
        .unwrap();
    let txid = ledger
        .spend(
            &[0],
            &[
                (AmountUnits(120_000_000), FluxUnits(250_000)),
                (AmountUnits(80_000_000), FluxUnits(150_000)),
            ],
            11,
        )
        .unwrap();
    assert_eq!(txid.len(), 32);
    assert_eq!(ledger.unspent_count(), 2);
    assert!(ledger.utxos[0].spent);
    assert_eq!(ledger.utxos[1].amount, AmountUnits(120_000_000));
    assert_eq!(ledger.utxos[1].flux, FluxUnits(250_000));
    assert_eq!(ledger.utxos[2].amount, AmountUnits(80_000_000));
    assert_eq!(ledger.utxos[2].flux, FluxUnits(150_000));
}

#[test]
fn utxo_rejects_duplicate_input_and_overflow() {
    let mut ledger = FluxLedger::new();
    ledger
        .mint([10u8; 32], 0, AmountUnits(u128::MAX), FluxUnits(500_000), 1)
        .unwrap();
    ledger
        .mint([10u8; 32], 1, AmountUnits(1), FluxUnits(500_000), 1)
        .unwrap();

    // Intra-transaction double-spend via duplicate input index must fail atomically.
    let dup = ledger.spend(&[1, 1], &[(AmountUnits(2), FluxUnits(1_000_000))], 2);
    assert_eq!(dup, Err(UtxoError::DuplicateInput));
    assert!(!ledger.utxos[1].spent);

    // Input sum overflow must be caught via checked_add.
    let input_overflow = ledger.spend(
        &[0, 1],
        &[(AmountUnits(u128::MAX), FluxUnits(1_000_000))],
        2,
    );
    assert_eq!(input_overflow, Err(UtxoError::ArithmeticOverflow));

    // Output sum overflow must be caught via checked_add.
    let output_overflow = ledger.spend(
        &[0],
        &[
            (AmountUnits(u128::MAX), FluxUnits(250_000)),
            (AmountUnits(1), FluxUnits(250_000)),
        ],
        2,
    );
    assert_eq!(output_overflow, Err(UtxoError::ArithmeticOverflow));

    // Empty inputs, zero outputs, and off-by-1 conservation mismatch must fail closed.
    assert_eq!(
        ledger.spend(&[], &[(AmountUnits(1), FluxUnits(1))], 2),
        Err(UtxoError::EmptyInputs)
    );
    assert_eq!(ledger.spend(&[1], &[], 2), Err(UtxoError::ZeroOutput));
    assert_eq!(
        ledger.spend(&[1], &[(AmountUnits::ZERO, FluxUnits(500_000))], 2),
        Err(UtxoError::ZeroOutput)
    );
    assert_eq!(
        ledger.spend(&[1], &[(AmountUnits(1), FluxUnits(499_999))], 2),
        Err(UtxoError::ConservationMismatch)
    );
    assert_eq!(ledger.unspent_count(), 2);
}

#[test]
fn utxo_txid_distinguishes_high_height_and_outputs() {
    let base_txid = [13u8; 32];

    // Heights differing by 256 (same low byte) must yield distinct txids.
    let mut ledger_h1 = FluxLedger::new();
    ledger_h1
        .mint(
            base_txid,
            1,
            AmountUnits(100_000_000),
            FluxUnits(250_000),
            0,
        )
        .unwrap();
    let txid_h1 = ledger_h1
        .spend(&[0], &[(AmountUnits(100_000_000), FluxUnits(250_000))], 1)
        .unwrap();

    let mut ledger_h257 = FluxLedger::new();
    ledger_h257
        .mint(
            base_txid,
            1,
            AmountUnits(100_000_000),
            FluxUnits(250_000),
            0,
        )
        .unwrap();
    let txid_h257 = ledger_h257
        .spend(&[0], &[(AmountUnits(100_000_000), FluxUnits(250_000))], 257)
        .unwrap();
    assert_ne!(txid_h1, txid_h257);

    // Input out_index values differing by 256 (same low byte) must yield distinct txids.
    let mut ledger_out257 = FluxLedger::new();
    ledger_out257
        .mint(
            base_txid,
            257,
            AmountUnits(100_000_000),
            FluxUnits(250_000),
            0,
        )
        .unwrap();
    let txid_out257 = ledger_out257
        .spend(&[0], &[(AmountUnits(100_000_000), FluxUnits(250_000))], 1)
        .unwrap();
    assert_ne!(txid_h1, txid_out257);

    // Distinct output splits conserving the same totals at the same height must yield distinct txids.
    let mut ledger_split_a = FluxLedger::new();
    ledger_split_a
        .mint(
            base_txid,
            1,
            AmountUnits(100_000_000),
            FluxUnits(250_000),
            0,
        )
        .unwrap();
    let txid_split_a = ledger_split_a
        .spend(
            &[0],
            &[
                (AmountUnits(60_000_000), FluxUnits(150_000)),
                (AmountUnits(40_000_000), FluxUnits(100_000)),
            ],
            5,
        )
        .unwrap();

    let mut ledger_split_b = FluxLedger::new();
    ledger_split_b
        .mint(
            base_txid,
            1,
            AmountUnits(100_000_000),
            FluxUnits(250_000),
            0,
        )
        .unwrap();
    let txid_split_b = ledger_split_b
        .spend(
            &[0],
            &[
                (AmountUnits(50_000_000), FluxUnits(125_000)),
                (AmountUnits(50_000_000), FluxUnits(125_000)),
            ],
            5,
        )
        .unwrap();
    assert_ne!(txid_split_a, txid_split_b);
}

#[test]
fn utxo_rejects_deserialized_zero_input_fail_closed() {
    use arkhe_timechain::utxo::Utxo;

    let mut ledger = FluxLedger::new();
    ledger
        .mint([14u8; 32], 0, AmountUnits(100), FluxUnits(10), 0)
        .unwrap();
    // Simulate a corrupted/deserialized ledger containing a zero-amount tube.
    ledger.utxos.push(Utxo {
        txid: [14u8; 32],
        out_index: 1,
        height: 0,
        amount: AmountUnits::ZERO,
        flux: FluxUnits(10),
        spent: false,
    });
    assert_eq!(
        ledger.spend(&[0, 1], &[(AmountUnits(100), FluxUnits(20))], 1),
        Err(UtxoError::ZeroOutput)
    );
    assert!(!ledger.utxos[0].spent);
    assert!(!ledger.utxos[1].spent);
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
