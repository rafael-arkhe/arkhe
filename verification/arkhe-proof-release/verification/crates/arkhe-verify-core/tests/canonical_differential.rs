use arkhe_core::{
    canonical::{self, encode_value},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{ClassificationBinding, CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_verify_core::{
    memo_reconciliation::{MemoBundle, MemoEvidence, MemoObservation},
    mmr::{profile::PROFILE_DIGEST_HEX, ProofStep},
    reconciliation::{
        self, Bundle, Decision, Input, Invoice, Record, Rule, Status, Transfer, Trust,
    },
};
use serde::Serialize;

fn assert_equiv<T: Serialize>(domain: &[u8], value: &T) {
    let json_val = serde_json::to_value(value).expect("serde_json::to_value");
    let expected_bytes = encode_value(&json_val);
    let actual_bytes = canonical::to_bytes(value).expect("canonical::to_bytes");
    assert_eq!(actual_bytes, expected_bytes, "CBOR bytes mismatch");

    let expected_digest = Digest32::blake3(domain, &expected_bytes);
    let actual_digest = canonical::digest(domain, value).expect("canonical::digest");
    assert_eq!(actual_digest, expected_digest, "BLAKE3 digest mismatch");
}

fn sample_digest(seed: u8) -> Digest32 {
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8);
    }
    Digest32(bytes)
}

#[test]
fn differential_reconciliation_and_memo_domain_types() {
    let rule = Rule {
        profile: reconciliation::PROFILE.to_owned(),
        chain_id: 5042002,
        payee: "0x1111111111111111111111111111111111111111".to_owned(),
    };
    assert_equiv(b"AKG:ARC:RECON:RULE:v1\0", &rule);

    let transfer = Transfer {
        chain_id: 5042002,
        block_number: 123_456,
        block_hash: format!("0x{}", "aa".repeat(32)),
        transaction_hash: format!("0x{}", "bb".repeat(32)),
        event_index: 3,
        from: "0x2222222222222222222222222222222222222222".to_owned(),
        to: rule.payee.clone(),
        amount_microusd: 5_000_000,
        observed_at: 1_700_000_000,
        reference: "inv-001".to_owned(),
        source: "arc-rpc".to_owned(),
        synthetic: false,
    };
    assert_equiv(b"AKG:ARC:RECON:TRANSFER:v1\0", &transfer);

    let invoice = Invoice {
        id: "inv-001".to_owned(),
        reference: "inv-001".to_owned(),
        payer: transfer.from.clone(),
        payee: transfer.to.clone(),
        amount_microusd: 5_000_000,
        valid_from: 1_699_999_000,
        valid_until: 1_700_001_000,
        document: (0..=255u8).collect(),
        synthetic: false,
    };
    assert_equiv(b"AKG:ARC:RECON:INVOICE:v1\0", &invoice);

    let input = Input {
        operation_id: sample_digest(1),
        rule: rule.clone(),
        transfer: transfer.clone(),
        invoices: vec![invoice],
    };
    assert_equiv(b"AKG:ARC:RECON:INPUT:v1\0", &input);

    let decision = Decision {
        input_digest: input.digest(),
        status: Status::Matched,
        invoice_ids: vec!["inv-001".to_owned()],
    };
    assert_equiv(b"AKG:ARC:RECON:DECISION:v1\0", &decision);

    let intent = WorkIntent {
        requested_by: "observer".to_owned(),
        intent_type: WorkIntentType::QueryKnowledgeBase,
        target: sample_digest(2),
        parameters_digest: input.digest(),
        context: vec![ContextEntry {
            kind: ContextKind::Named("reconciliation".to_owned()),
            hash: sample_digest(3),
        }],
        context_refs: vec![rule.digest()],
        request_identity: RequestIdentity(sample_digest(4)),
        claimed_created_at: 1_700_000_010,
    };
    let worker = WorkerExecutionRecord {
        classification: Some(ClassificationBinding {
            classification_digest: sample_digest(5),
            policy_digest: sample_digest(6),
        }),
        operation: Some(CognitiveOperation::Decide),
        module_id: reconciliation::MODULE.to_owned(),
        module_version: "1".to_owned(),
        input_digest: input.digest(),
        output_digest: decision.digest(),
        evidence_refs: vec![rule.digest()],
        confidence_bps: Some(10_000),
        uncertainty_note: None,
        execution_id: "exec-recon-1".to_owned(),
    };
    let record = Record {
        intent,
        input,
        decision,
        worker,
    };
    assert_equiv(b"AKG:ARC:RECON:RECORD:v1\0", &record);

    // Also verify Record::leaf_bytes matches legacy serde_json::to_value + encode_value.
    let mut expected_leaf = b"AKG:ARC:RECON:RECORD:v1\0".to_vec();
    expected_leaf.extend(encode_value(&serde_json::to_value(&record).unwrap()));
    assert_eq!(record.leaf_bytes(), expected_leaf);

    let bundle = Bundle {
        record,
        leaf_index: 0,
        steps: vec![ProofStep {
            kind: "sibling".to_owned(),
            direction: "right".to_owned(),
            hash: [0x77; 32],
        }],
    };
    assert_equiv(b"AKG:ARC:RECON:BUNDLE:v1\0", &bundle);

    let trust = Trust {
        mmr_profile_digest: PROFILE_DIGEST_HEX.to_owned(),
        root: [0x88; 32],
        leaf_count: 1,
        expected_intent: sample_digest(7),
        accepted_rule: rule.digest(),
    };
    assert_equiv(b"AKG:ARC:RECON:TRUST:v1\0", &trust);

    let memo_evidence = MemoEvidence {
        profile: "arkhe/arc-direct-memo-evidence/v1".to_owned(),
        chain_response: br#"{"jsonrpc":"2.0","id":1,"result":"0x4cef52"}"#.to_vec(),
        receipt_response: vec![1, 2, 23, 24, 250],
        block_response: vec![0, 128, 255],
        finalized_response: vec![42, 43, 44],
    };
    assert_equiv(b"AKG:ARC:DIRECT-MEMO-EVIDENCE:v1\0", &memo_evidence);
    let expected_commitment = Digest32::blake3(
        b"AKG:ARC:DIRECT-MEMO-EVIDENCE:v1\0",
        &encode_value(&serde_json::to_value(&memo_evidence).unwrap()),
    );
    assert_eq!(memo_evidence.commitment().unwrap(), expected_commitment);

    let memo_bundle = MemoBundle {
        reconciliation: bundle,
        evidence: memo_evidence,
    };
    assert_equiv(b"AKG:ARC:MEMO-BUNDLE:v1\0", &memo_bundle);

    let memo_obs = MemoObservation {
        transfer,
        memo_id: format!("0x{}", "cc".repeat(32)),
        memo_hex: "0xdeadbeef".to_owned(),
        call_data_hash: format!("0x{}", "dd".repeat(32)),
        finalized_head_number: 123_500,
    };
    assert_equiv(b"AKG:ARC:MEMO-OBS:v1\0", &memo_obs);
}
