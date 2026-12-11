use arkhe_core::{
    canonical::{self, encode_value},
    formal_proof::{
        LicenseInput, LicenseOutput, LicensePolicy, LicenseProof, ProofCarryingOutput,
    },
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_verify_core::{hash::sha256, license};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

struct CountingAlloc;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);
static TEST_LOCK: Mutex<()> = Mutex::new(());

fn record_live_delta(add: usize, sub: usize) {
    let prev = if add >= sub {
        LIVE_BYTES.fetch_add(add - sub, Ordering::Relaxed) + (add - sub)
    } else {
        LIVE_BYTES
            .fetch_sub(sub - add, Ordering::Relaxed)
            .saturating_sub(sub - add)
    };
    let mut peak = PEAK_BYTES.load(Ordering::Relaxed);
    while prev > peak {
        match PEAK_BYTES.compare_exchange_weak(peak, prev, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(current) => peak = current,
        }
    }
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            record_live_delta(layout.size(), 0);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record_live_delta(0, layout.size());
        System.dealloc(ptr, layout);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = System.realloc(ptr, layout, new_size);
        if !new_ptr.is_null() {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            record_live_delta(new_size, layout.size());
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn sample_policy() -> LicensePolicy {
    let mut obligations = BTreeMap::new();
    obligations.insert("MIT".to_owned(), BTreeSet::from(["notice".to_owned()]));
    LicensePolicy {
        version: 1,
        obligations,
        permitted_obligations: BTreeSet::from(["notice".to_owned()]),
        require_zk: false,
    }
}

fn sample_spdx_json(artifact: &[u8]) -> String {
    let sum = hex::encode(sha256(artifact));
    format!(
        r#"{{
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "sample-release",
            "documentNamespace": "https://arkhe.example/spdx/sample",
            "creationInfo": {{
                "creators": ["Tool: arkhe-test"],
                "created": "2026-01-01T00:00:00Z"
            }},
            "documentDescribes": ["SPDXRef-Root"],
            "packages": [
                {{
                    "SPDXID": "SPDXRef-Root",
                    "name": "sample-pkg",
                    "downloadLocation": "NOASSERTION",
                    "filesAnalyzed": false,
                    "licenseConcluded": "MIT",
                    "licenseDeclared": "MIT",
                    "copyrightText": "Copyright 2026 Arkhe",
                    "checksums": [
                        {{
                            "algorithm": "SHA256",
                            "checksumValue": "{sum}"
                        }}
                    ]
                }}
            ]
        }}"#
    )
}

struct LicenseFixture {
    policy: LicensePolicy,
    policy_digest: Digest32,
    intent: WorkIntent,
    worker: WorkerExecutionRecord,
    proof: LicenseProof,
}

fn build_fixture(artifact: Vec<u8>) -> LicenseFixture {
    let policy = sample_policy();
    let policy_digest = Digest32([0x5A; 32]);
    let spdx_json = sample_spdx_json(&artifact);
    let input = LicenseInput {
        spdx_json,
        artifact,
    };
    let output = LicenseOutput {
        compatible: true,
        sbom_digest: input.sbom_digest(),
        artifact_digest: input.artifact_digest(),
    };
    let intent = WorkIntent {
        requested_by: "agent:release".to_owned(),
        intent_type: WorkIntentType::ReleaseSoftware,
        target: input.artifact_digest(),
        parameters_digest: output.digest(),
        context: Vec::new(),
        context_refs: Vec::new(),
        request_identity: RequestIdentity(Digest32([0x12; 32])),
        claimed_created_at: 1_700_000_000,
    };
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe/license".to_owned(),
        module_version: "1".to_owned(),
        input_digest: input.digest(),
        output_digest: output.digest(),
        evidence_refs: vec![input.sbom_digest()],
        confidence_bps: Some(10_000),
        uncertainty_note: None,
        execution_id: "exec-1".to_owned(),
    };
    let proof = LicenseProof {
        checker: license::CHECKER.to_owned(),
        policy_digest,
        spec_digest: policy.digest(),
        intent_digest: intent.digest(),
        worker_digest: worker.digest(),
        input,
        output,
    };
    LicenseFixture {
        policy,
        policy_digest,
        intent,
        worker,
        proof,
    }
}

#[test]
fn verify_with_digest_matches_canonical_and_preserves_error_ordering() {
    let _guard = TEST_LOCK.lock().unwrap();

    // 1. Differential parity on 0..=255 and chunk-boundary sizes.
    for artifact in [
        (0..=255u8).collect::<Vec<u8>>(),
        (0..4095usize).map(|i| (i % 256) as u8).collect(),
        (0..4096usize).map(|i| (i % 256) as u8).collect(),
        (0..4097usize).map(|i| (i % 256) as u8).collect(),
    ] {
        let f = build_fixture(artifact);
        let pco = ProofCarryingOutput::License(Box::new(f.proof.clone()));
        let expected_cbor = encode_value(&serde_json::to_value(&pco).unwrap());
        let expected_digest = Digest32::blake3(b"AKG:FORMAL:PROOF:v1\0", &expected_cbor);
        assert_eq!(
            expected_digest,
            canonical::digest(b"AKG:FORMAL:PROOF:v1\0", &pco).unwrap()
        );

        let actual_digest = license::verify_with_digest(
            &f.proof,
            &f.policy,
            f.policy_digest,
            &f.intent,
            &f.worker,
        )
        .expect("valid license proof should verify");
        assert_eq!(actual_digest, expected_digest);
        license::verify(&f.proof, &f.policy, f.policy_digest, &f.intent, &f.worker)
            .expect("verify wrapper should succeed");
    }

    // 2. Empty artifact with valid bindings -> evaluate bounds error.
    let empty_bound = build_fixture(Vec::new());
    assert_eq!(
        license::verify_with_digest(
            &empty_bound.proof,
            &empty_bound.policy,
            empty_bound.policy_digest,
            &empty_bound.intent,
            &empty_bound.worker,
        ),
        Err("license input or policy outside bounds")
    );

    // 3. Empty artifact with mismatched binding -> binding mismatch error first.
    let mut empty_unbound = build_fixture(Vec::new());
    empty_unbound.worker.input_digest = Digest32([0xFF; 32]);
    assert_eq!(
        license::verify_with_digest(
            &empty_unbound.proof,
            &empty_unbound.policy,
            empty_unbound.policy_digest,
            &empty_unbound.intent,
            &empty_unbound.worker,
        ),
        Err("license proof binding mismatch")
    );

    // 4. Oversized artifact -> input outside bounds before hashing.
    let mut oversized = build_fixture(vec![1, 2, 3]);
    oversized.proof.input.artifact = vec![0u8; 16 * 1024 * 1024 + 1];
    assert_eq!(
        license::verify_with_digest(
            &oversized.proof,
            &oversized.policy,
            oversized.policy_digest,
            &oversized.intent,
            &oversized.worker,
        ),
        Err("license proof input outside bounds")
    );

    // 5. Wrong SHA256 in SPDX -> root package SHA256 binding error.
    let mut wrong_sha = build_fixture(vec![42; 128]);
    wrong_sha.proof.input.spdx_json = sample_spdx_json(&[99; 128]);
    wrong_sha.proof.output.sbom_digest = wrong_sha.proof.input.sbom_digest();
    wrong_sha.intent.parameters_digest = wrong_sha.proof.output.digest();
    wrong_sha.worker.input_digest = wrong_sha.proof.input.digest();
    wrong_sha.worker.output_digest = wrong_sha.proof.output.digest();
    wrong_sha.worker.evidence_refs = vec![wrong_sha.proof.input.sbom_digest()];
    wrong_sha.proof.intent_digest = wrong_sha.intent.digest();
    wrong_sha.proof.worker_digest = wrong_sha.worker.digest();
    assert_eq!(
        license::verify_with_digest(
            &wrong_sha.proof,
            &wrong_sha.policy,
            wrong_sha.policy_digest,
            &wrong_sha.intent,
            &wrong_sha.worker,
        ),
        Err("SPDX root package does not bind artifact SHA256")
    );
}

#[test]
fn verify_with_digest_4mib_and_16mib_have_bounded_heap_and_allocations() {
    let _guard = TEST_LOCK.lock().unwrap();

    for payload_mib in [4usize, 16usize] {
        let payload_len = payload_mib * 1024 * 1024;
        let artifact: Vec<u8> = (0..payload_len).map(|i| (i % 256) as u8).collect();
        let f = build_fixture(artifact);

        let baseline_live = LIVE_BYTES.load(Ordering::SeqCst);
        ALLOC_COUNT.store(0, Ordering::SeqCst);
        PEAK_BYTES.store(baseline_live, Ordering::SeqCst);
        let start = Instant::now();

        let digest = license::verify_with_digest(
            &f.proof,
            &f.policy,
            f.policy_digest,
            &f.intent,
            &f.worker,
        )
        .expect("fused license verification should succeed");

        let elapsed = start.elapsed();
        let allocs = ALLOC_COUNT.load(Ordering::SeqCst);
        let peak_delta = PEAK_BYTES
            .load(Ordering::SeqCst)
            .saturating_sub(baseline_live);

        eprintln!(
            "license::verify_with_digest ({payload_mib} MiB): elapsed={elapsed:?}, allocs={allocs}, peak_delta={peak_delta} B"
        );

        assert_ne!(digest, Digest32::ZERO);
        // Only small metadata/SPDX JSON allocations should occur — independent of artifact size.
        assert!(
            allocs < 500,
            "expected < 500 heap allocations for {payload_mib} MiB verify_with_digest, got {allocs}"
        );
        assert!(
            peak_delta < 64 * 1024,
            "expected < 64 KiB peak heap delta for {payload_mib} MiB verify_with_digest, got {peak_delta} bytes"
        );
    }
}
