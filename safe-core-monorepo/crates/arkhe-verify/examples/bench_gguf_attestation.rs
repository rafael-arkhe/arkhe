//! Reproducible benchmark for `verify_model_attestation` on a multi-megabyte
//! synthetic GGUF fixture, measuring wall-clock latency, total heap allocations,
//! and peak live heap bytes.
//!
//! Run with:
//! `cargo run --release -p arkhe-verify --example bench_gguf_attestation`

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use arkhe_verify::gguf::{verify_model_attestation, GGUF_MAGIC, HEADER_LEN};
use arkhe_verify::{merkle_root_from_leaves, TrustRoot};
use arkhe_verify_wasm::attestation::attestation_subject;
use arkhe_verify_wasm::encoding::encode_hex;
use arkhe_verify_wasm::sha256_bytes;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ct_merkle::mem_backed_tree::MemoryBackedTree;
use ed25519_dalek::{Signer, SigningKey};
use sha2::Sha256;

struct CountingAlloc;

static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static TOTAL_ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn update_peak(current: usize) {
    let mut peak = PEAK_LIVE_BYTES.load(Ordering::Relaxed);
    while current > peak {
        match PEAK_LIVE_BYTES.compare_exchange_weak(
            peak,
            current,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => peak = actual,
        }
    }
}

fn sub_live_bytes(delta: usize) {
    let mut cur = LIVE_BYTES.load(Ordering::Relaxed);
    while let Err(actual) = LIVE_BYTES.compare_exchange_weak(
        cur,
        cur.saturating_sub(delta),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        cur = actual;
    }
}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() && TRACKING.load(Ordering::Relaxed) {
            let size = layout.size();
            ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            TOTAL_ALLOC_BYTES.fetch_add(size, Ordering::Relaxed);
            let live = LIVE_BYTES.fetch_add(size, Ordering::Relaxed) + size;
            update_peak(live);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if TRACKING.load(Ordering::Relaxed) {
            sub_live_bytes(layout.size());
        }
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() && TRACKING.load(Ordering::Relaxed) {
            let old_size = layout.size();
            ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
            if new_size >= old_size {
                let delta = new_size - old_size;
                TOTAL_ALLOC_BYTES.fetch_add(delta, Ordering::Relaxed);
                let live = LIVE_BYTES.fetch_add(delta, Ordering::Relaxed) + delta;
                update_peak(live);
            } else {
                sub_live_bytes(old_size - new_size);
            }
        }
        new_ptr
    }
}

fn reset_counters() {
    ALLOC_CALLS.store(0, Ordering::SeqCst);
    TOTAL_ALLOC_BYTES.store(0, Ordering::SeqCst);
    LIVE_BYTES.store(0, Ordering::SeqCst);
    PEAK_LIVE_BYTES.store(0, Ordering::SeqCst);
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public_hex(seed: u8) -> String {
    encode_hex(signing_key(seed).verifying_key().as_bytes())
}

fn synthetic_gguf(size_bytes: usize) -> Vec<u8> {
    assert!(size_bytes >= HEADER_LEN);
    let mut bytes = Vec::with_capacity(size_bytes);
    bytes.extend_from_slice(&GGUF_MAGIC);
    bytes.extend_from_slice(&3u32.to_le_bytes());
    bytes.extend_from_slice(&4i64.to_le_bytes());
    bytes.extend_from_slice(&8i64.to_le_bytes());
    for i in HEADER_LEN..size_bytes {
        bytes.push(((i.wrapping_mul(31)) ^ (i >> 7)) as u8);
    }
    bytes
}

fn build_fixture(model: &[u8]) -> (String, TrustRoot) {
    let leaves: Vec<Vec<u8>> = vec![
        b"artifact-0".to_vec(),
        model.to_vec(),
        b"artifact-2".to_vec(),
    ];
    let leaf_index = 1u64;

    let mut tree = MemoryBackedTree::<Sha256, Vec<u8>>::new();
    for leaf in &leaves {
        tree.push(leaf.clone());
    }
    let tree_size = tree.len();
    let root = merkle_root_from_leaves(&leaves);
    let proof = tree
        .prove_inclusion(leaf_index as usize)
        .as_bytes()
        .to_vec();

    let digest = sha256_bytes(model);
    let subject = attestation_subject(&digest, &root, leaf_index, tree_size);
    let signature = signing_key(1).sign(&subject).to_bytes();

    let witnesses: Vec<serde_json::Value> = [2u8, 3]
        .iter()
        .map(|&seed| {
            serde_json::json!({
                "public_key_hex": public_hex(seed),
                "signature_hex": encode_hex(&signing_key(seed).sign(&subject).to_bytes()),
            })
        })
        .collect();

    let json = serde_json::json!({
        "payload_b64": STANDARD.encode(model),
        "payload_sha256_hex": encode_hex(&digest),
        "merkle_leaf_index": leaf_index,
        "merkle_tree_size": tree_size,
        "merkle_proof_hex": encode_hex(&proof),
        "merkle_root_hex": encode_hex(&root),
        "signer_public_key_hex": public_hex(1),
        "signature_hex": encode_hex(&signature),
        "witnesses": witnesses,
        "quorum_threshold": 2,
    })
    .to_string();

    let trust_root = TrustRoot::parse(
        &serde_json::json!([public_hex(1), public_hex(2), public_hex(3)]).to_string(),
    )
    .expect("valid trust root");

    (json, trust_root)
}

fn main() {
    const MODEL_SIZE_MIB: usize = 4;
    const MODEL_SIZE_BYTES: usize = MODEL_SIZE_MIB * 1024 * 1024;
    const ITERATIONS: usize = 10;

    let model = synthetic_gguf(MODEL_SIZE_BYTES);
    let (attestation_json, trust_root) = build_fixture(&model);

    // Warm-up run
    let warmup = verify_model_attestation(&model, &attestation_json, &trust_root);
    assert!(warmup.ok, "warmup failed: {:?}", warmup.error);

    // Measure single-call allocations
    reset_counters();
    TRACKING.store(true, Ordering::SeqCst);
    let report = verify_model_attestation(&model, &attestation_json, &trust_root);
    TRACKING.store(false, Ordering::SeqCst);
    assert!(report.ok, "verification failed: {:?}", report.error);

    let alloc_calls = ALLOC_CALLS.load(Ordering::SeqCst);
    let total_alloc_bytes = TOTAL_ALLOC_BYTES.load(Ordering::SeqCst);
    let peak_live_bytes = PEAK_LIVE_BYTES.load(Ordering::SeqCst);

    // Measure wall-clock time across ITERATIONS (without allocator tracking overhead)
    let start = Instant::now();
    for _ in 0..ITERATIONS {
        let r = verify_model_attestation(&model, &attestation_json, &trust_root);
        assert!(r.ok);
    }
    let elapsed = start.elapsed();
    let avg_ms = elapsed.as_secs_f64() * 1000.0 / (ITERATIONS as f64);

    println!(
        "model_size_mib={MODEL_SIZE_MIB} iterations={ITERATIONS} \
         avg_ms={avg_ms:.2} total_alloc_mib={:.2} peak_live_mib={:.2} alloc_calls={alloc_calls}",
        total_alloc_bytes as f64 / (1024.0 * 1024.0),
        peak_live_bytes as f64 / (1024.0 * 1024.0),
    );
}
