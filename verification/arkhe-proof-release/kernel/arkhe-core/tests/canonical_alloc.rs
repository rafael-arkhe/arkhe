use arkhe_core::formal_proof::{
    LicenseInput, LicenseOutput, LicenseProof, ProofCarryingOutput,
};
use arkhe_core::Digest32;
use std::alloc::{GlobalAlloc, Layout, System};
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

fn measure<T>(f: impl FnOnce() -> T) -> (T, usize, usize, std::time::Duration) {
    let baseline_live = LIVE_BYTES.load(Ordering::SeqCst);
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    PEAK_BYTES.store(baseline_live, Ordering::SeqCst);
    let start = Instant::now();
    let result = f();
    let elapsed = start.elapsed();
    let allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let peak_delta = PEAK_BYTES
        .load(Ordering::SeqCst)
        .saturating_sub(baseline_live);
    (result, allocs, peak_delta, elapsed)
}

fn sample_proof(payload_len: usize) -> ProofCarryingOutput {
    let artifact: Vec<u8> = (0..payload_len).map(|i| (i % 256) as u8).collect();
    let input = LicenseInput {
        spdx_json: r#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"}"#.to_owned(),
        artifact,
    };
    let output = LicenseOutput {
        compatible: true,
        sbom_digest: input.sbom_digest(),
        artifact_digest: input.artifact_digest(),
    };
    ProofCarryingOutput::License(Box::new(LicenseProof {
        checker: "arkhe/spdx23-obligations/v1".to_owned(),
        policy_digest: Digest32([0x11; 32]),
        spec_digest: Digest32([0x22; 32]),
        intent_digest: Digest32([0x33; 32]),
        worker_digest: Digest32([0x44; 32]),
        input,
        output,
    }))
}

#[test]
fn license_input_digest_has_bounded_allocations_and_heap() {
    let _guard = TEST_LOCK.lock().unwrap();
    for payload_mib in [4usize, 16usize] {
        let payload_len = payload_mib * 1024 * 1024;
        let artifact: Vec<u8> = (0..payload_len).map(|i| (i % 256) as u8).collect();
        let input = LicenseInput {
            spdx_json: r#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"}"#.to_owned(),
            artifact,
        };

        let (digest, allocs, peak_delta, elapsed) = measure(|| input.digest());
        eprintln!(
            "LicenseInput::digest ({payload_mib} MiB): elapsed={elapsed:?}, allocs={allocs}, peak_delta={peak_delta} B"
        );

        assert_eq!(
            allocs, 0,
            "expected 0 heap allocations for {payload_mib} MiB LicenseInput::digest, got {allocs}"
        );
        assert_eq!(
            peak_delta, 0,
            "expected 0 B peak heap delta for {payload_mib} MiB LicenseInput::digest, got {peak_delta} bytes"
        );
        assert_ne!(digest, Digest32::ZERO);
    }
}

#[test]
fn proof_carrying_output_license_digest_has_zero_heap_allocations() {
    let _guard = TEST_LOCK.lock().unwrap();
    for payload_mib in [4usize, 16usize] {
        let pco = sample_proof(payload_mib * 1024 * 1024);

        let (digest, allocs, peak_delta, elapsed) = measure(|| pco.digest());
        eprintln!(
            "ProofCarryingOutput::License::digest ({payload_mib} MiB): elapsed={elapsed:?}, allocs={allocs}, peak_delta={peak_delta} B"
        );

        assert_eq!(
            allocs, 0,
            "expected 0 heap allocations for {payload_mib} MiB ProofCarryingOutput::License::digest, got {allocs}"
        );
        assert_eq!(
            peak_delta, 0,
            "expected 0 B peak heap delta for {payload_mib} MiB ProofCarryingOutput::License::digest, got {peak_delta} bytes"
        );
        assert_ne!(digest, Digest32::ZERO);

        if let ProofCarryingOutput::License(proof) = &pco {
            let ((input_d, pco_d), s_allocs, s_peak, s_elapsed) =
                measure(|| proof.stream_digests_with_artifact_chunks(|_| {}));
            eprintln!(
                "LicenseProof::stream_digests_with_artifact_chunks ({payload_mib} MiB): elapsed={s_elapsed:?}, allocs={s_allocs}, peak_delta={s_peak} B"
            );
            assert_eq!(s_allocs, 0);
            assert_eq!(s_peak, 0);
            assert_eq!(input_d, proof.input.digest());
            assert_eq!(pco_d, digest);
        }
    }
}
