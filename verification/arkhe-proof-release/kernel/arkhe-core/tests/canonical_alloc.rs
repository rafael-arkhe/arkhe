use arkhe_core::formal_proof::LicenseInput;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingAlloc;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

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

#[test]
fn license_input_digest_has_bounded_allocations_and_heap() {
    let payload_len = 4 * 1024 * 1024; // 4 MiB
    let artifact: Vec<u8> = (0..payload_len).map(|i| (i % 256) as u8).collect();
    let input = LicenseInput {
        spdx_json: r#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"}"#.to_owned(),
        artifact,
    };

    let baseline_live = LIVE_BYTES.load(Ordering::Relaxed);
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    PEAK_BYTES.store(baseline_live, Ordering::SeqCst);

    let digest = input.digest();

    let allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let peak_delta = PEAK_BYTES
        .load(Ordering::SeqCst)
        .saturating_sub(baseline_live);

    // Must not revert to per-byte allocation or serde_json::Value expansion.
    assert!(
        allocs < 1_000,
        "expected < 1,000 heap allocations for 4 MiB LicenseInput::digest, got {allocs}"
    );
    // 4 MiB payload CBOR array is at most ~8 MiB; peak delta should stay well under 16 MiB.
    assert!(
        peak_delta < 16 * 1024 * 1024,
        "expected < 16 MiB peak heap delta for 4 MiB LicenseInput::digest, got {peak_delta} bytes"
    );
    assert_ne!(digest, arkhe_core::Digest32::ZERO);
}
