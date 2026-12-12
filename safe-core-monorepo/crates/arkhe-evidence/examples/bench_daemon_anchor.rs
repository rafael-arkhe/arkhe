//! Repeatable benchmark for `EvidentialDaemon` + `FileWitnessAnchor`:
//! 1. 200 sequential `append` calls (`anchor_every = 1`) with p50 / p95 latency.
//! 2. Per-anchor scaling from `K = 10` to `K = 500` checkpoints (early vs late window).
//! 3. Concurrent `append` + `len` RPC latency (`len` p50 / p95 while appends are active).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_evidence::{
    generate_and_save_keypair, spawn_isolated_daemon, EvidentialAnchor, EvidentialClient,
    FileWitnessAnchor, PeerCredPolicy,
};

fn percentile(sorted: &[Duration], pct: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn fmt_us(d: Duration) -> String {
    format!("{:.2} ms ({} us)", d.as_secs_f64() * 1_000.0, d.as_micros())
}

#[tokio::main]
async fn main() {
    // --- Benchmark 1: 200 sequential appends (anchor_every = 1) ---
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("bench200.wal.jsonl");
        let key_path = dir.path().join("bench200.ml-dsa-65.key");
        let sock_path = dir.path().join("run").join("bench200.sock");
        let anchor_path = dir.path().join("bench200.anchor.jsonl");
        let pinned_pk = generate_and_save_keypair(&key_path).expect("keygen");
        let anchor: Arc<dyn EvidentialAnchor> =
            Arc::new(FileWitnessAnchor::new(anchor_path, pinned_pk));

        let handle = spawn_isolated_daemon(
            wal_path,
            key_path,
            sock_path,
            anchor,
            1,
            PeerCredPolicy::current_uid().expect("current uid"),
        )
        .expect("spawn daemon");
        let client = handle.client();

        let mut samples = Vec::with_capacity(200);
        let total_start = Instant::now();
        for i in 0..200u64 {
            let t0 = Instant::now();
            client
                .append(format!("bench-seq-{i}").into_bytes(), 1_700_000_000 + i)
                .await
                .expect("append");
            samples.push(t0.elapsed());
        }
        let total = total_start.elapsed();
        samples.sort_unstable();

        println!("=== Benchmark 1: 200 sequential appends (anchor_every = 1) ===");
        println!("  total : {}", fmt_us(total));
        println!("  p50   : {}", fmt_us(percentile(&samples, 0.50)));
        println!("  p95   : {}", fmt_us(percentile(&samples, 0.95)));
        handle.shutdown();
    }

    // --- Benchmark 2: Scaling from K = 10 to K = 500 checkpoints ---
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("bench500.wal.jsonl");
        let key_path = dir.path().join("bench500.ml-dsa-65.key");
        let sock_path = dir.path().join("run").join("bench500.sock");
        let anchor_path = dir.path().join("bench500.anchor.jsonl");
        let pinned_pk = generate_and_save_keypair(&key_path).expect("keygen");
        let anchor: Arc<dyn EvidentialAnchor> =
            Arc::new(FileWitnessAnchor::new(anchor_path, pinned_pk));

        let handle = spawn_isolated_daemon(
            wal_path,
            key_path,
            sock_path,
            anchor,
            1,
            PeerCredPolicy::current_uid().expect("current uid"),
        )
        .expect("spawn daemon");
        let client = handle.client();

        let mut early = Vec::new();
        let mut mid = Vec::new();
        let mut late = Vec::new();
        let total_start = Instant::now();
        for i in 1..=500u64 {
            let t0 = Instant::now();
            client
                .append(format!("bench-scale-{i}").into_bytes(), 1_700_100_000 + i)
                .await
                .expect("append");
            let dt = t0.elapsed();
            if (10..=50).contains(&i) {
                early.push(dt);
            } else if (230..=270).contains(&i) {
                mid.push(dt);
            } else if (460..=500).contains(&i) {
                late.push(dt);
            }
        }
        let total = total_start.elapsed();
        early.sort_unstable();
        mid.sort_unstable();
        late.sort_unstable();

        println!("=== Benchmark 2: Scaling K = 10..500 (anchor_every = 1) ===");
        println!("  total (500 appends) : {}", fmt_us(total));
        println!(
            "  K=10..50   p50={}  p95={}",
            fmt_us(percentile(&early, 0.50)),
            fmt_us(percentile(&early, 0.95))
        );
        println!(
            "  K=230..270 p50={}  p95={}",
            fmt_us(percentile(&mid, 0.50)),
            fmt_us(percentile(&mid, 0.95))
        );
        println!(
            "  K=460..500 p50={}  p95={}",
            fmt_us(percentile(&late, 0.50)),
            fmt_us(percentile(&late, 0.95))
        );
        handle.shutdown();
    }

    // --- Benchmark 3: Concurrent append + len RPC latency ---
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("bench_conc.wal.jsonl");
        let key_path = dir.path().join("bench_conc.ml-dsa-65.key");
        let sock_path = dir.path().join("run").join("bench_conc.sock");
        let anchor_path = dir.path().join("bench_conc.anchor.jsonl");
        let pinned_pk = generate_and_save_keypair(&key_path).expect("keygen");
        let anchor: Arc<dyn EvidentialAnchor> =
            Arc::new(FileWitnessAnchor::new(anchor_path, pinned_pk));

        let handle = spawn_isolated_daemon(
            wal_path,
            key_path,
            sock_path,
            anchor,
            1,
            PeerCredPolicy::current_uid().expect("current uid"),
        )
        .expect("spawn daemon");
        let writer_client = handle.client();
        let reader_client = handle.client();
        let done = Arc::new(AtomicBool::new(false));
        let done_reader = Arc::clone(&done);

        let writer_task = tokio::spawn(async move {
            let mut append_samples = Vec::with_capacity(200);
            for i in 0..200u64 {
                let t0 = Instant::now();
                writer_client
                    .append(format!("bench-conc-{i}").into_bytes(), 1_700_200_000 + i)
                    .await
                    .expect("append");
                append_samples.push(t0.elapsed());
            }
            done.store(true, Ordering::Release);
            append_samples
        });

        let reader_task = tokio::spawn(async move {
            let mut len_samples = Vec::new();
            while !done_reader.load(Ordering::Acquire) {
                let t0 = Instant::now();
                let _ = reader_client.len().await.expect("len");
                len_samples.push(t0.elapsed());
            }
            len_samples
        });

        let mut append_samples = writer_task.await.expect("writer join");
        let mut len_samples = reader_task.await.expect("reader join");
        append_samples.sort_unstable();
        len_samples.sort_unstable();

        println!("=== Benchmark 3: Concurrent 200 appends + len RPCs ===");
        println!(
            "  append (n={}) : p50={}  p95={}",
            append_samples.len(),
            fmt_us(percentile(&append_samples, 0.50)),
            fmt_us(percentile(&append_samples, 0.95))
        );
        println!(
            "  len    (n={}) : p50={}  p95={}",
            len_samples.len(),
            fmt_us(percentile(&len_samples, 0.50)),
            fmt_us(percentile(&len_samples, 0.95))
        );
        handle.shutdown();
    }
}
