//! Repeatable benchmark for `EvidentialDaemon` + `FileWitnessAnchor`:
//! 1. Sequential 200 `append` calls (`anchor_every = 1`).
//! 2. 16-way concurrent 200 `append` calls with one-by-one flushing (`max_batch_size = 1`, baseline)
//!    vs group-commit flushing (`max_batch_size = 64`), recording throughput, p50/p95 latency,
//!    and WAL `fsync` count per batch.
//! 3. Concurrent `append` + `len` RPC latency (`len` p50 / p95 while appends are active).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_evidence::daemon::spawn_isolated_daemon_with_batch_config;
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

async fn run_concurrent_200(label: &str, concurrency: usize, max_batch_size: usize) {
    const TOTAL_RECORDS: usize = 200;
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("bench.wal.jsonl");
    let key_path = dir.path().join("bench.ml-dsa-65.key");
    let sock_path = dir.path().join("run").join("bench.sock");
    let anchor_path = dir.path().join("bench.anchor.jsonl");

    let pinned_pk = generate_and_save_keypair(&key_path).expect("generate keypair");
    let anchor: Arc<dyn EvidentialAnchor> =
        Arc::new(FileWitnessAnchor::new(anchor_path, pinned_pk));
    let policy = PeerCredPolicy::current_uid().expect("policy");

    let handle = spawn_isolated_daemon_with_batch_config(
        wal_path,
        key_path,
        sock_path,
        anchor,
        1,
        policy,
        256,
        max_batch_size,
    )
    .expect("spawn daemon");
    let client = handle.client();

    let sem = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut tasks = Vec::with_capacity(TOTAL_RECORDS);
    let total_start = Instant::now();

    for i in 0..TOTAL_RECORDS as u64 {
        let permit = Arc::clone(&sem).acquire_owned().await.expect("semaphore");
        let c = client.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let t0 = Instant::now();
            c.append(format!("bench-{i}").into_bytes(), 1_700_000_000 + i)
                .await
                .expect("append");
            t0.elapsed()
        }));
    }

    let mut samples = Vec::with_capacity(TOTAL_RECORDS);
    for task in tasks {
        samples.push(task.await.expect("join"));
    }
    let total = total_start.elapsed();
    samples.sort_unstable();

    let fsyncs = handle.wal_fsync_count();
    let batches = handle.wal_batch_count();
    let throughput = (TOTAL_RECORDS as f64) / total.as_secs_f64();
    let avg_batch = if batches > 0 {
        (TOTAL_RECORDS as f64) / (batches as f64)
    } else {
        0.0
    };
    let fsync_per_batch = if batches > 0 {
        (fsyncs as f64) / (batches as f64)
    } else {
        0.0
    };

    println!("=== {label} (records={TOTAL_RECORDS}, concurrency={concurrency}, max_batch={max_batch_size}) ===");
    println!("  total            : {}", fmt_us(total));
    println!("  throughput       : {:.1} ops/s", throughput);
    println!(
        "  p50 latency      : {}",
        fmt_us(percentile(&samples, 0.50))
    );
    println!(
        "  p95 latency      : {}",
        fmt_us(percentile(&samples, 0.95))
    );
    println!("  WAL fsyncs       : {fsyncs} ({batches} batches, avg {avg_batch:.2} records/batch, {fsync_per_batch:.2} fsync/batch)");

    handle.shutdown();
}

#[tokio::main]
async fn main() {
    run_concurrent_200("Sequential 200 appends", 1, 64).await;
    run_concurrent_200("16-way concurrent (baseline max_batch=1)", 16, 1).await;
    run_concurrent_200("16-way concurrent (group-commit max_batch=64)", 16, 64).await;

    // Concurrent append + len RPC latency check
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("bench_conc.wal.jsonl");
        let key_path = dir.path().join("bench_conc.ml-dsa-65.key");
        let sock_path = dir.path().join("run").join("bench_conc.sock");
        let anchor_path = dir.path().join("bench_conc.anchor.jsonl");
        let pinned_pk = generate_and_save_keypair(&key_path).expect("generate keypair");
        let anchor: Arc<dyn EvidentialAnchor> =
            Arc::new(FileWitnessAnchor::new(anchor_path, pinned_pk));
        let policy = PeerCredPolicy::current_uid().expect("policy");

        let handle = spawn_isolated_daemon(wal_path, key_path, sock_path, anchor, 1, policy)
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

        println!("=== Interleaved 200 appends + len RPCs ===");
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
