//! Benchmark de latência p50/p95 e contagem de handshakes mTLS sob carga concorrente de `append`.
//!
//! Execute com:
//! ```bash
//! cargo test --release -p arkhe-evidence-service --features local-dev-simulator \
//!   --test transport_bench -- --ignored --nocapture
//! ```

#![cfg(feature = "local-dev-simulator")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_evidence_client::{
    EvidentialClient, MtlsClientConfig, MtlsEvidentialClient, PinnedEnclaveTrust, SpiffeIdentity,
    TeePlatform,
};
use arkhe_evidence_service::{
    spawn_mtls_service, InMemoryWitness, MtlsServerConfig, RemoteWitness, SealedEnclaveSigner,
    TeeEvidentialService, WitnessQuorumAnchor,
};
use ed25519_dalek::SigningKey;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use tempfile::TempDir;

struct BenchPki {
    ca_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

fn generate_bench_pki(server_spiffe: &str, client_spiffe: &str) -> BenchPki {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Arkhe Bench CA");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let sign_leaf = |cn: &str, spiffe_uri: &str| -> (Vec<u8>, Vec<u8>) {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.subject_alt_names = vec![
            SanType::DnsName("localhost".try_into().expect("dns")),
            SanType::URI(spiffe_uri.try_into().expect("uri")),
        ];
        let key = KeyPair::generate().expect("leaf key");
        let cert = params.signed_by(&key, &ca_issuer).expect("sign leaf");
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    };

    let (server_cert_pem, server_key_pem) = sign_leaf("arkhe-evidence-bench", server_spiffe);
    let (client_cert_pem, client_key_pem) = sign_leaf("arkhe-client-bench", client_spiffe);
    BenchPki {
        ca_pem: ca_cert.pem().into_bytes(),
        server_cert_pem,
        server_key_pem,
        client_cert_pem,
        client_key_pem,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn bench_concurrent_append_latency() {
    let server_id = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_id = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
    let BenchPki {
        ca_pem,
        server_cert_pem,
        server_key_pem,
        client_cert_pem,
        client_key_pem,
    } = generate_bench_pki(server_id, client_id);

    let att_root_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let signer = Arc::new(
        SealedEnclaveSigner::generate(TeePlatform::IntelTdx, "tdx-mrtd-bench", &att_root_key)
            .expect("enclave signer"),
    );

    let w1 = Arc::new(InMemoryWitness::from_seed("bench-w1", [1u8; 32]));
    let w2 = Arc::new(InMemoryWitness::from_seed("bench-w2", [2u8; 32]));
    let trust: PinnedEnclaveTrust =
        signer.pinned_trust(vec![w1.trusted_descriptor(), w2.trusted_descriptor()], 2);
    let witnesses: Vec<Arc<dyn RemoteWitness>> = vec![w1, w2];
    let quorum = Arc::new(WitnessQuorumAnchor::new(witnesses, 2, trust.clone()).expect("quorum"));

    let tmp = TempDir::new().expect("tempdir");
    let wal_path = tmp.path().join("bench.wal");
    let service = Arc::new(
        TeeEvidentialService::open(&wal_path, signer, quorum)
            .await
            .expect("open service"),
    );

    let server_tls = MtlsServerConfig {
        server_cert_chain_pem: server_cert_pem,
        server_private_key_pem: server_key_pem,
        client_ca_cert_pem: ca_pem.clone(),
        allowed_client_spiffe_ids: vec![SpiffeIdentity::parse(client_id).expect("client spiffe")],
    };
    let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("addr");
    let handle = spawn_mtls_service(bind_addr, server_tls, Arc::clone(&service))
        .await
        .expect("spawn service");

    let client = Arc::new(
        MtlsEvidentialClient::new(MtlsClientConfig {
            endpoint: handle.addr.to_string(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: SpiffeIdentity::parse(client_id).expect("client spiffe"),
            expected_server_spiffe_id: SpiffeIdentity::parse(server_id).expect("server spiffe"),
            client_cert_pem,
            client_key_pem,
            ca_bundle_pem: ca_pem,
            pinned_trust: trust,
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(30),
        })
        .expect("mtls client"),
    );

    // Warmup
    let _ = client.append(b"warmup".to_vec()).await.expect("warmup");

    let concurrency = 16usize;
    let waves = 5usize;
    let total_ops = concurrency * waves;
    let mut latencies_us = Vec::with_capacity(total_ops);

    let overall_start = Instant::now();
    for wave in 0..waves {
        let mut tasks = Vec::with_capacity(concurrency);
        for i in 0..concurrency {
            let c = Arc::clone(&client);
            tasks.push(tokio::spawn(async move {
                let start = Instant::now();
                c.append(format!("bench-wave-{wave}-item-{i}").into_bytes())
                    .await
                    .expect("append");
                start.elapsed().as_micros() as u64
            }));
        }
        for t in tasks {
            latencies_us.push(t.await.expect("join"));
        }
    }
    let overall_elapsed = overall_start.elapsed();

    let handshakes = handle.tls_handshake_count();
    latencies_us.sort_unstable();
    let p50 = latencies_us[latencies_us.len() / 2];
    let p95 = latencies_us[(latencies_us.len() * 95) / 100];
    let max = *latencies_us.last().unwrap_or(&0);
    println!(
        "BENCH_RESULT ops={total_ops} concurrency={concurrency} handshakes={handshakes} total_ms={:.2} p50_ms={:.2} p95_ms={:.2} max_ms={:.2}",
        overall_elapsed.as_secs_f64() * 1000.0,
        p50 as f64 / 1000.0,
        p95 as f64 / 1000.0,
        max as f64 / 1000.0,
    );
    assert_eq!(
        handshakes,
        1,
        "esperado exatamente 1 handshake mTLS persistente para {} chamadas concorrentes",
        total_ops + 1
    );

    handle.shutdown().await;
}
