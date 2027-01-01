//! Testes abrangentes para `arkhe-evidence-verify`:
//! - `VerifiedReceipt::verify` (payload, hashes, checkpoint fixado, prova de inclusão AKG-MMR-v2);
//! - `MonotonicAnchorState` (replay, rollback, equívoco, concorrência fora de ordem e lote compartilhado);
//! - `SpiffeServerCertVerifier` e `SpiffeClientCertVerifier` em handshakes TLS reais (`rustls`).

#![deny(unsafe_code)]

use std::io::{Read, Write};
use std::sync::Arc;

use arkhe_evidence_verify::{
    derive_enclave_report_data, extract_spiffe_id_from_cert_der, EvidenceVerifyError,
    PinnedEnclaveTrust, SpiffeClientCertVerifier, SpiffeIdentity, SpiffeServerCertVerifier,
    TeeAttestationEvidence, TeePlatform,
};
#[cfg(all(feature = "dev-synthetic-attestation", debug_assertions))]
use arkhe_evidence_verify::{
    record_leaf_digest, Blake3Mmr, EvidenceRecord, EvidentialReceipt, MonotonicAnchorState,
    SignedCheckpoint, TrustedWitness, VerifiedReceipt, WitnessCosignature, GENESIS_HASH,
    ML_DSA_65_CTX, PROFILE_ID,
};
use arkhe_pqc_core::generate_ml_dsa_65_keypair;
#[cfg(all(feature = "dev-synthetic-attestation", debug_assertions))]
use arkhe_pqc_core::MlDsa65PrivateKey;
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa, Issuer, KeyPair, SanType,
};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

#[cfg(all(feature = "dev-synthetic-attestation", debug_assertions))]
struct FakeEnclave {
    signing_key: MlDsa65PrivateKey,
    attestation: TeeAttestationEvidence,
    witness_keys: Vec<(String, SigningKey)>,
    trust: PinnedEnclaveTrust,
    records: Vec<EvidenceRecord>,
    mmr: Blake3Mmr,
    next_ts: u64,
}

#[cfg(all(feature = "dev-synthetic-attestation", debug_assertions))]
impl FakeEnclave {
    fn new() -> Self {
        let (pk, sk) = generate_ml_dsa_65_keypair().expect("ml-dsa-65 keygen");
        let pk_bytes = pk.to_bytes();
        let pk_hex = hex::encode(pk_bytes);

        let root_sk = SigningKey::from_bytes(&[0x33; 32]);
        let root_pk_hex = hex::encode(root_sk.verifying_key().to_bytes());
        let measurement_hex = hex::encode([0x77u8; 48]);
        let report_data_hex = hex::encode(derive_enclave_report_data(&pk_bytes));
        let att_msg = TeeAttestationEvidence::signing_bytes(
            TeePlatform::Simulated,
            &measurement_hex,
            &report_data_hex,
        );
        let att_sig = root_sk.sign(&att_msg);
        let attestation = TeeAttestationEvidence {
            platform: TeePlatform::Simulated,
            enclave_measurement_hex: measurement_hex.clone(),
            report_data_hex,
            attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
            tdx_quote_bytes: None,
        };

        let witness_keys = vec![
            ("w1".to_string(), SigningKey::from_bytes(&[0x11; 32])),
            ("w2".to_string(), SigningKey::from_bytes(&[0x22; 32])),
        ];
        let trusted_witnesses = witness_keys
            .iter()
            .map(|(id, wk)| TrustedWitness {
                witness_id: id.clone(),
                public_key_hex: hex::encode(wk.verifying_key().to_bytes()),
            })
            .collect();

        let trust = PinnedEnclaveTrust {
            expected_platform: TeePlatform::Simulated,
            expected_measurement_hex: measurement_hex,
            attestation_root_public_key_hex: root_pk_hex,
            pinned_public_key_hex: pk_hex,
            trusted_witnesses,
            witness_quorum_threshold: 2,
            expected_rtmr_hex: None,
            tdx_pccs_url: None,
            tdx_collateral_cache_dir: None,
            tdx_collateral_ttl_secs: None,
            tdx_offline_cache_only: false,
            require_hardware_tdx_quote: false,
        };

        Self {
            signing_key: sk,
            attestation,
            witness_keys,
            trust,
            records: Vec::new(),
            mmr: Blake3Mmr::new(),
            next_ts: 1_700_000_000,
        }
    }

    fn sign_checkpoint(
        &self,
        tree_size: u64,
        mmr_root: &[u8; 32],
        latest_hash: &[u8; 32],
        ts: u64,
    ) -> SignedCheckpoint {
        let msg = SignedCheckpoint::signing_bytes(tree_size, mmr_root, latest_hash, ts);
        let sig = self.signing_key.sign(&msg, ML_DSA_65_CTX).expect("sign");
        let att_digest = self.attestation.digest();
        let witness_msg = WitnessCosignature::signing_bytes(&msg, &att_digest);
        let witness_cosignatures = self
            .witness_keys
            .iter()
            .map(|(id, wk)| WitnessCosignature {
                witness_id: id.clone(),
                public_key_hex: hex::encode(wk.verifying_key().to_bytes()),
                signature_hex: hex::encode(wk.sign(&witness_msg).to_bytes()),
            })
            .collect();
        SignedCheckpoint {
            tree_size,
            mmr_root_hex: hex::encode(mmr_root),
            latest_record_hash_hex: hex::encode(latest_hash),
            timestamp: ts,
            public_key_hex: self.trust.pinned_public_key_hex.clone(),
            signature_hex: hex::encode(sig),
            attestation: self.attestation.clone(),
            witness_cosignatures,
        }
    }

    fn append(&mut self, payload: Vec<u8>) -> EvidentialReceipt {
        let index = self.records.len() as u64;
        let prev_hash = self.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
        self.next_ts += 1;
        let ts = self.next_ts;
        let record = EvidenceRecord::build(index, payload, ts, prev_hash);
        let leaf_digest = record_leaf_digest(&record.mmr_leaf_bytes());
        self.mmr.push_leaf(leaf_digest);
        self.records.push(record.clone());

        let tree_size = self.mmr.len();
        let mmr_root = self.mmr.root();
        let inclusion_proof = self.mmr.inclusion_proof(index).expect("proof");
        let checkpoint = self.sign_checkpoint(tree_size, &mmr_root, &record.hash, ts);

        EvidentialReceipt {
            record,
            tree_size,
            mmr_profile: PROFILE_ID.to_string(),
            mmr_root_hex: hex::encode(mmr_root),
            leaf_digest_hex: hex::encode(leaf_digest),
            inclusion_proof,
            checkpoint,
        }
    }

    fn append_batch(&mut self, payloads: Vec<Vec<u8>>) -> Vec<EvidentialReceipt> {
        let mut recs = Vec::new();
        let mut leaves = Vec::new();
        for payload in payloads {
            let index = self.records.len() as u64;
            let prev_hash = self.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
            self.next_ts += 1;
            let ts = self.next_ts;
            let record = EvidenceRecord::build(index, payload, ts, prev_hash);
            let leaf_digest = record_leaf_digest(&record.mmr_leaf_bytes());
            self.mmr.push_leaf(leaf_digest);
            self.records.push(record.clone());
            recs.push(record);
            leaves.push(leaf_digest);
        }
        let tree_size = self.mmr.len();
        let mmr_root = self.mmr.root();
        let last = recs.last().expect("non-empty batch");
        let checkpoint = self.sign_checkpoint(tree_size, &mmr_root, &last.hash, last.timestamp);

        recs.into_iter()
            .zip(leaves)
            .map(|(record, leaf_digest)| {
                let inclusion_proof = self.mmr.inclusion_proof(record.index).expect("proof");
                EvidentialReceipt {
                    record,
                    tree_size,
                    mmr_profile: PROFILE_ID.to_string(),
                    mmr_root_hex: hex::encode(mmr_root),
                    leaf_digest_hex: hex::encode(leaf_digest),
                    inclusion_proof,
                    checkpoint: checkpoint.clone(),
                }
            })
            .collect()
    }
}

#[cfg(all(feature = "dev-synthetic-attestation", debug_assertions))]
#[test]
fn verified_receipt_rejects_tampered_payload_proof_profile_and_quorum() {
    let mut enclave = FakeEnclave::new();
    let payload = b"governanca-critica-v1".to_vec();
    let raw = enclave.append(payload.clone());

    // Válido
    let verified = VerifiedReceipt::verify(raw.clone(), &payload, &enclave.trust)
        .expect("recibo válido deve passar");
    assert_eq!(verified.record.index, 0);

    // Payload divergente
    let err = VerifiedReceipt::verify(raw.clone(), b"outro-payload", &enclave.trust)
        .expect_err("payload divergente deve falhar");
    assert!(matches!(err, EvidenceVerifyError::AnchorMismatch(_)));

    // Perfil MMR legado
    let mut bad_profile = raw.clone();
    bad_profile.mmr_profile = "AKG-MMR-v1".to_string();
    assert!(matches!(
        VerifiedReceipt::verify(bad_profile, &payload, &enclave.trust),
        Err(EvidenceVerifyError::AnchorMismatch(_))
    ));

    // Prova de inclusão adulterada
    let mut bad_proof = raw.clone();
    bad_proof.inclusion_proof.leaf_index = 99;
    assert!(matches!(
        VerifiedReceipt::verify(bad_proof, &payload, &enclave.trust),
        Err(EvidenceVerifyError::AnchorMismatch(_))
    ));

    // leaf_digest_hex adulterado
    let mut bad_leaf = raw.clone();
    bad_leaf.leaf_digest_hex = "00".repeat(32);
    assert!(matches!(
        VerifiedReceipt::verify(bad_leaf, &payload, &enclave.trust),
        Err(EvidenceVerifyError::AnchorMismatch(_))
    ));

    // Quórum insuficiente
    let mut bad_quorum = raw.clone();
    bad_quorum.checkpoint.witness_cosignatures.truncate(1);
    assert!(matches!(
        VerifiedReceipt::verify(bad_quorum, &payload, &enclave.trust),
        Err(EvidenceVerifyError::WitnessQuorumFailed(_))
    ));
}

#[cfg(all(feature = "dev-synthetic-attestation", debug_assertions))]
#[test]
fn monotonic_anchor_rejects_replay_and_rollback_while_allowing_concurrent_out_of_order_and_batches()
{
    let mut enclave = FakeEnclave::new();
    let anchor = MonotonicAnchorState::new();

    // 1. Append sequencial 1
    let snap1 = anchor.snapshot();
    let p1 = b"payload-identico".to_vec();
    let r1 = VerifiedReceipt::verify(enclave.append(p1.clone()), &p1, &enclave.trust).unwrap();
    anchor.observe_receipt(snap1, &r1, None).unwrap();

    // 2. Replay do recibo antigo para payload idêntico em chamada sequencial DEVE falhar com AnchorMismatch.
    let snap_after_1 = anchor.snapshot();
    let replay_err = anchor
        .observe_receipt(snap_after_1, &r1, None)
        .expect_err("replay de recibo antigo deve falhar");
    assert!(matches!(replay_err, EvidenceVerifyError::AnchorMismatch(_)));

    // 3. Concorrência fora de ordem: duas chamadas começam com o mesmo snapshot (snap_after_1),
    //    mas o recibo mais novo (r3) chega antes do recibo anterior (r2).
    let snap_a = anchor.snapshot();
    let snap_b = anchor.snapshot();
    let p2 = b"concurrent-a".to_vec();
    let p3 = b"concurrent-b".to_vec();
    let r2 = VerifiedReceipt::verify(enclave.append(p2.clone()), &p2, &enclave.trust).unwrap();
    let r3 = VerifiedReceipt::verify(enclave.append(p3.clone()), &p3, &enclave.trust).unwrap();

    let cons_1_to_3 = enclave.mmr.consistency_proof(1, 3).unwrap();
    // r3 chega primeiro com prova de consistência 1 -> 3
    anchor
        .observe_receipt(snap_b, &r3, Some(&cons_1_to_3))
        .expect("r3 deve ser aceito com prova de consistência");
    // r2 chega depois fora de ordem (mas iniciou em snap_a = 1, então tree_size 2 > 1)
    anchor
        .observe_receipt(snap_a, &r2, None)
        .expect("r2 concorrente fora de ordem deve ser aceito sem falso rollback");

    // 4. Lote group-commit compartilhado: duas chamadas concorrentes compartilham tree_size=5
    let snap_batch_1 = anchor.snapshot();
    let snap_batch_2 = anchor.snapshot();
    let batch = enclave.append_batch(vec![b"batch-1".to_vec(), b"batch-2".to_vec()]);
    let rb1 = VerifiedReceipt::verify(batch[0].clone(), b"batch-1", &enclave.trust).unwrap();
    let rb2 = VerifiedReceipt::verify(batch[1].clone(), b"batch-2", &enclave.trust).unwrap();

    anchor
        .observe_receipt(snap_batch_2, &rb2, None)
        .expect("segundo item do lote deve ser aceito");
    anchor
        .observe_receipt(snap_batch_1, &rb1, None)
        .expect("primeiro item do lote deve ser aceito");

    // 5. Rollback sequencial após tree_size=5 para r2 (tree_size=2) DEVE falhar.
    let snap_after_batch = anchor.snapshot();
    assert_eq!(snap_after_batch.tree_size, 5);
    let rollback_err = anchor
        .observe_receipt(snap_after_batch, &r2, None)
        .expect_err("rollback para tree_size menor deve falhar");
    assert!(matches!(
        rollback_err,
        EvidenceVerifyError::AnchorMismatch(_)
    ));
}

fn run_memory_tls_handshake(
    client_cfg: Arc<ClientConfig>,
    server_cfg: Arc<ServerConfig>,
) -> Result<(), String> {
    let mut client = ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap())
        .map_err(|e| format!("client init: {e}"))?;
    let mut server = ServerConnection::new(server_cfg).map_err(|e| format!("server init: {e}"))?;

    let mut c_to_s = Vec::new();
    let mut s_to_c = Vec::new();

    for _ in 0..32 {
        c_to_s.clear();
        client
            .write_tls(&mut c_to_s)
            .map_err(|e| format!("client write_tls: {e}"))?;
        if !c_to_s.is_empty() {
            let mut slice = c_to_s.as_slice();
            server
                .read_tls(&mut slice)
                .map_err(|e| format!("server read_tls: {e}"))?;
            server
                .process_new_packets()
                .map_err(|e| format!("server process: {e}"))?;
        }

        s_to_c.clear();
        server
            .write_tls(&mut s_to_c)
            .map_err(|e| format!("server write_tls: {e}"))?;
        if !s_to_c.is_empty() {
            let mut slice = s_to_c.as_slice();
            client
                .read_tls(&mut slice)
                .map_err(|e| format!("client read_tls: {e}"))?;
            client
                .process_new_packets()
                .map_err(|e| format!("client process: {e}"))?;
        }

        if !client.is_handshaking() && !server.is_handshaking() {
            // Verifica que dados de aplicação fluem somente após handshake bem-sucedido.
            client
                .writer()
                .write_all(b"ping")
                .map_err(|e| e.to_string())?;
            c_to_s.clear();
            client.write_tls(&mut c_to_s).map_err(|e| e.to_string())?;
            let mut slice = c_to_s.as_slice();
            server.read_tls(&mut slice).map_err(|e| e.to_string())?;
            server.process_new_packets().map_err(|e| e.to_string())?;
            let mut buf = [0u8; 4];
            server
                .reader()
                .read_exact(&mut buf)
                .map_err(|e| e.to_string())?;
            assert_eq!(&buf, b"ping");
            return Ok(());
        }
    }

    Err("handshake não convergiu".to_string())
}

#[test]
fn spiffe_tls_handshake_rejects_spoofed_der_multi_uri_and_wrong_spiffe_id() {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Arkhe SPIFFE Test CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = CertificateDer::from(ca_cert.der().to_vec());
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let sign_cert = |sans: Vec<SanType>, custom_exts: Vec<CustomExtension>| {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "workload");
        params.subject_alt_names = sans;
        params.custom_extensions = custom_exts;
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca_issuer).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        (cert_der, key_der)
    };

    let server_spiffe = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
    let client_spiffe = "spiffe://arkhe.local/ns/ops/sa/daemon";
    let rogue_spiffe = "spiffe://arkhe.local/ns/rogue/sa/attacker";

    let (valid_server_cert, valid_server_key) = sign_cert(
        vec![
            SanType::DnsName("localhost".try_into().unwrap()),
            SanType::URI(server_spiffe.try_into().unwrap()),
        ],
        vec![],
    );
    let (valid_client_cert, valid_client_key) = sign_cert(
        vec![
            SanType::DnsName("localhost".try_into().unwrap()),
            SanType::URI(client_spiffe.try_into().unwrap()),
        ],
        vec![],
    );
    let (rogue_client_cert, rogue_client_key) = sign_cert(
        vec![
            SanType::DnsName("localhost".try_into().unwrap()),
            SanType::URI(rogue_spiffe.try_into().unwrap()),
        ],
        vec![],
    );
    let (multi_uri_server_cert, multi_uri_server_key) = sign_cert(
        vec![
            SanType::DnsName("localhost".try_into().unwrap()),
            SanType::URI(server_spiffe.try_into().unwrap()),
            SanType::URI(
                "spiffe://arkhe.local/ns/extra/sa/second"
                    .try_into()
                    .unwrap(),
            ),
        ],
        vec![],
    );

    // Certificado com bytes DER falsificados imitando OID SAN 2.5.29.17 dentro de uma
    // extensão customizada (1.2.3.4.5.6.7), mas SEM URI SAN real!
    let mut spoofed_san_bytes = vec![0x06, 0x03, 0x55, 0x1d, 0x11]; // OID 2.5.29.17
    let uri_bytes = server_spiffe.as_bytes();
    let mut gn = vec![0x86, uri_bytes.len() as u8];
    gn.extend_from_slice(uri_bytes);
    let mut seq = vec![0x30, gn.len() as u8];
    seq.extend_from_slice(&gn);
    spoofed_san_bytes.push(0x04);
    spoofed_san_bytes.push(seq.len() as u8);
    spoofed_san_bytes.extend_from_slice(&seq);

    let spoofed_ext = CustomExtension::from_oid_content(&[1, 2, 3, 4, 5, 6, 7], spoofed_san_bytes);
    let (spoofed_server_cert, spoofed_server_key) = sign_cert(
        vec![SanType::DnsName("localhost".try_into().unwrap())],
        vec![spoofed_ext],
    );

    // Verificação direta via x509-cert deve rejeitar spoofed e multi-URI.
    assert!(extract_spiffe_id_from_cert_der(spoofed_server_cert.as_ref()).is_err());
    assert!(extract_spiffe_id_from_cert_der(multi_uri_server_cert.as_ref()).is_err());
    assert_eq!(
        extract_spiffe_id_from_cert_der(valid_server_cert.as_ref())
            .unwrap()
            .as_str(),
        server_spiffe
    );

    let build_configs = |s_cert: CertificateDer<'static>,
                         s_key: PrivateKeyDer<'static>,
                         c_cert: CertificateDer<'static>,
                         c_key: PrivateKeyDer<'static>| {
        let mut root_store = RootCertStore::empty();
        root_store.add(ca_der.clone()).unwrap();
        let roots = Arc::new(root_store);

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let webpki_server =
            WebPkiServerVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(&provider))
                .build()
                .unwrap();
        let server_verifier = Arc::new(SpiffeServerCertVerifier::new(
            webpki_server,
            SpiffeIdentity::parse(server_spiffe).unwrap(),
        ));
        let client_cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(server_verifier)
            .with_client_auth_cert(vec![c_cert], c_key)
            .unwrap();

        let webpki_client =
            WebPkiClientVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(&provider))
                .build()
                .unwrap();
        let client_verifier = Arc::new(SpiffeClientCertVerifier::new(
            webpki_client,
            vec![SpiffeIdentity::parse(client_spiffe).unwrap()],
        ));
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![s_cert], s_key)
            .unwrap();

        (Arc::new(client_cfg), Arc::new(server_cfg))
    };

    // 1. Handshake válido
    let (c, s) = build_configs(
        valid_server_cert.clone(),
        valid_server_key.clone_key(),
        valid_client_cert.clone(),
        valid_client_key.clone_key(),
    );
    run_memory_tls_handshake(c, s).expect("handshake mTLS SPIFFE válido deve suceder");

    // 2. Servidor com DER falsificado falha durante o handshake
    let (c, s) = build_configs(
        spoofed_server_cert,
        spoofed_server_key,
        valid_client_cert.clone(),
        valid_client_key.clone_key(),
    );
    assert!(
        run_memory_tls_handshake(c, s).is_err(),
        "certificado com bytes DER falsificados deve falhar no handshake"
    );

    // 3. Servidor com múltiplas URI SANs falha durante o handshake
    let (c, s) = build_configs(
        multi_uri_server_cert,
        multi_uri_server_key,
        valid_client_cert,
        valid_client_key,
    );
    assert!(
        run_memory_tls_handshake(c, s).is_err(),
        "certificado com múltiplas URI SANs deve falhar no handshake"
    );

    // 4. Cliente com SPIFFE ID não autorizado falha durante o handshake
    let (c, s) = build_configs(
        valid_server_cert,
        valid_server_key,
        rogue_client_cert,
        rogue_client_key,
    );
    assert!(
        run_memory_tls_handshake(c, s).is_err(),
        "cliente com SPIFFE ID não autorizado deve falhar no handshake"
    );
}

#[cfg(not(all(feature = "dev-synthetic-attestation", debug_assertions)))]
#[tokio::test]
async fn release_or_default_build_rejects_synthetic_ed25519_for_all_platforms() {
    let (pk, _sk) = generate_ml_dsa_65_keypair().expect("ml-dsa-65 keygen");
    let pk_bytes = pk.to_bytes();
    let pk_hex = hex::encode(pk_bytes);
    let root_sk = SigningKey::from_bytes(&[0x55; 32]);
    let root_pk_hex = hex::encode(root_sk.verifying_key().to_bytes());
    let measurement_hex = hex::encode([0xABu8; 48]);
    let report_data_hex = hex::encode(derive_enclave_report_data(&pk_bytes));

    for platform in [
        TeePlatform::Simulated,
        TeePlatform::AwsNitroEnclave,
        TeePlatform::HsmKms,
        TeePlatform::IntelTdx,
    ] {
        let att_msg =
            TeeAttestationEvidence::signing_bytes(platform, &measurement_hex, &report_data_hex);
        let att_sig = root_sk.sign(&att_msg);
        let attestation = TeeAttestationEvidence {
            platform,
            enclave_measurement_hex: measurement_hex.clone(),
            report_data_hex: report_data_hex.clone(),
            attestation_chain_sig_hex: hex::encode(att_sig.to_bytes()),
            tdx_quote_bytes: None,
        };
        let trust = PinnedEnclaveTrust {
            expected_platform: platform,
            expected_measurement_hex: measurement_hex.clone(),
            attestation_root_public_key_hex: root_pk_hex.clone(),
            pinned_public_key_hex: pk_hex.clone(),
            trusted_witnesses: vec![],
            witness_quorum_threshold: 1,
            expected_rtmr_hex: None,
            tdx_pccs_url: None,
            tdx_collateral_cache_dir: None,
            tdx_collateral_ttl_secs: None,
            tdx_offline_cache_only: false,
            require_hardware_tdx_quote: false,
        };

        let sync_err = attestation
            .verify(&trust)
            .expect_err("verify deve rejeitar atestação sintética Ed25519");
        assert!(
            matches!(sync_err, EvidenceVerifyError::AttestationFailed(_)),
            "esperado AttestationFailed em verify para {platform:?}, obtido {sync_err:?}"
        );

        let async_err = attestation
            .verify_async(&trust)
            .await
            .expect_err("verify_async deve rejeitar atestação sintética Ed25519");
        assert!(
            matches!(async_err, EvidenceVerifyError::AttestationFailed(_)),
            "esperado AttestationFailed em verify_async para {platform:?}, obtido {async_err:?}"
        );
    }
}

#[test]
fn f01_evidence_receipt_and_checkpoint_reject_unknown_fields() {
    use arkhe_evidence_verify::{
        record_leaf_digest, Blake3Mmr, EvidenceRecord, EvidentialReceipt, SignedCheckpoint,
        TdxAttestationVerification, TrustedWitness, WitnessCosignature, GENESIS_HASH, PROFILE_ID,
    };

    fn assert_rejects_unknown_field<T>(valid: &T, label: &str)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + std::fmt::Debug,
    {
        let mut val = serde_json::to_value(valid).expect("serialize valid fixture");
        // Round-trip válido deve suceder.
        let _: T = serde_json::from_value(val.clone())
            .unwrap_or_else(|e| panic!("{label}: JSON válido deveria desserializar: {e}"));

        val.as_object_mut()
            .unwrap_or_else(|| panic!("{label}: esperado objeto JSON"))
            .insert(
                "unexpected_f01_field".to_string(),
                serde_json::Value::Bool(true),
            );
        let err = serde_json::from_value::<T>(val).expect_err(&format!(
            "{label}: campo desconhecido deve ser rejeitado (F0.1)"
        ));
        let msg = err.to_string();
        assert!(
            msg.contains("unknown field"),
            "{label}: esperado erro de campo desconhecido, obtido: {msg}"
        );
    }

    let record = EvidenceRecord::build(
        0,
        b"f01-strict-schema".to_vec(),
        1_700_000_001,
        GENESIS_HASH,
    );
    assert_rejects_unknown_field(&record, "EvidenceRecord");

    let attestation = TeeAttestationEvidence {
        platform: TeePlatform::IntelTdx,
        enclave_measurement_hex: "aa".repeat(48),
        report_data_hex: "bb".repeat(64),
        attestation_chain_sig_hex: "cc".repeat(64),
        tdx_quote_bytes: None,
    };
    assert_rejects_unknown_field(&attestation, "TeeAttestationEvidence");

    let cosig = WitnessCosignature {
        witness_id: "witness-1".to_string(),
        public_key_hex: "11".repeat(32),
        signature_hex: "22".repeat(64),
    };
    assert_rejects_unknown_field(&cosig, "WitnessCosignature");

    let trusted_witness = TrustedWitness {
        witness_id: "witness-1".to_string(),
        public_key_hex: "11".repeat(32),
    };
    assert_rejects_unknown_field(&trusted_witness, "TrustedWitness");

    let trust = PinnedEnclaveTrust {
        expected_platform: TeePlatform::IntelTdx,
        expected_measurement_hex: "aa".repeat(48),
        attestation_root_public_key_hex: "33".repeat(32),
        pinned_public_key_hex: "44".repeat(32),
        trusted_witnesses: vec![trusted_witness],
        witness_quorum_threshold: 1,
        expected_rtmr_hex: None,
        tdx_pccs_url: None,
        tdx_collateral_cache_dir: None,
        tdx_collateral_ttl_secs: None,
        tdx_offline_cache_only: false,
        require_hardware_tdx_quote: false,
    };
    assert_rejects_unknown_field(&trust, "PinnedEnclaveTrust");

    let mut mmr = Blake3Mmr::new();
    let leaf_digest = record_leaf_digest(&record.mmr_leaf_bytes());
    mmr.push_leaf(leaf_digest);
    let mmr_root = mmr.root();
    let inclusion_proof = mmr.inclusion_proof(0).expect("inclusion proof");

    let checkpoint = SignedCheckpoint {
        tree_size: 1,
        mmr_root_hex: hex::encode(mmr_root),
        latest_record_hash_hex: hex::encode(record.hash),
        timestamp: record.timestamp,
        public_key_hex: "44".repeat(32),
        signature_hex: "55".repeat(64),
        attestation,
        witness_cosignatures: vec![cosig],
    };
    assert_rejects_unknown_field(&checkpoint, "SignedCheckpoint");

    let receipt = EvidentialReceipt {
        record,
        tree_size: 1,
        mmr_profile: PROFILE_ID.to_string(),
        mmr_root_hex: hex::encode(mmr_root),
        leaf_digest_hex: hex::encode(leaf_digest),
        inclusion_proof,
        checkpoint,
    };
    assert_rejects_unknown_field(&receipt, "EvidentialReceipt");

    // TeePlatform (enum) deve rejeitar variante/estrutura desconhecida.
    assert!(serde_json::from_str::<TeePlatform>(r#""UnknownPlatform""#).is_err());
    assert!(serde_json::from_str::<TeePlatform>(r#"{"IntelTdx":{"extra":1}}"#).is_err());

    // TdxAttestationVerification deve rejeitar campo desconhecido antes de campos ausentes.
    let tdx_err =
        serde_json::from_str::<TdxAttestationVerification>(r#"{"unexpected_f01_field":true}"#)
            .expect_err("TdxAttestationVerification deve rejeitar campo desconhecido (F0.1)");
    assert!(
        tdx_err.to_string().contains("unknown field"),
        "TdxAttestationVerification: esperado erro de campo desconhecido, obtido: {tdx_err}"
    );
}

#[test]
fn pqc_hybrid_mtls_negotiates_x25519mlkem768_and_strict_rejects_classical_downgrade() {
    use arkhe_evidence_verify::{PqcTlsMode, PqcTlsProfile, PQC_TRANSITION_DEADLINE_UTC};

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Arkhe PQC mTLS Test CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = CertificateDer::from(ca_cert.der().to_vec());
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let sign_leaf = |cn: &str, spiffe: &str| {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.subject_alt_names = vec![
            SanType::DnsName("localhost".try_into().unwrap()),
            SanType::URI(spiffe.try_into().unwrap()),
        ];
        let k = KeyPair::generate().unwrap();
        let c = p.signed_by(&k, &ca_issuer).unwrap();
        (
            CertificateDer::from(c.der().to_vec()),
            PrivateKeyDer::try_from(k.serialize_der()).unwrap(),
        )
    };

    let server_spiffe = "spiffe://arkhe.local/ns/evidence/sa/pqc-server";
    let client_spiffe = "spiffe://arkhe.local/ns/evidence/sa/pqc-client";
    let (srv_cert, srv_key) = sign_leaf("pqc-server", server_spiffe);
    let (cli_cert, cli_key) = sign_leaf("pqc-client", client_spiffe);

    let mut root_store = RootCertStore::empty();
    root_store.add(ca_der).unwrap();
    let roots = Arc::new(root_store);

    let build_pair = |client_profile: PqcTlsProfile,
                      server_profile: PqcTlsProfile|
     -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        let c_prov = client_profile.build_crypto_provider().unwrap();
        let webpki_srv =
            WebPkiServerVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(&c_prov))
                .build()
                .unwrap();
        let srv_verifier = Arc::new(SpiffeServerCertVerifier::new(
            webpki_srv,
            SpiffeIdentity::parse(server_spiffe).unwrap(),
        ));
        let client_cfg = ClientConfig::builder_with_provider(c_prov)
            .with_protocol_versions(client_profile.protocol_versions())
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(srv_verifier)
            .with_client_auth_cert(vec![cli_cert.clone()], cli_key.clone_key())
            .unwrap();

        let s_prov = server_profile.build_crypto_provider().unwrap();
        let webpki_cli =
            WebPkiClientVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(&s_prov))
                .build()
                .unwrap();
        let cli_verifier = Arc::new(SpiffeClientCertVerifier::new(
            webpki_cli,
            vec![SpiffeIdentity::parse(client_spiffe).unwrap()],
        ));
        let server_cfg = ServerConfig::builder_with_provider(s_prov)
            .with_protocol_versions(server_profile.protocol_versions())
            .unwrap()
            .with_client_cert_verifier(cli_verifier)
            .with_single_cert(vec![srv_cert.clone()], srv_key.clone_key())
            .unwrap();

        (Arc::new(client_cfg), Arc::new(server_cfg))
    };

    let drive_handshake = |c_cfg: Arc<ClientConfig>,
                           s_cfg: Arc<ServerConfig>|
     -> Result<(rustls::ProtocolVersion, rustls::NamedGroup), String> {
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut client = rustls::ClientConnection::new(c_cfg, server_name).unwrap();
        let mut server = rustls::ServerConnection::new(s_cfg).unwrap();
        let mut buf = Vec::new();
        for _ in 0..32 {
            buf.clear();
            let _ = client.write_tls(&mut buf);
            if !buf.is_empty() {
                server
                    .read_tls(&mut buf.as_slice())
                    .map_err(|e| format!("server read: {e}"))?;
                server
                    .process_new_packets()
                    .map_err(|e| format!("server process: {e}"))?;
            }
            buf.clear();
            let _ = server.write_tls(&mut buf);
            if !buf.is_empty() {
                client
                    .read_tls(&mut buf.as_slice())
                    .map_err(|e| format!("client read: {e}"))?;
                client
                    .process_new_packets()
                    .map_err(|e| format!("client process: {e}"))?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                let version = client
                    .protocol_version()
                    .ok_or_else(|| "versão TLS ausente".to_string())?;
                let group = client
                    .negotiated_key_exchange_group()
                    .ok_or_else(|| "grupo KEM negociado ausente".to_string())?
                    .name();
                return Ok((version, group));
            }
        }
        Err("handshake não convergiu".to_string())
    };

    // 1. Perfil padrão (PqcHybridTransition) negocia TLS 1.3 + X25519MLKEM768.
    let default_profile = PqcTlsProfile::default();
    assert_eq!(
        default_profile.transition_deadline_utc,
        PQC_TRANSITION_DEADLINE_UTC
    );
    let (c, s) = build_pair(default_profile, default_profile);
    let (ver, group) = drive_handshake(c, s).expect("handshake híbrido padrão deve suceder");
    assert_eq!(ver, rustls::ProtocolVersion::TLSv1_3);
    assert_eq!(group, rustls::NamedGroup::X25519MLKEM768);

    // 2. Perfil pqc_strict negocia TLS 1.3 + X25519MLKEM768 com peer híbrido.
    let (c, s) = build_pair(PqcTlsProfile::pqc_strict(), PqcTlsProfile::pqc_strict());
    let (ver, group) = drive_handshake(c, s).expect("handshake pqc_strict deve suceder");
    assert_eq!(ver, rustls::ProtocolVersion::TLSv1_3);
    assert_eq!(group, rustls::NamedGroup::X25519MLKEM768);

    // 3. Em modo pqc_strict, desabilitar o grupo híbrido falha explicitamente (fail-closed).
    let invalid_strict = PqcTlsProfile {
        mode: PqcTlsMode::PqcStrict,
        hybrid_kem_enabled: false,
        transition_deadline_utc: PQC_TRANSITION_DEADLINE_UTC,
    };
    assert!(
        invalid_strict.build_crypto_provider().is_err(),
        "pqc_strict com hybrid_kem_enabled=false deve falhar fechado"
    );

    // 4. Em modo pqc_strict, servidor rejeita cliente clássico (sem X25519MLKEM768).
    let classical_only = PqcTlsProfile {
        mode: PqcTlsMode::PqcHybridTransition,
        hybrid_kem_enabled: false,
        transition_deadline_utc: PQC_TRANSITION_DEADLINE_UTC,
    };
    let (c, s) = build_pair(classical_only, PqcTlsProfile::pqc_strict());
    assert!(
        drive_handshake(c, s).is_err(),
        "servidor pqc_strict deve rejeitar downgrade para cliente clássico sem X25519MLKEM768"
    );

    // 5. No período de transição (até 2028-01-01), servidor padrão interopera com cliente TLS 1.3 clássico.
    let (c, s) = build_pair(classical_only, PqcTlsProfile::default());
    let (ver, group) = drive_handshake(c, s)
        .expect("transição controlada até 2028-01-01 deve interoperar com TLS 1.3 clássico");
    assert_eq!(ver, rustls::ProtocolVersion::TLSv1_3);
    assert!(
        matches!(
            group,
            rustls::NamedGroup::X25519
                | rustls::NamedGroup::secp256r1
                | rustls::NamedGroup::secp384r1
        ),
        "grupo clássico inesperado na janela de transição: {group:?}"
    );
}
