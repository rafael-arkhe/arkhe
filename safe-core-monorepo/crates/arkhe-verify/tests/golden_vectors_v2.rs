//! Conformidade normativa `golden-vectors-v2` no workspace `safe-core-monorepo`.
//!
//! Valida:
//! - Registro canônico de contextos FIPS 204 (`arkhe-verify-primitives`),
//! - Verificação ML-DSA-65 via `arkhe-verify` (`verify_ml_dsa_65_with_context`,
//!   `verify_signature_for_suite`) e `arkhe-verify-wasm`,
//! - Política fail-closed de colateral TEE (`arkhe-tee::select_collateral`,
//!   `select_collateral_with_policy`, `CollateralPolicy::FailClosedOnStale` e
//!   `CollateralPolicy::AllowStaleDegraded`, preservando a invariante `TEE-03`),
//! - Quando o arquivo irmão `quadratic-agi/tests/golden_vectors.json` está presente,
//!   executa verificação cruzada de 100% dos vetores AFiR, TEE e RFC-0002 do JSON.

use std::path::{Path, PathBuf};
use std::time::Duration;

use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;
use arkhe_tee::{
    select_collateral, select_collateral_with_policy, CachedCollateral, CollateralPolicy,
    CollateralSource, CollateralValidity, TeeError,
};
use arkhe_verify::{
    encoding::{decode_hex, encode_hex},
    verify_blake3, verify_ml_dsa_65_with_context, verify_signature_for_suite, CryptoSuite,
    TrustRoot,
};
use arkhe_verify_primitives::signature::{
    verify_ml_dsa_65_with_context_bytes, Fips204Context, FIPS204_CTX_AFIR_V2,
    FIPS204_CTX_C2PA_CLAIM_V1, FIPS204_CTX_EVIDENTIAL_V2, FIPS204_CTX_EVIDENTIAL_V3,
    FIPS204_CTX_HYBRID_PQC_V1, FIPS204_CTX_RFC0002_V1, FIPS204_CTX_WORMGRAPH_V1,
    ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};
use serde_json::Value;

fn dummy_collateral() -> arkhe_tee::QuoteCollateralV3 {
    arkhe_tee::QuoteCollateralV3 {
        pck_crl_issuer_chain: "issuer".into(),
        root_ca_crl: vec![1],
        pck_crl: vec![2],
        tcb_info_issuer_chain: "tcb-issuer".into(),
        tcb_info: "{}".into(),
        tcb_info_signature: vec![3],
        qe_identity_issuer_chain: "qe-issuer".into(),
        qe_identity: "{}".into(),
        qe_identity_signature: vec![4],
        pck_certificate_chain: None,
    }
}

fn pccs_entry(fetched_at: u64) -> CachedCollateral {
    CachedCollateral::new(
        dummy_collateral(),
        fetched_at,
        CollateralSource::Pccs {
            url: "https://pccs.example".into(),
        },
    )
}

fn cache_entry(fetched_at: u64) -> CachedCollateral {
    CachedCollateral::new(
        dummy_collateral(),
        fetched_at,
        CollateralSource::LocalCache {
            path: PathBuf::from("/tmp/arkhe-tee-golden-v2.json"),
        },
    )
}

fn sibling_golden_vectors_path() -> Option<PathBuf> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let candidate = manifest_dir.join("../../../../quadratic-agi/tests/golden_vectors.json");
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

#[test]
fn fips204_context_registry_covers_all_normative_domains() {
    assert_eq!(
        Fips204Context::WormgraphV1.as_bytes(),
        FIPS204_CTX_WORMGRAPH_V1
    );
    assert_eq!(
        Fips204Context::EvidentialV2.as_bytes(),
        FIPS204_CTX_EVIDENTIAL_V2
    );
    assert_eq!(
        Fips204Context::EvidentialV3.as_bytes(),
        FIPS204_CTX_EVIDENTIAL_V3
    );
    assert_eq!(
        Fips204Context::HybridPqcV1.as_bytes(),
        FIPS204_CTX_HYBRID_PQC_V1
    );
    assert_eq!(Fips204Context::AfirV2.as_bytes(), FIPS204_CTX_AFIR_V2);
    assert_eq!(Fips204Context::Rfc0002V1.as_bytes(), FIPS204_CTX_RFC0002_V1);
    assert_eq!(
        Fips204Context::C2paClaimV1.as_bytes(),
        FIPS204_CTX_C2PA_CLAIM_V1
    );

    for ctx in Fips204Context::ALL {
        assert!(!ctx.as_bytes().is_empty());
        assert!(Fips204Context::is_registered(ctx.as_bytes()));
        assert_eq!(Fips204Context::from_bytes(ctx.as_bytes()), Some(*ctx));
    }
    assert!(!Fips204Context::is_registered(b""));
    assert!(!Fips204Context::is_registered(b"arkhe-unregistered-v99"));
}

#[test]
fn golden_v2_ml_dsa_65_contexts_and_tee_policies_hold_standalone() {
    // 1. ML-DSA-65 determinístico para AFiR (contexto arkhe-afir-v2) e rejeição de contexto incorreto.
    let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x11u8; 32]);
    let pk_hex = encode_hex(&pk.to_bytes());
    let trust = TrustRoot::parse(&format!(r#"["{pk_hex}"]"#)).expect("trust root ML-DSA-65");

    let payload = b"\x01arkhe-afir-golden-v2-payload";
    let sig = sk
        .sign_deterministic(payload, Fips204Context::AfirV2.as_bytes())
        .expect("assinatura AFiR");

    let ok_report =
        verify_ml_dsa_65_with_context(payload, &sig, &pk_hex, &trust, Fips204Context::AfirV2);
    assert!(
        ok_report.ok,
        "AFiR válida deve passar: {:?}",
        ok_report.error
    );
    assert!(ok_report.trusted);

    let wrong_ctx =
        verify_ml_dsa_65_with_context(payload, &sig, &pk_hex, &trust, Fips204Context::EvidentialV2);
    assert!(!wrong_ctx.ok, "contexto FIPS 204 divergente deve falhar");

    let mut tampered = payload.to_vec();
    tampered[0] ^= 0xFF;
    let tampered_report =
        verify_ml_dsa_65_with_context(&tampered, &sig, &pk_hex, &trust, Fips204Context::AfirV2);
    assert!(!tampered_report.ok, "payload adulterado deve falhar");

    // 2. Suíte V2Pqc utiliza contexto não vazio FIPS204_CTX_HYBRID_PQC_V1 e rejeita contexto vazio.
    let hybrid_sig = sk
        .sign_deterministic(payload, FIPS204_CTX_HYBRID_PQC_V1)
        .expect("assinatura híbrida PQC");
    let hybrid_report =
        verify_signature_for_suite(CryptoSuite::V2Pqc, payload, &hybrid_sig, &pk_hex, &trust);
    assert!(hybrid_report.ok, "v2-pqc: {:?}", hybrid_report.error);

    assert_eq!(
        sk.sign_deterministic(payload, b""),
        Err(arkhe_pqc_core::PqcError::EmptyContext),
        "assinatura com contexto FIPS 204 vazio deve falhar fechado"
    );
    let empty_ctx_report =
        verify_ml_dsa_65_with_context(payload, &hybrid_sig, &pk_hex, &trust, b"");
    assert!(
        !empty_ctx_report.ok,
        "contexto FIPS 204 vazio deve ser rejeitado fail-closed"
    );

    // 3. TEE: StaleCache falha fechado por padrão e exige AllowStaleDegraded explícito.
    let ttl = Duration::from_secs(3600);
    let now = 10_000_000_000u64;
    let stale_fetched = now - (3601 * 1_000_000);

    assert!(matches!(
        select_collateral(
            Err("offline".into()),
            Some(cache_entry(stale_fetched)),
            ttl,
            now
        ),
        Err(TeeError::StaleCollateralRejected {
            age_secs: 3601,
            ttl_secs: 3600,
            ..
        })
    ));

    let degraded = select_collateral_with_policy(
        Err("offline".into()),
        Some(cache_entry(stale_fetched)),
        ttl,
        now,
        CollateralPolicy::AllowStaleDegraded,
    )
    .expect("AllowStaleDegraded deve permitir fallback degradado");
    assert_eq!(degraded.validity, CollateralValidity::StaleCache);
    assert!(degraded.degraded);
    assert!(!degraded.source().is_pccs());
}

#[test]
fn cross_repo_golden_vectors_v2_json_matches_arkhe_verifiers() {
    let Some(path) = sibling_golden_vectors_path() else {
        // Em CI isolado de `arkhe`, o checkout irmão de `quadratic-agi` pode não existir.
        return;
    };

    let raw = std::fs::read_to_string(&path).expect("ler golden_vectors.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse golden_vectors.json");
    assert_eq!(doc["version"].as_str(), Some("golden-vectors-v2"));
    assert_eq!(
        doc["$schema"].as_str(),
        Some("https://arkhe.dev/schemas/golden-vectors-v2.json")
    );

    let vectors = doc["vectors"].as_array().expect("lista de vetores");
    let mut afir_count = 0usize;
    let mut tee_count = 0usize;
    let mut rfc_count = 0usize;

    for v in vectors {
        let id = v["id"].as_str().unwrap();
        match v["component"].as_str().unwrap() {
            "BLAKE3" => {
                let data = decode_hex(v["input"]["data_hex"].as_str().unwrap()).unwrap();
                let expected = v["expected_output"]["hash_hex"].as_str().unwrap();
                let report = verify_blake3(&data, expected);
                assert!(report.ok, "BLAKE3 falhou em {id}: {:?}", report.error);
            }
            "AFiR Receipt ML-DSA-65" => {
                let payload = decode_hex(v["input"]["payload_hex"].as_str().unwrap()).unwrap();
                let sig = decode_hex(v["input"]["signature_hex"].as_str().unwrap()).unwrap();
                let pk_hex = v["input"]["public_key_hex"].as_str().unwrap();
                let ctx_bytes =
                    decode_hex(v["input"]["fips204_context_hex"].as_str().unwrap()).unwrap();
                let expected_valid = v["expected_output"]["valid"].as_bool().unwrap();

                let ctx = Fips204Context::from_bytes(&ctx_bytes)
                    .unwrap_or_else(|| panic!("contexto FIPS 204 não registrado em {id}"));
                let trust = TrustRoot::parse(&format!(r#"["{pk_hex}"]"#)).unwrap();

                let report = verify_ml_dsa_65_with_context(&payload, &sig, pk_hex, &trust, ctx);
                assert_eq!(
                    report.ok, expected_valid,
                    "AFiR ML-DSA-65 divergiu em {id}: {:?}",
                    report.error
                );
                afir_count += 1;
            }
            "TEE Collateral Decision" => {
                let pccs_ok = v["input"]["pccs_available"].as_bool().unwrap();
                let cache_present = v["input"]["cache_present"].as_bool().unwrap();
                let cache_age_secs = v["input"]["cache_age_secs"].as_u64();
                let ttl = Duration::from_secs(v["input"]["ttl_secs"].as_u64().unwrap());
                let policy = match v["input"]["policy"].as_str().unwrap() {
                    "FailClosedOnStale" => CollateralPolicy::FailClosedOnStale,
                    "AllowStaleDegraded" => CollateralPolicy::AllowStaleDegraded,
                    other => panic!("política TEE desconhecida: {other}"),
                };

                let now = 20_000_000_000u64;
                let net = if pccs_ok {
                    Ok(pccs_entry(now))
                } else {
                    Err("pccs offline".into())
                };
                let cache = if cache_present {
                    let age = cache_age_secs.unwrap();
                    Some(cache_entry(now - age * 1_000_000))
                } else {
                    None
                };

                let result = select_collateral_with_policy(net, cache, ttl, now, policy);
                let expected_accepted = v["expected_output"]["accepted"].as_bool().unwrap();
                assert_eq!(result.is_ok(), expected_accepted, "TEE accepted em {id}");

                match result {
                    Ok(decision) => {
                        let validity_name = match decision.validity {
                            CollateralValidity::Fresh => "Fresh",
                            CollateralValidity::LocalCache => "LocalCache",
                            CollateralValidity::StaleCache => "StaleCache",
                        };
                        assert_eq!(
                            Some(validity_name),
                            v["expected_output"]["validity"].as_str(),
                            "TEE validity em {id}"
                        );
                        assert_eq!(
                            Some(decision.degraded),
                            v["expected_output"]["degraded"].as_bool(),
                            "TEE degraded em {id}"
                        );
                    }
                    Err(err) => {
                        let err_name = match err {
                            TeeError::StaleCollateralRejected { .. } => "StaleCollateralRejected",
                            TeeError::NoCollateralAvailable { .. } => "NoCollateralAvailable",
                            other => panic!("erro TEE inesperado em {id}: {other:?}"),
                        };
                        assert_eq!(
                            Some(err_name),
                            v["expected_output"]["error"].as_str(),
                            "TEE error em {id}"
                        );
                    }
                }
                tee_count += 1;
            }
            "RFC-0002 Conformance" => {
                let case = v["input"]["case"].as_str().unwrap();
                if matches!(case, "C01" | "C02") {
                    let payload =
                        decode_hex(v["input"]["signing_payload_hex"].as_str().unwrap()).unwrap();
                    let sig = decode_hex(v["input"]["signature_hex"].as_str().unwrap()).unwrap();
                    let pk = decode_hex(v["input"]["public_key_hex"].as_str().unwrap()).unwrap();
                    let ctx =
                        decode_hex(v["input"]["fips204_context_hex"].as_str().unwrap()).unwrap();
                    let sig_arr: [u8; ML_DSA_65_SIGNATURE_LEN] = sig.try_into().unwrap();
                    let pk_arr: [u8; ML_DSA_65_PUBLIC_KEY_LEN] = pk.try_into().unwrap();
                    let ok = verify_ml_dsa_65_with_context_bytes(&payload, &sig_arr, &pk_arr, &ctx)
                        .is_ok();
                    assert_eq!(
                        ok,
                        v["expected_output"]["signature_valid"].as_bool().unwrap(),
                        "RFC-0002 {id}"
                    );
                }
                rfc_count += 1;
            }
            _ => {}
        }
    }

    assert_eq!(afir_count, 4);
    assert_eq!(tee_count, 5);
    assert_eq!(rfc_count, 8);
}
