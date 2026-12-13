//! Formatação SARIF 2.1.0 para resultados de verificação de pacotes `.ovb`.
//!
//! Produz documentos compatíveis com GitHub Code Scanning e ferramentas de
//! auditoria CI que consomem o esquema oficial SARIF 2.1.0
//! (`https://json.schemastore.org/sarif-2.1.0.json`).

use arkhe_verify_wasm::OvbVerificationReport;
use serde_json::{json, Value};

/// URL canônica do esquema SARIF 2.1.0.
pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Versão SARIF emitida por este módulo.
pub const SARIF_VERSION: &str = "2.1.0";

const INFORMATION_URI: &str = "https://github.com/rafael-arkhe/arkhe";

struct RuleDef {
    id: &'static str,
    name: &'static str,
    short_description: &'static str,
}

const RULES: &[RuleDef] = &[
    RuleDef {
        id: "OVB001",
        name: "OvbZipParse",
        short_description:
            "Estrutura ZIP do pacote .ovb inválida ou fora dos limites de segurança.",
    },
    RuleDef {
        id: "OVB002",
        name: "OvbManifestCbor",
        short_description: "Manifesto CBOR determinístico (RFC 8949 §4.2) inválido ou incompleto.",
    },
    RuleDef {
        id: "OVB003",
        name: "OvbMlDsa65Signature",
        short_description: "Assinatura ML-DSA-65 (FIPS 204) do manifesto inválida.",
    },
    RuleDef {
        id: "OVB003-TRUST",
        name: "OvbUntrustedSigner",
        short_description: "Chave pública ML-DSA-65 do signatário não autorizada no trust root.",
    },
    RuleDef {
        id: "OVB004",
        name: "OvbBundleId",
        short_description: "Bundle ID BLAKE3 calculado diverge do declarado no manifesto.",
    },
    RuleDef {
        id: "OVB005",
        name: "OvbFileIntegrity",
        short_description: "Integridade BLAKE3 dos arquivos do pacote .ovb violada.",
    },
    RuleDef {
        id: "OVB006",
        name: "OvbPinnedWasm",
        short_description: "Artefato wasm/verify.wasm inválido ou com digest BLAKE3 divergente.",
    },
    RuleDef {
        id: "OVB007",
        name: "OvbExecutionPolicy",
        short_description: "Política de execução policy.cbor inválida ou não satisfeita.",
    },
    RuleDef {
        id: "OVB008",
        name: "OvbAfirReceipts",
        short_description:
            "Um ou mais recibos AFiR falharam na verificação de assinatura ou integridade.",
    },
    RuleDef {
        id: "OVB009",
        name: "OvbMmrConsistency",
        short_description: "Picos ou raiz MMR recalculados divergem do histórico selado.",
    },
    RuleDef {
        id: "OVB010",
        name: "OvbFinalVerdict",
        short_description: "Pacote .ovb rejeitado no veredito fail-closed.",
    },
    RuleDef {
        id: "OVB-IO",
        name: "OvbInputError",
        short_description: "Erro de leitura ou entrada ao abrir o pacote .ovb.",
    },
];

/// Item de entrada para montagem de um relatório SARIF 2.1.0 em lote.
#[derive(Debug, Clone)]
pub struct SarifBundleOutcome<'a> {
    /// Caminho ou URI do pacote `.ovb` verificado.
    pub uri: &'a str,
    /// Relatório estruturado de verificação (`None` quando houve erro de leitura).
    pub report: Option<&'a OvbVerificationReport>,
    /// Mensagem de erro de I/O quando `report` é `None`.
    pub io_error: Option<&'a str>,
}

/// Constrói um documento JSON SARIF 2.1.0 a partir dos resultados de verificação
/// de um ou mais pacotes `.ovb`.
///
/// Pacotes aprovados são listados em `runs[0].artifacts` sem gerar alertas em
/// `runs[0].results`. Cada fase reprovada (ou falha específica de signatário não
/// confiável `3.6`) produz um resultado com severidade `"error"` apontando para
/// o arquivo `.ovb` correspondente.
#[must_use]
pub fn build_sarif_report(outcomes: &[SarifBundleOutcome<'_>], tool_version: &str) -> Value {
    let rules_json: Vec<Value> = RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.short_description },
                "defaultConfiguration": { "level": "error" }
            })
        })
        .collect();

    let mut artifacts_json: Vec<Value> = Vec::with_capacity(outcomes.len());
    let mut results_json: Vec<Value> = Vec::new();
    let mut all_ok = true;

    for outcome in outcomes {
        artifacts_json.push(json!({
            "location": { "uri": outcome.uri }
        }));

        if let Some(io_err) = outcome.io_error {
            all_ok = false;
            results_json.push(json!({
                "ruleId": "OVB-IO",
                "level": "error",
                "message": { "text": io_err },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": outcome.uri }
                    }
                }]
            }));
            continue;
        }

        let Some(report) = outcome.report else {
            continue;
        };

        if report.ok {
            continue;
        }
        all_ok = false;

        let mut emitted_for_bundle = false;
        for phase in &report.phases {
            if phase.ok || phase.number == 10 {
                continue;
            }

            // Destaca explicitamente a falha de trust root (check 3.6) com regra dedicada.
            let trust_check_failed =
                phase.number == 3 && phase.checks.iter().any(|c| c.id == "3.6" && !c.ok);

            let rule_id = if trust_check_failed {
                "OVB003-TRUST".to_string()
            } else {
                format!("OVB{:03}", phase.number)
            };

            let detail = if trust_check_failed {
                phase
                    .checks
                    .iter()
                    .find(|c| c.id == "3.6" && !c.ok)
                    .and_then(|c| c.detail.clone())
                    .unwrap_or_else(|| {
                        "signatário não confiável: chave pública ML-DSA-65 ausente do trust root"
                            .to_string()
                    })
            } else {
                phase
                    .error
                    .clone()
                    .unwrap_or_else(|| format!("falha na fase {}", phase.label))
            };

            results_json.push(json!({
                "ruleId": rule_id,
                "level": "error",
                "message": { "text": format!("{}: {}", phase.label, detail) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": outcome.uri }
                    }
                }],
                "properties": {
                    "phase": phase.key,
                    "phaseNumber": phase.number,
                    "passedChecks": phase.passed_checks,
                    "totalChecks": phase.total_checks,
                    "bundleId": report.metadata.bundle_id,
                }
            }));
            emitted_for_bundle = true;
        }

        if !emitted_for_bundle {
            results_json.push(json!({
                "ruleId": "OVB010",
                "level": "error",
                "message": {
                    "text": report
                        .error
                        .as_deref()
                        .unwrap_or("pacote .ovb rejeitado na verificação")
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": outcome.uri }
                    }
                }]
            }));
        }
    }

    json!({
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "arkhe",
                    "version": tool_version,
                    "informationUri": INFORMATION_URI,
                    "rules": rules_json
                }
            },
            "artifacts": artifacts_json,
            "results": results_json,
            "invocations": [{
                "executionSuccessful": all_ok
            }]
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        build_demo_ovb_bundle, tamper_ovb_receipt_byte, verify_ovb_bundle_with_trust_root,
        TrustRoot,
    };

    #[test]
    fn sarif_report_has_valid_2_1_0_structure_for_pass_and_fail() {
        let valid_bytes = build_demo_ovb_bundle(4, 2026).expect("build demo");
        let tampered_bytes = tamper_ovb_receipt_byte(&valid_bytes, 1).expect("tamper");
        let (demo_pk, _) = arkhe_verify_wasm::pqc::deterministic_mldsa65_keypair(2026);
        let trusted_root = TrustRoot::parse(&format!(
            "[\"{}\"]",
            arkhe_verify_wasm::encoding::encode_hex(&demo_pk)
        ))
        .expect("parse demo trust root");

        let ok_report = verify_ovb_bundle_with_trust_root(&valid_bytes, Some(&trusted_root));
        assert!(ok_report.ok);
        let bad_report = verify_ovb_bundle_with_trust_root(&tampered_bytes, Some(&trusted_root));
        let untrusted_report = verify_ovb_bundle_with_trust_root(&valid_bytes, None);
        assert!(!untrusted_report.ok);

        let sarif = build_sarif_report(
            &[
                SarifBundleOutcome {
                    uri: "dist/ok.ovb",
                    report: Some(&ok_report),
                    io_error: None,
                },
                SarifBundleOutcome {
                    uri: "dist/tampered.ovb",
                    report: Some(&bad_report),
                    io_error: None,
                },
                SarifBundleOutcome {
                    uri: "dist/untrusted.ovb",
                    report: Some(&untrusted_report),
                    io_error: None,
                },
            ],
            "0.1.0",
        );

        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["$schema"], SARIF_SCHEMA_URI);
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "arkhe");
        assert_eq!(sarif["runs"][0]["artifacts"].as_array().unwrap().len(), 3);
        assert_eq!(
            sarif["runs"][0]["invocations"][0]["executionSuccessful"],
            false
        );

        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert!(results.iter().any(|r| r["ruleId"] == "OVB005"));
        assert!(results.iter().any(|r| r["ruleId"] == "OVB003-TRUST"));
        assert!(!results.iter().any(
            |r| r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "dist/ok.ovb"
        ));
    }
}
