//! Verificação de um modelo **GGUF**: o cabeçalho, o digest e a ligação a uma
//! atestação existente.
//!
//! É o caminho crítico do plano — dado um modelo em bytes, responder três
//! perguntas, cada uma com o seu próprio campo de veredito:
//!
//! 1. **O cabeçalho é estruturalmente válido?** ([`parse_header`]) — magic
//!    `GGUF`, versão interpretável, contagem de tensores e de pares
//!    chave-valor presentes.
//! 2. **Qual é o digest do modelo?** ([`model_digest`], [`verify_model_digest`])
//!    — SHA-256 sobre os bytes, para conferência contra um esperado.
//! 3. **Uma atestação existente liga este modelo ao log?**
//!    ([`verify_model_attestation`]) — o digest do modelo é o que o *subject*
//!    da atestação amarra, e o pipeline completo roda sobre ela.
//!
//! # Só bytes, nunca caminhos
//!
//! **Toda a API opera sobre `&[u8]`.** Não há um `Path`, nem `std::fs`, nem
//! qualquer I/O neste módulo — quem lê o arquivo é quem chama. Não é uma
//! preferência de estilo: o core de verificação vive em
//! `arkhe-verify-wasm`, compila para `wasm32-unknown-unknown`, e uma API que
//! recebesse um caminho não teria como funcionar do outro lado da mesma
//! fachada.
//!
//! # O que cada parte reusa
//!
//! Nada de criptografia, de decodificação ou de pipeline é reimplementado
//! aqui:
//!
//! | Parte | Reusa |
//! |:---|:---|
//! | conferência do digest | [`crate::facade::verify_sha256`] (`facade.rs:51`) |
//! | digest calculado | `arkhe_verify_wasm::sha256_hex` — a mesma primitiva que a fachada usa em `facade.rs:56` |
//! | pipeline da atestação | [`crate::facade::verify_attestation`] (`facade.rs:155`) |
//! | decodificação do payload | `arkhe_verify_wasm::encoding::decode_base64` (`encoding.rs:58` do core) |
//! | hex do magic inválido | `arkhe_verify_wasm::encoding::encode_hex` (`encoding.rs:53` do core) |
//!
//! O único código novo é o **leitor do cabeçalho** — 24 bytes — e a costura
//! entre as três perguntas.
//!
//! # O que este módulo **não** prova
//!
//! Vale ser explícito, porque "verificar um modelo GGUF" soa a mais do que
//! isto:
//!
//! - **O cabeçalho válido não é um modelo válido.** O leitor confere 24 bytes
//!   de estrutura: magic, versão, dois contadores. Ele **não** lê os pares
//!   chave-valor, não lê os descritores de tensor, não valida o alinhamento e
//!   não olha um byte do bloco de dados. Um arquivo com cabeçalho correto
//!   seguido de lixo passa em [`parse_header`] — e é por isso que o veredito
//!   completo de [`verify_model_digest`] não é o cabeçalho sozinho.
//! - **Quem identifica os bytes é o digest**, não o cabeçalho. O cabeçalho diz
//!   "isto se parece com um GGUF"; o digest diz *qual* arquivo é. A conferência
//!   contra um esperado é a afirmação forte; a leitura do cabeçalho é o
//!   diagnóstico que explica uma recusa.
//! - **Não há verificação de quantização, de tensor, nem de integridade dos
//!   pesos.** Nada disso está no core, e inventar aqui seria uma segunda
//!   implementação de verificação fora dele.
//!
//! # O leitor do cabeçalho segue o de referência
//!
//! O layout é o que `llama.cpp/ggml/include/gguf.h` documenta (magic de 4
//! bytes, versão `u32`, número de tensores, número de pares chave-valor) e o
//! que `llama.cpp/ggml/src/gguf.cpp` lê de fato. Duas decisões vêm de lá, e não
//! de invenção própria:
//!
//! - Os contadores são lidos como **`i64`** e um valor negativo é **recusado
//!   com causa** (`gguf.cpp` rejeita `n_tensors < 0`), em vez de ser
//!   reinterpretado como um `u64` gigante. O relatório traz `u64` só depois da
//!   validação.
//! - Uma versão com a metade alta preenchida (`0x03000000`) é diagnosticada
//!   como **endianness trocada**, que é exatamente o que o leitor de referência
//!   faz ao encontrar `version & 0x0000FFFF == 0`.
//!
//! Versões interpretadas: **2 e 3** ([`SUPPORTED_VERSIONS`]). A 1 é
//! explicitamente recusada pelo leitor de referência ("GGUFv1 is no longer
//! supported") e a 4+ está acima do que ele suporta; esta casca recusa as duas
//! com causa, em vez de tentar adivinhar um layout.

use std::io::{self, Read};

use serde::{Deserialize, Serialize};

use arkhe_verify_primitives::gguf::{
    parse_gguf_header, GgufHeaderError, GGUF_HEADER_LEN, GGUF_MAGIC as PRIMITIVE_GGUF_MAGIC,
    GGUF_SUPPORTED_VERSIONS,
};
use arkhe_verify_primitives::signature::verify_ed25519_strict;
use arkhe_verify_wasm::encoding::{decode_base64, decode_hex, encode_hex};
use arkhe_verify_wasm::{
    sha256_bytes, sha256_hex, verify_parsed_attestation_inner, verify_sha256_digest, Attestation,
    AttestationReport, CryptoSuite, TrustRoot, VerifyError, SHA256_LEN,
};

use crate::facade::verify_sha256;
use crate::report::Sha256Report;

#[path = "gguf_stream.rs"]
mod gguf_stream;

use gguf_stream::{read_kv_entry, HashingReader, KvStep};

/// O magic de um arquivo GGUF: `GGUF`, quatro bytes.
pub const GGUF_MAGIC: [u8; 4] = PRIMITIVE_GGUF_MAGIC;

/// O tamanho do cabeçalho: magic (4) + versão (4) + dois contadores (8 + 8).
pub const HEADER_LEN: usize = GGUF_HEADER_LEN;

/// As versões de GGUF cujo cabeçalho esta casca interpreta.
///
/// São as que têm os contadores como inteiros de 64 bits nos deslocamentos 8 e
/// 16. Ver a nota de versões no topo do módulo: a 1 não é interpretada (o
/// leitor de referência a recusa) e nada acima da 3 é.
pub const SUPPORTED_VERSIONS: [u32; 2] = GGUF_SUPPORTED_VERSIONS;

/// Separador de domínio para assinatura de artefatos GGUF (vincula o digest SHA-256 do modelo).
pub const GGUF_SIGNATURE_DOMAIN: &[u8] = b"arkhe-gguf-artifact-v1";

/// Contexto FIPS 204 canônico não vazio para verificação ML-DSA-65 de artefatos GGUF.
pub const GGUF_FIPS204_CONTEXT: &[u8] = b"arkhe-gguf-pqc-v1";

/// Algoritmo de assinatura suportado para verificação de artefatos GGUF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GgufSignatureAlgorithm {
    /// Assinatura clássica Ed25519 (permitida apenas sob política legada pré-2028).
    #[serde(rename = "ED25519")]
    Ed25519,
    /// Assinatura pós-quântica pura NIST FIPS 204 ML-DSA-65.
    #[serde(rename = "ML_DSA_65")]
    MlDsa65,
    /// Assinatura híbrida fail-closed exigindo Ed25519 + ML-DSA-65 simultaneamente.
    #[serde(rename = "HYBRID_ED25519_ML_DSA_65")]
    HybridEd25519MlDsa65,
}

impl GgufSignatureAlgorithm {
    /// Nome canônico do algoritmo de assinatura GGUF.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ED25519",
            Self::MlDsa65 => "ML_DSA_65",
            Self::HybridEd25519MlDsa65 => "HYBRID_ED25519_ML_DSA_65",
        }
    }
}

/// Política pós-quântica aplicada à verificação de assinaturas e atestações GGUF.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GgufPqcPolicy {
    /// Modo legado pré-2028: aceita `ED25519`, `ML_DSA_65` e `HYBRID_ED25519_ML_DSA_65`.
    LegacyAllowEd25519,
    /// Modo PQC estrito (padrão pós-2027): rejeita `ED25519` isolado em modo fail-closed.
    #[default]
    PqcStrict,
}

/// Envelope desacoplado de assinatura criptográfica para um artefato de modelo GGUF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GgufArtifactSignature {
    /// Algoritmo declarado (`ED25519`, `ML_DSA_65` ou `HYBRID_ED25519_ML_DSA_65`).
    pub algorithm: GgufSignatureAlgorithm,
    /// Digest SHA-256 esperado do modelo GGUF em hex minúsculo.
    pub model_sha256_hex: String,
    /// Chave pública Ed25519 em hex (obrigatória em `ED25519` e `HYBRID_ED25519_ML_DSA_65`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_public_key_hex: Option<String>,
    /// Assinatura Ed25519 em hex (obrigatória em `ED25519` e `HYBRID_ED25519_ML_DSA_65`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_signature_hex: Option<String>,
    /// Chave pública ML-DSA-65 em hex (obrigatória em `ML_DSA_65` e `HYBRID_ED25519_ML_DSA_65`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_65_public_key_hex: Option<String>,
    /// Assinatura ML-DSA-65 em hex (obrigatória em `ML_DSA_65` e `HYBRID_ED25519_ML_DSA_65`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_65_signature_hex: Option<String>,
    /// Contexto FIPS 204 não vazio (obrigatório em `ML_DSA_65` e `HYBRID_ED25519_ML_DSA_65`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fips204_context: Option<String>,
}

/// Conjunto explícito de chaves públicas confiáveis para verificação de artefatos GGUF.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GgufTrustedKeys {
    /// Chaves públicas Ed25519 confiáveis (32 bytes cada).
    pub ed25519_keys: Vec<[u8; 32]>,
    /// Chaves públicas ML-DSA-65 confiáveis (1952 bytes cada).
    pub ml_dsa_65_keys: Vec<Vec<u8>>,
}

/// Veredito estruturado da verificação híbrida/PQC de assinatura de um artefato GGUF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GgufSignatureReport {
    /// `true` somente se cabeçalho, digest, política PQC e todas as assinaturas exigidas passaram.
    pub ok: bool,
    /// Algoritmo avaliado.
    pub algorithm: GgufSignatureAlgorithm,
    /// Veredito do cabeçalho GGUF de 24 bytes.
    pub header: GgufHeaderReport,
    /// Digest SHA-256 calculado sobre os bytes do modelo, em hex.
    pub model_digest_hex: String,
    /// Resultado da verificação Ed25519 (`Some(true/false)` quando exigida, `None` em `ML_DSA_65`).
    pub ed25519_ok: Option<bool>,
    /// Resultado da verificação ML-DSA-65 (`Some(true/false)` quando exigida, `None` em `ED25519`).
    pub ml_dsa_65_ok: Option<bool>,
    /// Causa da recusa fail-closed, ou `None` quando `ok == true`.
    pub error: Option<String>,
}

/// Constrói o subject canônico assinado para um artefato GGUF a partir de seu digest SHA-256.
pub fn gguf_signature_subject(model_digest: &[u8; SHA256_LEN]) -> Vec<u8> {
    let mut subject = Vec::with_capacity(GGUF_SIGNATURE_DOMAIN.len() + SHA256_LEN);
    subject.extend_from_slice(GGUF_SIGNATURE_DOMAIN);
    subject.extend_from_slice(model_digest);
    subject
}

fn verify_gguf_ed25519_component(
    subject: &[u8],
    pk_hex: Option<&str>,
    sig_hex: Option<&str>,
    trusted_keys: &GgufTrustedKeys,
) -> Result<(), String> {
    let pk_str = pk_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "chave pública Ed25519 ausente na assinatura GGUF".to_string())?;
    let sig_str = sig_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "assinatura Ed25519 ausente na assinatura GGUF".to_string())?;
    let pk_bytes =
        decode_hex(pk_str).map_err(|e| format!("chave pública Ed25519 inválida: {e}"))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "chave pública Ed25519 deve ter 32 bytes".to_string())?;
    if !trusted_keys.ed25519_keys.contains(&pk_arr) {
        return Err("chave pública Ed25519 não pertence ao conjunto confiável GGUF".to_string());
    }
    let sig_bytes = decode_hex(sig_str).map_err(|e| format!("assinatura Ed25519 inválida: {e}"))?;
    verify_ed25519_strict(subject, &sig_bytes, &pk_arr)
        .map_err(|e| format!("verificação Ed25519 GGUF falhou: {e:?}"))
}

fn verify_gguf_ml_dsa_65_component(
    subject: &[u8],
    pk_hex: Option<&str>,
    sig_hex: Option<&str>,
    fips204_context: Option<&str>,
    trusted_keys: &GgufTrustedKeys,
) -> Result<(), String> {
    let ctx_str = fips204_context.ok_or_else(|| {
        "contexto FIPS 204 obrigatório ausente para assinatura PQC GGUF".to_string()
    })?;
    if ctx_str.trim().is_empty() {
        return Err("contexto FIPS 204 vazio é proibido (fail-closed)".to_string());
    }
    if ctx_str.as_bytes() != GGUF_FIPS204_CONTEXT {
        return Err(format!(
            "contexto FIPS 204 não autorizado para GGUF: '{ctx_str}'"
        ));
    }
    let pk_str = pk_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "chave pública ML-DSA-65 ausente na assinatura GGUF".to_string())?;
    let sig_str = sig_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "assinatura ML-DSA-65 ausente na assinatura GGUF".to_string())?;
    let pk_bytes =
        decode_hex(pk_str).map_err(|e| format!("chave pública ML-DSA-65 inválida: {e}"))?;
    if pk_bytes.len() != arkhe_pqc_core::ML_DSA_65_PK_LEN {
        return Err(format!(
            "chave pública ML-DSA-65 deve ter {} bytes (recebido {})",
            arkhe_pqc_core::ML_DSA_65_PK_LEN,
            pk_bytes.len()
        ));
    }
    if !trusted_keys
        .ml_dsa_65_keys
        .iter()
        .any(|k| k.as_slice() == pk_bytes.as_slice())
    {
        return Err("chave pública ML-DSA-65 não pertence ao conjunto confiável GGUF".to_string());
    }
    let sig_bytes =
        decode_hex(sig_str).map_err(|e| format!("assinatura ML-DSA-65 inválida: {e}"))?;
    arkhe_pqc_core::verify_ml_dsa_65(&pk_bytes, subject, &sig_bytes, GGUF_FIPS204_CONTEXT)
        .map_err(|e| format!("verificação ML-DSA-65 GGUF falhou: {e}"))
}

/// Verifica uma assinatura de artefato GGUF (`HYBRID_ED25519_ML_DSA_65`, `ML_DSA_65` ou
/// `ED25519` legado) em modo fail-closed sob a [`GgufPqcPolicy`] especificada.
pub fn verify_gguf_signature(
    model: &[u8],
    signature: &GgufArtifactSignature,
    trusted_keys: &GgufTrustedKeys,
    policy: GgufPqcPolicy,
) -> GgufSignatureReport {
    let header = parse_header(model);
    let model_digest = sha256_bytes(model);
    let model_digest_hex = encode_hex(&model_digest);

    if !header.ok {
        let err = header
            .error
            .clone()
            .unwrap_or_else(|| "cabeçalho GGUF inválido".to_string());
        return GgufSignatureReport {
            ok: false,
            algorithm: signature.algorithm,
            header,
            model_digest_hex,
            ed25519_ok: None,
            ml_dsa_65_ok: None,
            error: Some(err),
        };
    }

    if let Err(err) = verify_sha256_digest(&model_digest, &signature.model_sha256_hex) {
        return GgufSignatureReport {
            ok: false,
            algorithm: signature.algorithm,
            header,
            model_digest_hex,
            ed25519_ok: None,
            ml_dsa_65_ok: None,
            error: Some(format!("digest SHA-256 do modelo GGUF diverge: {err}")),
        };
    }

    let subject = gguf_signature_subject(&model_digest);

    match signature.algorithm {
        GgufSignatureAlgorithm::Ed25519 => {
            if policy == GgufPqcPolicy::PqcStrict {
                return GgufSignatureReport {
                    ok: false,
                    algorithm: signature.algorithm,
                    header,
                    model_digest_hex,
                    ed25519_ok: Some(false),
                    ml_dsa_65_ok: None,
                    error: Some(
                        "downgrade clássico ED25519 rejeitado sob política pqc_strict (fail-closed)"
                            .to_string(),
                    ),
                };
            }
            match verify_gguf_ed25519_component(
                &subject,
                signature.ed25519_public_key_hex.as_deref(),
                signature.ed25519_signature_hex.as_deref(),
                trusted_keys,
            ) {
                Ok(()) => GgufSignatureReport {
                    ok: true,
                    algorithm: signature.algorithm,
                    header,
                    model_digest_hex,
                    ed25519_ok: Some(true),
                    ml_dsa_65_ok: None,
                    error: None,
                },
                Err(err) => GgufSignatureReport {
                    ok: false,
                    algorithm: signature.algorithm,
                    header,
                    model_digest_hex,
                    ed25519_ok: Some(false),
                    ml_dsa_65_ok: None,
                    error: Some(err),
                },
            }
        }
        GgufSignatureAlgorithm::MlDsa65 => {
            match verify_gguf_ml_dsa_65_component(
                &subject,
                signature.ml_dsa_65_public_key_hex.as_deref(),
                signature.ml_dsa_65_signature_hex.as_deref(),
                signature.fips204_context.as_deref(),
                trusted_keys,
            ) {
                Ok(()) => GgufSignatureReport {
                    ok: true,
                    algorithm: signature.algorithm,
                    header,
                    model_digest_hex,
                    ed25519_ok: None,
                    ml_dsa_65_ok: Some(true),
                    error: None,
                },
                Err(err) => GgufSignatureReport {
                    ok: false,
                    algorithm: signature.algorithm,
                    header,
                    model_digest_hex,
                    ed25519_ok: None,
                    ml_dsa_65_ok: Some(false),
                    error: Some(err),
                },
            }
        }
        GgufSignatureAlgorithm::HybridEd25519MlDsa65 => {
            let ed_res = verify_gguf_ed25519_component(
                &subject,
                signature.ed25519_public_key_hex.as_deref(),
                signature.ed25519_signature_hex.as_deref(),
                trusted_keys,
            );
            let ml_res = verify_gguf_ml_dsa_65_component(
                &subject,
                signature.ml_dsa_65_public_key_hex.as_deref(),
                signature.ml_dsa_65_signature_hex.as_deref(),
                signature.fips204_context.as_deref(),
                trusted_keys,
            );
            let ed_ok = ed_res.is_ok();
            let ml_ok = ml_res.is_ok();
            let ok = ed_ok && ml_ok;
            let error = ed_res.err().or_else(|| ml_res.err());
            GgufSignatureReport {
                ok,
                algorithm: signature.algorithm,
                header,
                model_digest_hex,
                ed25519_ok: Some(ed_ok),
                ml_dsa_65_ok: Some(ml_ok),
                error,
            }
        }
    }
}

/// Verifica atestação de modelo GGUF aplicando a política PQC [`GgufPqcPolicy`].
///
/// Sob [`GgufPqcPolicy::PqcStrict`], atestações legadas `v1-classic` (Ed25519)
/// são rejeitadas em modo fail-closed.
pub fn verify_model_attestation_with_policy(
    model: &[u8],
    attestation_json: &str,
    trust_root: &TrustRoot,
    policy: GgufPqcPolicy,
) -> GgufAttestationReport {
    let mut report = verify_model_attestation(model, attestation_json, trust_root);
    if policy == GgufPqcPolicy::PqcStrict && report.attestation.suite == CryptoSuite::V1Classic {
        report.ok = false;
        report.error = Some(
            "política pqc_strict rejeita atestação GGUF legada v1-classic (Ed25519) em modo fail-closed"
                .to_string(),
        );
    }
    report
}

/// O veredito de [`parse_header`]: o cabeçalho lido campo a campo.
///
/// Cada campo é um `Option` porque o leitor é **incremental**: um arquivo
/// truncado reporta exatamente os campos cujos bytes estavam presentes, e
/// `None` para o primeiro que faltou. É a mesma escolha de
/// [`crate::report::Sha256Report`], que reporta o digest calculado mesmo
/// quando o esperado é inválido — o dado que existe não é escondido pela
/// falha.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GgufHeaderReport {
    /// `true` somente se o cabeçalho inteiro é válido: magic correto, versão
    /// interpretável e os dois contadores presentes e não negativos.
    pub ok: bool,
    /// `true` se os quatro primeiros bytes são `GGUF`.
    pub magic_ok: bool,
    /// Quantos bytes o chamador entregou — a aritmética do truncamento fica
    /// visível aqui, sem precisar deduzir do erro.
    pub available_bytes: usize,
    /// A versão declarada, se os bytes dela estavam presentes.
    pub version: Option<u32>,
    /// O número de tensores, se presente e não negativo.
    pub tensor_count: Option<u64>,
    /// O número de pares chave-valor, se presente e não negativo.
    pub metadata_kv_count: Option<u64>,
    /// A causa da recusa, ou `None` se passou.
    pub error: Option<String>,
}

/// O veredito de [`verify_model_digest`]: o digest do modelo **e** o
/// cabeçalho, em campos separados.
///
/// Os dois fatos não se implicam: um arquivo pode ter o digest esperado e o
/// cabeçalho truncado (o caso do `arkhe.gguf` real, de 16 bytes). Quem chama
/// vê qual dos dois falhou em vez de um `false` só.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GgufModelReport {
    /// `true` somente se o cabeçalho é válido **e** o digest declarado confere.
    pub ok: bool,
    /// O cabeçalho lido dos mesmos bytes.
    pub header: GgufHeaderReport,
    /// O veredito de [`crate::facade::verify_sha256`] sobre os bytes do modelo
    /// e o digest declarado.
    pub sha256: Sha256Report,
}

/// O veredito de [`verify_model_attestation`]: a atestação liga *este* modelo?
///
/// Quatro fatos independentes, cada um no seu campo: o cabeçalho do modelo, a
/// conferência do digest declarado, a identidade dos bytes do payload e o
/// pipeline da atestação nas suas quatro etapas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GgufAttestationReport {
    /// `true` somente se o cabeçalho é válido, o digest declarado confere, os
    /// bytes do payload **são** os do modelo e o pipeline da atestação passa
    /// inteiro.
    pub ok: bool,
    /// O cabeçalho lido dos bytes do modelo.
    pub header: GgufHeaderReport,
    /// O digest SHA-256 calculado dos bytes do modelo, em hex.
    ///
    /// Quando [`Self::link`] existe, ele é igual a `link.computed_hex` por
    /// construção — os dois vêm do mesmo cálculo —, e existe separado para que
    /// o digest apareça mesmo quando a atestação não é JSON.
    pub model_digest_hex: String,
    /// O digest que a atestação declara para o seu payload
    /// (`payload_sha256_hex`), se a atestação interpretou.
    pub declared_payload_digest_hex: Option<String>,
    /// A conferência do digest do modelo contra o declarado pela atestação —
    /// [`crate::facade::verify_sha256`]. `None` se a atestação não interpretou.
    pub link: Option<Sha256Report>,
    /// `true` se decodificar `payload_b64` produz **exatamente** os bytes do
    /// modelo. É a checagem sem digest: identidade de bytes, não concordância
    /// de hashes.
    pub payload_is_model: bool,
    /// Modo de vinculação utilizado (`full_payload` até 256 MiB ou
    /// `streaming_digest` para modelos maiores).
    pub binding_mode: GgufBindingMode,
    /// O relatório do core, sem tradução — o mesmo que
    /// [`crate::facade::verify_attestation`] devolve.
    pub attestation: AttestationReport,
    /// A causa da recusa, ou `None` se passou.
    pub error: Option<String>,
}

/// Lê o cabeçalho GGUF de `bytes`.
///
/// Nunca devolve `Err`: magic errado, versão não interpretada, contador
/// negativo ou arquivo truncado produzem um relatório com `ok: false` e a
/// causa em `error`, com todos os campos que os bytes presentes permitiram
/// ler.
///
/// Exemplos de entrada que **não** são um erro de programa, e sim um resultado:
/// um arquivo de 3 bytes, um `.gguf` que na verdade é um script, um arquivo de
/// 16 bytes que tem magic e versão mas não os contadores.
pub fn parse_header(bytes: &[u8]) -> GgufHeaderReport {
    let available_bytes = bytes.len();

    match parse_gguf_header(bytes) {
        Ok(header) => GgufHeaderReport {
            ok: true,
            magic_ok: true,
            available_bytes,
            version: Some(header.version),
            tensor_count: Some(header.tensor_count),
            metadata_kv_count: Some(header.metadata_kv_count),
            error: None,
        },
        Err(GgufHeaderError::TruncatedMagic { available_bytes }) => GgufHeaderReport {
            ok: false,
            magic_ok: false,
            available_bytes,
            version: None,
            tensor_count: None,
            metadata_kv_count: None,
            error: Some(format!(
                "cabeçalho truncado: {available_bytes} byte(s), e o magic `GGUF` ocupa {}",
                GGUF_MAGIC.len()
            )),
        },
        Err(GgufHeaderError::InvalidMagic { found }) => GgufHeaderReport {
            ok: false,
            magic_ok: false,
            available_bytes,
            version: None,
            tensor_count: None,
            metadata_kv_count: None,
            error: Some(format!(
                "magic inválido: esperado `GGUF`, encontrado `{}` ({})",
                String::from_utf8_lossy(&found),
                encode_hex(&found)
            )),
        },
        Err(GgufHeaderError::TruncatedVersion { available_bytes }) => GgufHeaderReport {
            ok: false,
            magic_ok: true,
            available_bytes,
            version: None,
            tensor_count: None,
            metadata_kv_count: None,
            error: Some(format!(
                "cabeçalho truncado: {available_bytes} byte(s) — o campo de versão termina em 8"
            )),
        },
        Err(GgufHeaderError::UnsupportedVersion {
            version,
            swapped_endianness,
        }) => GgufHeaderReport {
            ok: false,
            magic_ok: true,
            available_bytes,
            version: Some(version),
            tensor_count: None,
            metadata_kv_count: None,
            error: Some(unsupported_version_cause(version, swapped_endianness)),
        },
        Err(GgufHeaderError::NegativeTensorCount {
            version,
            raw_tensor_count,
            metadata_kv_count,
        }) => GgufHeaderReport {
            ok: false,
            magic_ok: true,
            available_bytes,
            version: Some(version),
            tensor_count: None,
            metadata_kv_count,
            error: Some(format!(
                "contador de tensores negativo: {raw_tensor_count} — o campo não é um u64 reinterpretado"
            )),
        },
        Err(GgufHeaderError::NegativeMetadataKvCount {
            version,
            tensor_count,
            raw_metadata_kv_count,
        }) => GgufHeaderReport {
            ok: false,
            magic_ok: true,
            available_bytes,
            version: Some(version),
            tensor_count,
            metadata_kv_count: None,
            error: Some(format!(
                "contador de pares chave-valor negativo: {raw_metadata_kv_count}"
            )),
        },
        Err(GgufHeaderError::TruncatedCounts {
            version,
            available_bytes,
            tensor_count,
            metadata_kv_count,
        }) => GgufHeaderReport {
            ok: false,
            magic_ok: true,
            available_bytes,
            version: Some(version),
            tensor_count,
            metadata_kv_count,
            error: Some(format!(
                "cabeçalho truncado: {available_bytes} byte(s), e o cabeçalho da versão {version} ocupa {HEADER_LEN}"
            )),
        },
    }
}

/// A causa de uma versão não interpretada, com o diagnóstico de endianness
/// quando ele se aplica.
///
/// O teste `version & 0x0000FFFF == 0` é o do leitor de referência: um arquivo
/// de versão 3 escrito em endianness oposta lê a versão como `0x03000000`.
fn unsupported_version_cause(version: u32, swapped_endianness: bool) -> String {
    if swapped_endianness {
        return format!(
            "versão {version} (0x{version:08X}) inesperada: a metade alta está preenchida, o que é o \
             padrão de um arquivo de endianness oposta — a versão 3 escrita ao contrário lê como 0x03000000"
        );
    }
    format!(
        "versão {version} não interpretada: esta casca lê as versões {SUPPORTED_VERSIONS:?}, e os \
         contadores só são lidos nelas"
    )
}

/// Hasher SHA-256 incremental do core, para cálculo de digest em streaming
/// sem carregar o modelo inteiro em memória.
pub use arkhe_verify_wasm::Sha256Hasher;

/// Tamanho dos blocos lidos por iteração nas funções em streaming (64 KiB).
const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Limite máximo de tamanho de modelo para verificação de identidade byte a byte
/// do `payload_b64` em memória (256 MiB). Modelos acima deste limite usam
/// vinculação em streaming por digest SHA-256 ([`GgufBindingMode::StreamingDigest`]).
pub const MAX_FULL_PAYLOAD_BINDING_BYTES: u64 = 256 * 1024 * 1024;

/// Modo de vinculação utilizado ao verificar uma atestação contra um modelo GGUF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GgufBindingMode {
    /// Verificação de identidade completa de bytes (`payload_is_model: true`),
    /// usada para modelos até [`MAX_FULL_PAYLOAD_BINDING_BYTES`] (256 MiB).
    FullPayload,
    /// Verificação em streaming apenas por digest SHA-256 (`payload_is_model: false`),
    /// usada para modelos acima de 256 MiB sem carregar o modelo inteiro em RAM.
    StreamingDigest,
}

/// Uma entrada de metadados chave-valor (KV) extraída de um modelo GGUF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GgufMetadataEntry {
    /// Chave GGUF (por exemplo, `general.architecture`, `llama.context_length`).
    pub key: String,
    /// Tipo GGUF legível (por exemplo, `string`, `uint32`, `float32`, `array<string>`).
    pub value_type: String,
    /// Representação textual segura e limitada do valor.
    pub value: String,
    /// `true` se o valor (string longa ou array grande) foi truncado para
    /// respeitar o orçamento de memória.
    pub truncated: bool,
}

/// Limites explícitos de memória para o leitor limitado de metadados KV GGUF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GgufMetadataLimits {
    /// Número máximo de pares chave-valor armazenados no relatório.
    pub max_entries: usize,
    /// Comprimento máximo, em bytes, de cada chave mantida em memória.
    pub max_key_bytes: usize,
    /// Comprimento máximo, em bytes, de cada valor string mantido em memória.
    pub max_string_value_bytes: usize,
    /// Número máximo de elementos exibidos numa prévia de array escalar/string.
    pub max_array_preview_elements: usize,
    /// Orçamento máximo de bytes escaneados na seção KV antes de encerrar a
    /// extração de metadados e drenar o restante do fluxo para o SHA-256.
    pub max_metadata_bytes: u64,
}

impl Default for GgufMetadataLimits {
    fn default() -> Self {
        Self {
            max_entries: 512,
            max_key_bytes: 256,
            max_string_value_bytes: 512,
            max_array_preview_elements: 8,
            max_metadata_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Resultado da inspeção em passagem única (streaming 64 KiB) de um modelo GGUF:
/// digest SHA-256, cabeçalho de 24 bytes e metadados KV limitados em memória.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GgufStreamInspection {
    /// Número total de bytes lidos do fluxo.
    pub bytes: u64,
    /// `SHA-256` sobre todos os bytes lidos, em hex minúsculo.
    pub digest_hex: String,
    /// Veredito do cabeçalho GGUF de 24 bytes.
    pub header: GgufHeaderReport,
    /// Entradas KV extraídas dentro dos limites configurados.
    pub metadata_entries: Vec<GgufMetadataEntry>,
    /// `true` se a lista de metadados foi interrompida por limite de entradas,
    /// orçamento de bytes ou truncamento de valor.
    pub metadata_truncated: bool,
    /// Causa legível caso a seção KV esteja truncada ou malformada.
    pub metadata_error: Option<String>,
}

/// O digest SHA-256 dos bytes do modelo, em hex minúsculo.
///
/// É a metade de [`verify_model_digest`] que **expõe** o digest, para quem
/// precisa do valor antes de ter um esperado com que comparar (construir um
/// manifesto, publicar o modelo). A conferência contra um esperado é
/// [`verify_model_digest`], que reusa [`crate::facade::verify_sha256`].
pub fn model_digest(model: &[u8]) -> String {
    sha256_hex(model)
}

/// Calcula o digest SHA-256 de um modelo em **streaming** a partir de `reader`,
/// em blocos fixos de 64 KiB usando [`Sha256Hasher`].
///
/// Devolve exactamente o mesmo digest em hex minúsculo que [`model_digest`],
/// mantendo o uso de memória constante (`O(1)`).
pub fn model_digest_reader<R: Read>(mut reader: R) -> io::Result<String> {
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(hasher.finalize_hex())
}

/// Confere que `SHA-256(model)` é igual a `expected_hex`, e reporta o
/// cabeçalho do modelo junto.
///
/// A conferência é delegada a [`crate::facade::verify_sha256`] — não há uma
/// segunda comparação de digest escrita aqui. Como naquela função, um
/// `expected_hex` malformado produz `sha256.ok: false` com a causa, e o digest
/// calculado é reportado de qualquer forma.
pub fn verify_model_digest(model: &[u8], expected_hex: &str) -> GgufModelReport {
    let header = parse_header(model);
    let sha256 = verify_sha256(model, expected_hex);
    GgufModelReport {
        ok: header.ok && sha256.ok,
        header,
        sha256,
    }
}

/// Verifica se `attestation_json` é uma atestação **deste** modelo, e delega o
/// pipeline inteiro a [`crate::facade::verify_attestation`].
///
/// # O que a ligação é, exatamente
///
/// O *subject* que o signatário e as testemunhas assinam é
/// `"arkhe-attestation/v1" ∥ SHA-256(payload) ∥ raiz ∥ leaf_index ∥ tree_size`
/// (ver `attestation.rs` do core): ele amarra o **digest do payload**, não o
/// payload. Então a ligação entre o modelo e a atestação se faz em dois passos,
/// e os dois são reportados:
///
/// 1. [`Self::link`] — `SHA-256(model)` contra o `payload_sha256_hex` que a
///    atestação declara. Reusa [`crate::facade::verify_sha256`].
/// 2. [`Self::payload_is_model`] — os bytes do `payload_b64` decodificado são
///    **os mesmos** que os do modelo. É a checagem que não depende de
///    resistência a colisão de hash.
///
/// A conclusão só vale com os dois **e** com o pipeline inteiro passando:
/// quando `ok` é `true`, a etapa `sha256` da atestação garante que o digest
/// declarado é o digest do payload, o passo 1 garante que é o digest do modelo,
/// e o passo 2 garante que os bytes coincidem — logo a assinatura, que cobre o
/// subject, cobre o digest deste modelo, verificada contra o trust root.
///
/// # Onde esta rota **não** serve — e é honesto dizê-lo
///
/// A forma atual da atestação liga um digest de um único jeito: o **payload da
/// atestação sendo o próprio modelo**. Não existe campo para "o digest do
/// artefato" distinto do payload; o `payload_sha256_hex` é sempre o digest do
/// payload.
///
/// Consequência prática: uma entrada de log cujo corpo seja um **manifesto**
/// que *menciona* o digest do modelo (um JSON com `"model_sha256": "..."`) não
/// pode ser verificada por esta função, e ela responde negativo com a causa —
/// é o comportamento correto, não uma limitação escondida. Verificar essa outra
/// forma exigiria um subject novo, com domínio próprio, ao lado do
/// `arkhe-attestation/v1`: isto é, uma **segunda construção de subject**, e ela
/// pertence ao core de `arkhe-verify-wasm`, não a esta casca. Escrevê-la aqui
/// seria duplicar a decisão criptográfica fora do core — exatamente o que a
/// arquitetura "um core, duas cascas" existe para impedir.
///
/// Custo que também vale registrar: o payload viaja em base64 dentro do JSON,
/// então o modelo é carregado (e decodificado) inteiro em memória por esta
/// chamada. Para os GGUF reais deste repositório — 206 KB — é trivial; para um
/// modelo de dezenas de GB, não é uma rota praticável. E não há o que conferir
/// hoje: os digests dos dois GGUF reais não aparecem em nenhum arquivo
/// rastreado do repositório, isto é, **nenhuma atestação existe para eles** —
/// as fixtures dos testes são construídas no próprio teste, e não atestações
/// reais.
pub fn verify_model_attestation(
    model: &[u8],
    attestation_json: &str,
    trust_root: &TrustRoot,
) -> GgufAttestationReport {
    let header = parse_header(model);
    let model_digest = sha256_bytes(model);

    // A atestação interpreta pelo **mesmo** tipo do core, e não por um
    // `serde_json::Value` lido a campo: o contrato é o JSON do core, e um
    // segundo parser dele seria uma segunda chance de divergir.
    let parsed: Result<Attestation, _> = serde_json::from_str(attestation_json);
    let (decoded_payload, payload_is_model) = match &parsed {
        Ok(parsed_attestation) => {
            let decoded = decode_base64(&parsed_attestation.payload_b64);
            let matches = decoded
                .as_ref()
                .is_ok_and(|payload| payload.as_slice() == model);
            (Some(decoded), matches)
        }
        Err(_) => (None, false),
    };

    assemble_attestation_report(
        header,
        model_digest,
        parsed,
        decoded_payload,
        payload_is_model,
        GgufBindingMode::FullPayload,
        trust_root,
    )
}

/// Verifica se `attestation_json` é uma atestação **deste** modelo em **uma
/// única passagem em streaming** sobre `reader`.
///
/// Para modelos até [`MAX_FULL_PAYLOAD_BINDING_BYTES`] (256 MiB), executa a
/// vinculação completa por identidade de bytes (`payload_is_model: true`,
/// [`GgufBindingMode::FullPayload`]). Para modelos acima de 256 MiB, executa a
/// vinculação em streaming apenas por digest SHA-256
/// ([`GgufBindingMode::StreamingDigest`]) sem carregar o modelo em RAM.
pub fn verify_model_attestation_reader<R: Read>(
    reader: R,
    file_len: u64,
    attestation_json: &str,
    trust_root: &TrustRoot,
) -> io::Result<GgufAttestationReport> {
    verify_model_attestation_reader_with_threshold(
        reader,
        file_len,
        attestation_json,
        trust_root,
        MAX_FULL_PAYLOAD_BINDING_BYTES,
    )
}

/// Variante configurável de [`verify_model_attestation_reader`] que permite
/// definir o limiar `max_full_payload_bytes` entre [`GgufBindingMode::FullPayload`]
/// e [`GgufBindingMode::StreamingDigest`].
pub fn verify_model_attestation_reader_with_threshold<R: Read>(
    mut reader: R,
    file_len: u64,
    attestation_json: &str,
    trust_root: &TrustRoot,
    max_full_payload_bytes: u64,
) -> io::Result<GgufAttestationReport> {
    let binding_mode = if file_len > max_full_payload_bytes {
        GgufBindingMode::StreamingDigest
    } else {
        GgufBindingMode::FullPayload
    };

    let parsed: Result<Attestation, _> = serde_json::from_str(attestation_json);
    let decoded_payload = parsed
        .as_ref()
        .ok()
        .map(|parsed_attestation| decode_base64(&parsed_attestation.payload_b64));

    let payload_slice = decoded_payload
        .as_ref()
        .and_then(|res| res.as_ref().ok())
        .map(Vec::as_slice);
    let mut payload_matches = binding_mode == GgufBindingMode::FullPayload
        && payload_slice.is_some_and(|payload| payload.len() as u64 == file_len);
    let mut compared: usize = 0;

    let mut header_buf = [0u8; HEADER_LEN];
    let mut header_len: usize = 0;
    let mut total_read: u64 = 0;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];

    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        let chunk = &buf[..n];

        if header_len < HEADER_LEN {
            let need = (HEADER_LEN - header_len).min(n);
            header_buf[header_len..header_len + need].copy_from_slice(&chunk[..need]);
            header_len += need;
        }

        hasher.update(chunk);

        if payload_matches {
            if let Some(payload) = payload_slice {
                let end = compared.checked_add(n);
                match end.and_then(|end| payload.get(compared..end)) {
                    Some(expected) if expected == chunk => {
                        compared += n;
                    }
                    _ => {
                        payload_matches = false;
                    }
                }
            }
        }

        total_read = total_read.saturating_add(n as u64);
    }

    if total_read < file_len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!(
                "o arquivo encolheu durante a leitura: esperados {file_len} byte(s), lidos {total_read}"
            ),
        ));
    }
    if total_read > file_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "o arquivo cresceu durante a leitura: esperados {file_len} byte(s), lidos {total_read}"
            ),
        ));
    }

    if binding_mode == GgufBindingMode::FullPayload {
        if let Some(payload) = payload_slice {
            if total_read != payload.len() as u64 {
                payload_matches = false;
            }
        }
    }

    let mut header = parse_header(&header_buf[..header_len]);
    if header_len >= HEADER_LEN {
        header.available_bytes = usize::try_from(total_read).unwrap_or(usize::MAX);
    }
    let model_digest = hasher.finalize_bytes();

    Ok(assemble_attestation_report(
        header,
        model_digest,
        parsed,
        decoded_payload,
        payload_matches,
        binding_mode,
        trust_root,
    ))
}

/// Monta o [`GgufAttestationReport`] final a partir do cabeçalho, digest
/// pré-calculado e resultado da comparação do payload — partilhado entre
/// [`verify_model_attestation`] e [`verify_model_attestation_reader`].
fn assemble_attestation_report(
    header: GgufHeaderReport,
    model_digest: [u8; SHA256_LEN],
    parsed: Result<Attestation, serde_json::Error>,
    decoded_payload: Option<Result<Vec<u8>, VerifyError>>,
    payload_is_model: bool,
    binding_mode: GgufBindingMode,
    trust_root: &TrustRoot,
) -> GgufAttestationReport {
    let model_digest_hex = encode_hex(&model_digest);

    let (declared_payload_digest_hex, link, payload_is_model, attestation) = match parsed {
        Ok(parsed_attestation) => {
            let declared = parsed_attestation.payload_sha256_hex.clone();

            // Passo 1: o digest do modelo contra o que a atestação declara.
            let link_outcome = verify_sha256_digest(&model_digest, &declared);
            let link = Sha256Report {
                ok: link_outcome.is_ok(),
                expected_hex: declared.clone(),
                computed_hex: model_digest_hex.clone(),
                error: link_outcome.err().map(|err| err.to_string()),
            };

            // Passo 2: identidade dos bytes — já avaliada pelo chamador.
            let decoded_payload =
                decoded_payload.unwrap_or_else(|| decode_base64(&parsed_attestation.payload_b64));

            // Em modo `FullPayload`, reutiliza o digest do modelo quando os bytes
            // coincidem; em modo `StreamingDigest` (>256 MiB), vincula o digest
            // calculado em streaming ao subject do pipeline de 4 estágios.
            let precomputed_digest = match binding_mode {
                GgufBindingMode::FullPayload => payload_is_model.then_some(model_digest),
                GgufBindingMode::StreamingDigest => Some(model_digest),
            };
            let attestation = verify_parsed_attestation_inner(
                &parsed_attestation,
                decoded_payload.as_deref(),
                precomputed_digest,
                trust_root,
            );

            (Some(declared), Some(link), payload_is_model, attestation)
        }
        Err(err) => (
            None,
            None,
            false,
            AttestationReport::rejected(format!("entrada: JSON inválido: {err}")),
        ),
    };

    let link_ok = link.as_ref().is_some_and(|link| link.ok);
    let binding_ok = match binding_mode {
        GgufBindingMode::FullPayload => payload_is_model,
        GgufBindingMode::StreamingDigest => true,
    };
    let ok = header.ok && link_ok && binding_ok && attestation.ok;

    let error = if ok {
        None
    } else if !header.ok {
        header
            .error
            .clone()
            .or_else(|| Some("cabeçalho GGUF inválido".to_string()))
    } else if declared_payload_digest_hex.is_none() {
        // A atestação não interpretou, então não há digest a conferir: a causa
        // útil é a do pipeline (JSON inválido, campo faltando), não uma
        // "divergência de digest" que nunca foi medida.
        attestation
            .error
            .clone()
            .or_else(|| Some("atestação não interpretou: nenhum digest declarado".to_string()))
    } else if !link_ok {
        Some(format!(
            "link: o modelo não tem o digest que a atestação declara ({}); calculado: {}",
            declared_payload_digest_hex
                .as_deref()
                .unwrap_or("<atestação não interpretou>"),
            model_digest_hex
        ))
    } else if !binding_ok {
        Some(
            "link: o digest declarado confere, mas os bytes do payload da atestação não são os do \
             modelo — a atestação não atesta estes bytes"
                .to_string(),
        )
    } else {
        attestation
            .error
            .clone()
            .or_else(|| Some("atestação: pipeline recusado sem causa reportada".to_string()))
    };

    GgufAttestationReport {
        ok,
        header,
        model_digest_hex,
        declared_payload_digest_hex,
        link,
        payload_is_model,
        binding_mode,
        attestation,
        error,
    }
}

/// Inspeciona um modelo GGUF em **uma única passagem em streaming** (blocos de
/// 64 KiB): valida o cabeçalho de 24 bytes, extrai metadados chave-valor (KV)
/// com limites estritos de memória e calcula o digest SHA-256 sobre todos os
/// bytes do fluxo.
pub fn inspect_gguf_reader<R: Read>(reader: R) -> io::Result<GgufStreamInspection> {
    inspect_gguf_reader_with_limits(reader, GgufMetadataLimits::default())
}

/// Variante de [`inspect_gguf_reader`] com limites explícitos em
/// [`GgufMetadataLimits`].
pub fn inspect_gguf_reader_with_limits<R: Read>(
    reader: R,
    limits: GgufMetadataLimits,
) -> io::Result<GgufStreamInspection> {
    let mut stream = HashingReader::new(reader);

    let mut header_buf = [0u8; HEADER_LEN];
    let header_len = stream.read_up_to(&mut header_buf)?;
    let mut header = parse_header(&header_buf[..header_len]);

    let mut metadata_entries = Vec::new();
    let mut metadata_truncated = false;
    let mut metadata_error = None;

    if header.ok {
        let declared_kv_count = header.metadata_kv_count.unwrap_or(0);
        let mut budget = limits.max_metadata_bytes;

        for idx in 0..declared_kv_count {
            if metadata_entries.len() >= limits.max_entries {
                metadata_truncated = true;
                break;
            }
            if budget == 0 {
                metadata_truncated = true;
                break;
            }

            match read_kv_entry(&mut stream, &limits, &mut budget)? {
                KvStep::Entry(entry) => {
                    if entry.truncated {
                        metadata_truncated = true;
                    }
                    metadata_entries.push(entry);
                }
                KvStep::BudgetExceeded => {
                    metadata_truncated = true;
                    break;
                }
                KvStep::Malformed(reason) => {
                    metadata_error = Some(format!("metadados KV #{idx}: {reason}"));
                    break;
                }
            }
        }
    }

    // Drena o restante do fluxo em blocos de 64 KiB para fechar o SHA-256 completo.
    stream.drain_all()?;

    let total_bytes = stream.total_bytes;
    header.available_bytes = usize::try_from(total_bytes).unwrap_or(usize::MAX);

    Ok(GgufStreamInspection {
        bytes: total_bytes,
        digest_hex: stream.finalize_hex(),
        header,
        metadata_entries,
        metadata_truncated,
        metadata_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_verify_wasm::{merkle_root_from_leaves, sha256_bytes};
    use ed25519_dalek::{Signer, SigningKey};

    /// Monta um cabeçalho de 24 bytes à mão: nenhuma fixture externa entra nos
    /// testes, e cada campo é posicionado byte a byte.
    fn header(version: u32, tensor_count: i64, kv_count: i64) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_LEN);
        bytes.extend_from_slice(&GGUF_MAGIC);
        bytes.extend_from_slice(&version.to_le_bytes());
        bytes.extend_from_slice(&tensor_count.to_le_bytes());
        bytes.extend_from_slice(&kv_count.to_le_bytes());
        bytes
    }

    /// Um modelo sintético: cabeçalho válido mais um corpo arbitrário, para que
    /// o digest cubra mais do que o cabeçalho.
    fn model() -> Vec<u8> {
        let mut bytes = header(3, 2, 5);
        bytes.extend_from_slice(&[0x42; 64]);
        bytes
    }

    // --- cabeçalho: caminho válido ----------------------------------------

    #[test]
    fn a_synthetic_header_is_read_field_by_field() {
        let report = parse_header(&header(3, 7, 18));

        assert!(report.ok, "erro: {:?}", report.error);
        assert!(report.magic_ok);
        assert_eq!(report.available_bytes, HEADER_LEN);
        assert_eq!(report.version, Some(3));
        assert_eq!(report.tensor_count, Some(7));
        assert_eq!(report.metadata_kv_count, Some(18));
        assert!(report.error.is_none());
    }

    #[test]
    fn zero_counts_are_valid_and_not_a_truncation() {
        // Distinguir "contador zero" de "contador ausente" é o que o `Option`
        // faz: um arquivo só de cabeçalho é válido.
        let report = parse_header(&header(3, 0, 0));
        assert!(report.ok);
        assert_eq!(report.tensor_count, Some(0));
        assert_eq!(report.metadata_kv_count, Some(0));
    }

    #[test]
    fn the_real_16_byte_shape_is_a_truncated_header_with_a_valid_magic() {
        // A forma exata do `arkhe.gguf` real (16 bytes): magic, versão 3 e o
        // contador de tensores presente; falta o de pares chave-valor.
        let mut bytes = header(3, 0, 0);
        bytes.truncate(16);
        let report = parse_header(&bytes);

        assert!(!report.ok);
        assert!(report.magic_ok);
        assert_eq!(report.available_bytes, 16);
        assert_eq!(report.version, Some(3));
        assert_eq!(report.tensor_count, Some(0), "os bytes presentes são lidos");
        assert_eq!(report.metadata_kv_count, None, "e o ausente é `None`");
        let cause = report.error.expect("causa");
        assert!(cause.contains("truncado"), "causa: {cause}");
        assert!(
            cause.contains("24"),
            "a causa diz o tamanho esperado: {cause}"
        );
    }

    #[test]
    fn a_header_shorter_than_the_magic_is_truncated_before_anything_else() {
        let report = parse_header(b"GGU");
        assert!(!report.ok);
        assert!(!report.magic_ok);
        assert_eq!(report.available_bytes, 3);
        assert_eq!(report.version, None);
        assert!(report.error.expect("causa").contains("truncado"));
    }

    #[test]
    fn a_header_with_magic_but_without_the_version_is_truncated() {
        let report = parse_header(b"GGUF\x03\x00");
        assert!(!report.ok);
        assert!(report.magic_ok, "o magic está lá");
        assert_eq!(report.version, None, "a versão não foi lida por inteiro");
        assert!(report.error.expect("causa").contains("truncado"));
    }

    // --- cabeçalho: magic ------------------------------------------------

    #[test]
    fn an_invalid_magic_is_reported_with_the_bytes_found() {
        let report = parse_header(
            b"zkAG\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        );

        assert!(!report.ok);
        assert!(!report.magic_ok);
        assert_eq!(report.version, None, "sem magic não há versão a declarar");
        assert_eq!(report.tensor_count, None);
        let cause = report.error.expect("causa");
        assert!(cause.contains("magic"), "causa: {cause}");
        assert!(
            cause.contains("zkAG"),
            "a causa mostra o que encontrou: {cause}"
        );
    }

    // --- cabeçalho: versão ------------------------------------------------

    #[test]
    fn an_unsupported_version_is_reported_without_claiming_the_counts() {
        for version in [1u32, 4, 99] {
            let report = parse_header(&header(version, 7, 18));
            assert!(!report.ok, "versão {version}");
            assert!(report.magic_ok);
            assert_eq!(report.version, Some(version));
            assert_eq!(
                (report.tensor_count, report.metadata_kv_count),
                (None, None),
                "os contadores não são lidos onde o layout não é o desta casca"
            );
            let cause = report.error.expect("causa");
            assert!(cause.contains("versão"), "causa: {cause}");
        }
    }

    #[test]
    fn version_0_is_reported_as_unsupported_rather_than_as_empty() {
        let report = parse_header(&header(0, 0, 0));
        assert!(!report.ok);
        assert_eq!(report.version, Some(0));
        assert!(report.error.expect("causa").contains("versão"));
    }

    #[test]
    fn a_byte_swapped_version_is_diagnosed_as_endianness() {
        let report = parse_header(&header(0x0300_0000, 7, 18));
        assert!(!report.ok);
        assert_eq!(report.version, Some(0x0300_0000));
        let cause = report.error.expect("causa");
        assert!(cause.contains("endianness"), "causa: {cause}");
        assert!(cause.contains("0x03000000"), "causa: {cause}");
    }

    #[test]
    fn a_negative_tensor_count_is_rejected_rather_than_widened() {
        let report = parse_header(&header(3, -1, 18));
        assert!(!report.ok);
        assert_eq!(
            report.tensor_count, None,
            "não é reinterpretado como u64 enorme"
        );
        assert_eq!(report.metadata_kv_count, Some(18));
        assert!(report.error.expect("causa").contains("negativo"));
    }

    #[test]
    fn a_negative_kv_count_is_rejected_rather_than_widened() {
        let report = parse_header(&header(3, 7, -2));
        assert!(!report.ok);
        assert_eq!(report.tensor_count, Some(7));
        assert_eq!(report.metadata_kv_count, None);
        assert!(report.error.expect("causa").contains("negativo"));
    }

    #[test]
    fn a_large_but_plausible_count_is_reported_as_is() {
        // Um `u64`/`i64` grande é reportado, não "corrigido": o verificador
        // mostra o que está no arquivo. `u64::MAX as i64` é -1 e é recusado
        // (teste acima); `i64::MAX` é aceito e aparece por inteiro.
        let report = parse_header(&header(3, i64::MAX, 0));
        assert!(report.ok);
        assert_eq!(report.tensor_count, Some(i64::MAX as u64));
    }

    // --- digest -----------------------------------------------------------

    #[test]
    fn the_digest_of_a_known_input_matches_the_published_vector() {
        assert_eq!(
            model_digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn the_digest_matches_the_core_primitive_on_a_synthetic_model() {
        assert_eq!(model_digest(&model()), encode_hex(&sha256_bytes(&model())));
    }

    #[test]
    fn a_model_with_the_right_digest_verifies() {
        let bytes = model();
        let report = verify_model_digest(&bytes, &model_digest(&bytes));

        assert!(report.ok, "erro: {:?}", report.sha256.error);
        assert!(report.header.ok);
        assert!(report.sha256.ok);
        assert!(report.sha256.error.is_none());
        assert_eq!(report.sha256.expected_hex, model_digest(&bytes));
        assert_eq!(
            report.sha256.expected_hex, report.sha256.computed_hex,
            "o esperado e o calculado são o mesmo valor"
        );
    }

    #[test]
    fn a_wrong_digest_is_rejected_but_the_computed_one_is_still_reported() {
        let report = verify_model_digest(&model(), &"00".repeat(32));

        assert!(!report.ok);
        assert!(!report.sha256.ok);
        assert_eq!(
            report.sha256.computed_hex,
            model_digest(&model()),
            "o digest calculado é a informação que sobrevive à recusa"
        );
        assert!(report.sha256.error.expect("causa").contains("não confere"));
    }

    #[test]
    fn a_malformed_expected_digest_is_a_negative_report_not_an_error() {
        let report = verify_model_digest(&model(), "não é hex");

        assert!(!report.ok);
        assert!(!report.sha256.ok);
        assert_eq!(report.sha256.computed_hex, model_digest(&model()));
        assert!(report.sha256.error.expect("causa").contains("hex"));
    }

    #[test]
    fn a_truncated_model_can_have_a_correct_digest_and_still_be_rejected() {
        // A forma do `arkhe.gguf` real: o digest confere e o cabeçalho não.
        // `ok` é `false` e o relatório diz qual dos dois falhou.
        let bytes = {
            let mut bytes = header(3, 0, 0);
            bytes.truncate(16);
            bytes
        };
        let report = verify_model_digest(&bytes, &model_digest(&bytes));

        assert!(!report.ok);
        assert!(report.sha256.ok, "o digest destes bytes confere");
        assert!(!report.header.ok, "o cabeçalho é que não fecha");
        assert!(report.header.error.is_some());
    }

    #[test]
    fn the_model_report_serializes_to_the_documented_shape() {
        let bytes = model();
        let report = verify_model_digest(&bytes, &model_digest(&bytes));
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).expect("serializa"))
                .expect("parse");

        assert_eq!(value["ok"], true);
        assert_eq!(value["header"]["ok"], true);
        assert_eq!(value["header"]["version"], 3);
        assert_eq!(value["header"]["tensor_count"], 2);
        assert_eq!(value["header"]["metadata_kv_count"], 5);
        assert_eq!(value["sha256"]["computed_hex"], model_digest(&bytes));
    }

    // --- atestação: fixtures ----------------------------------------------

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public_hex(seed: u8) -> String {
        encode_hex(signing_key(seed).verifying_key().as_bytes())
    }

    fn base64_encode(bytes: &[u8]) -> String {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        STANDARD.encode(bytes)
    }

    /// Uma atestação **válida de ponta a ponta** cujo payload é `payload`:
    /// 3 folhas, a folha 1 atestada, assinada pelo seed 1, com 2 witnesses
    /// (seeds 2 e 3).
    fn attestation_over(payload: &[u8]) -> (String, TrustRoot) {
        let leaves: Vec<Vec<u8>> = vec![
            b"outro-artifact".to_vec(),
            payload.to_vec(),
            b"terceiro-artifact".to_vec(),
        ];
        let leaf_index = 1u64;

        let tree_size = leaves.len() as u64;
        let root = merkle_root_from_leaves(&leaves);
        let proof: Vec<u8> =
            arkhe_verify_primitives::merkle::inclusion_proof(&leaves, leaf_index as usize)
                .expect("valid leaf index")
                .into_iter()
                .flatten()
                .collect();

        let digest = sha256_bytes(payload);
        let subject = arkhe_verify_wasm::attestation::attestation_subject(
            &digest, &root, leaf_index, tree_size,
        );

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
            "payload_b64": base64_encode(payload),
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
        .expect("parse");
        (json, trust_root)
    }

    fn with_field(json: &str, field: &str, value: serde_json::Value) -> String {
        let mut root: serde_json::Value = serde_json::from_str(json).expect("parse");
        root[field] = value;
        root.to_string()
    }

    // --- atestação: caminho válido ----------------------------------------

    #[test]
    fn an_attestation_whose_payload_is_the_model_verifies_end_to_end() {
        let bytes = model();
        let (json, trust_root) = attestation_over(&bytes);
        let report = verify_model_attestation(&bytes, &json, &trust_root);

        assert!(report.ok, "erro: {:?}", report.error);
        assert!(report.header.ok);
        assert!(report.link.as_ref().expect("link").ok);
        assert!(report.payload_is_model);
        assert_eq!(
            report.attestation,
            AttestationReport {
                suite: crate::CryptoSuite::V1Classic,
                ok: true,
                sha256: true,
                signature: true,
                inclusion: true,
                quorum: true,
                consistency: None,
                set: None,
                error: None,
            }
        );
        assert!(report.error.is_none());
    }

    #[test]
    fn the_linked_digest_is_the_digest_of_the_model() {
        let bytes = model();
        let (json, trust_root) = attestation_over(&bytes);
        let report = verify_model_attestation(&bytes, &json, &trust_root);

        assert_eq!(report.model_digest_hex, model_digest(&bytes));
        assert_eq!(
            report.declared_payload_digest_hex.as_deref(),
            Some(report.model_digest_hex.as_str())
        );
        assert_eq!(
            report.link.as_ref().expect("link").computed_hex,
            report.model_digest_hex,
            "o digest do link e o do relatório vêm do mesmo cálculo"
        );
    }

    #[test]
    fn the_attestation_report_serializes_to_the_documented_shape() {
        let bytes = model();
        let (json, trust_root) = attestation_over(&bytes);
        let report = verify_model_attestation(&bytes, &json, &trust_root);
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).expect("serializa"))
                .expect("parse");

        assert_eq!(value["ok"], true);
        assert_eq!(value["payload_is_model"], true);
        assert_eq!(value["link"]["ok"], true);
        assert_eq!(value["model_digest_hex"], model_digest(&bytes));
        assert_eq!(value["attestation"]["ok"], true);
        assert!(value["error"].is_null());
    }

    // --- atestação: recusas ----------------------------------------------

    #[test]
    fn an_attestation_over_a_different_model_does_not_verify_this_one() {
        let (json, trust_root) = attestation_over(b"o modelo de verdade");
        let report = verify_model_attestation(&model(), &json, &trust_root);

        assert!(!report.ok);
        assert!(!report.link.as_ref().expect("link").ok, "o digest não bate");
        assert!(!report.payload_is_model);
        assert!(
            report.attestation.ok,
            "a atestação é perfeitamente válida sobre o outro artefato"
        );
        assert!(report.error.expect("causa").contains("link"));
    }

    #[test]
    fn a_model_with_the_declared_digest_but_a_different_body_is_rejected_by_the_byte_check() {
        // Aqui o passo 1 é forçado a passar: o digest declarado é trocado pelo
        // do modelo, e a assinatura deixa de fechar — mas o que este teste
        // isola é o passo 2, então a atestação é refeita sobre ela mesma.
        // O payload continua sendo o outro artefato, logo a identidade de
        // bytes falha e o relatório diz isso.
        let bytes = model();
        let (json, trust_root) = attestation_over(b"outro payload qualquer");
        let json = with_field(
            &json,
            "payload_sha256_hex",
            serde_json::Value::String(model_digest(&bytes)),
        );
        let report = verify_model_attestation(&bytes, &json, &trust_root);

        assert!(!report.ok);
        assert!(
            report.link.as_ref().expect("link").ok,
            "o digest declarado confere"
        );
        assert!(
            !report.payload_is_model,
            "os bytes do payload não são os do modelo"
        );
        assert!(
            !report.attestation.sha256,
            "e a etapa 1 da atestação recusa a troca"
        );
        assert!(report.error.expect("causa").contains("payload"));
    }

    #[test]
    fn an_empty_trust_root_leaves_the_math_intact_and_the_verdict_negative() {
        let bytes = model();
        let (json, _trust_root) = attestation_over(&bytes);
        let report = verify_model_attestation(&bytes, &json, &TrustRoot::default());

        assert!(!report.ok);
        assert!(report.header.ok);
        assert!(report.link.as_ref().expect("link").ok);
        assert!(report.payload_is_model);
        assert!(
            report.attestation.sha256,
            "a matemática do log continua conferível"
        );
        assert!(report.attestation.inclusion);
        assert!(!report.attestation.signature);
        assert!(!report.attestation.quorum);
        assert!(report.error.is_some());
    }

    #[test]
    fn a_truncated_model_is_rejected_by_the_attestation_route_too() {
        let bytes = {
            let mut bytes = model();
            bytes.truncate(16);
            bytes
        };
        let (json, trust_root) = attestation_over(&bytes);
        let report = verify_model_attestation(&bytes, &json, &trust_root);

        assert!(!report.ok);
        assert!(!report.header.ok);
        assert!(
            report.link.as_ref().expect("link").ok,
            "o digest destes bytes confere"
        );
        assert!(report.payload_is_model);
        assert!(report.attestation.ok);
        assert!(report.error.expect("causa").contains("truncado"));
    }

    // --- atestação: entradas malformadas ---------------------------------

    #[test]
    fn malformed_json_is_reported_rather_than_panicking() {
        let report = verify_model_attestation(&model(), "isto não é json", &TrustRoot::default());

        assert!(!report.ok);
        assert!(
            report.header.ok,
            "o cabeçalho do modelo não depende do JSON"
        );
        assert_eq!(report.declared_payload_digest_hex, None);
        assert_eq!(report.link, None, "sem atestação não há digest a conferir");
        assert!(!report.payload_is_model);
        assert!(!report.attestation.ok);
        assert!(report.error.expect("causa").contains("JSON inválido"));
    }

    #[test]
    fn a_missing_declared_digest_is_reported_as_invalid_json() {
        let bytes = model();
        let (json, trust_root) = attestation_over(&bytes);
        let mut root: serde_json::Value = serde_json::from_str(&json).expect("parse");
        root.as_object_mut()
            .expect("objeto")
            .remove("payload_sha256_hex");

        let report = verify_model_attestation(&bytes, &root.to_string(), &trust_root);
        assert!(!report.ok);
        assert_eq!(report.link, None);
        assert!(report.error.expect("causa").contains("JSON inválido"));
    }

    #[test]
    fn an_invalid_payload_base64_is_reported_as_a_byte_mismatch_not_a_panic() {
        let bytes = model();
        let (json, trust_root) = attestation_over(&bytes);
        let json = with_field(
            &json,
            "payload_b64",
            serde_json::Value::String("!!! não é base64 !!!".to_string()),
        );

        let report = verify_model_attestation(&bytes, &json, &trust_root);
        assert!(!report.ok);
        assert!(
            !report.payload_is_model,
            "sem decodificar, não há identidade"
        );
        assert!(!report.attestation.ok);
        assert!(report.error.is_some());
    }

    #[test]
    fn verify_model_attestation_matches_standalone_facade_reports_across_outcomes() {
        let bytes = model();
        let (valid_json, trust_root) = attestation_over(&bytes);

        let digest_mismatch = with_field(
            &valid_json,
            "payload_sha256_hex",
            serde_json::Value::String("00".repeat(32)),
        );
        let (other_payload_valid, other_trust_root) = attestation_over(b"outro payload qualquer");
        let payload_mismatch_with_model_digest = with_field(
            &other_payload_valid,
            "payload_sha256_hex",
            serde_json::Value::String(model_digest(&bytes)),
        );
        let invalid_b64 = with_field(
            &valid_json,
            "payload_b64",
            serde_json::Value::String("!!!".to_string()),
        );
        let quorum_not_met = with_field(&valid_json, "quorum_threshold", serde_json::json!(3));
        let quorum_below_min = with_field(&valid_json, "quorum_threshold", serde_json::json!(1));

        for (label, json, root) in [
            ("valid", valid_json.as_str(), &trust_root),
            ("digest_mismatch", digest_mismatch.as_str(), &trust_root),
            (
                "other_payload_valid",
                other_payload_valid.as_str(),
                &other_trust_root,
            ),
            (
                "payload_mismatch_with_model_digest",
                payload_mismatch_with_model_digest.as_str(),
                &other_trust_root,
            ),
            ("invalid_b64", invalid_b64.as_str(), &trust_root),
            ("invalid_json", "não é json", &trust_root),
            ("quorum_not_met", quorum_not_met.as_str(), &trust_root),
            ("quorum_below_min", quorum_below_min.as_str(), &trust_root),
        ] {
            let report = verify_model_attestation(&bytes, json, root);
            let standalone_attestation = crate::facade::verify_attestation(json, root);
            assert_eq!(
                report.attestation, standalone_attestation,
                "divergência de AttestationReport no caso {label}"
            );
            if let Some(declared) = report.declared_payload_digest_hex.as_deref() {
                assert_eq!(
                    report.link,
                    Some(verify_sha256(&bytes, declared)),
                    "divergência de Sha256Report no caso {label}"
                );
            }
        }
    }

    // --- a ausência de I/O é uma propriedade da API -----------------------

    #[test]
    fn the_api_is_over_bytes_and_a_truncated_buffer_is_not_an_error() {
        // Nenhuma função deste módulo recebe um caminho, então o "arquivo
        // truncado" é só um `&[u8]` curto — e o resultado é um relatório, não
        // um `Err`. Este teste existe para fixar essa forma: se alguém trocar
        // a assinatura por um `Path`, ele para de compilar.
        let all_ff = [0xFF; HEADER_LEN];
        for bytes in [&b""[..], &b"G"[..], &b"GGUF"[..], &all_ff[..]] {
            let report: GgufHeaderReport = parse_header(bytes);
            assert!(!report.ok);
            assert!(report.error.is_some());
            let model_report: GgufModelReport = verify_model_digest(bytes, &model_digest(bytes));
            assert!(model_report.sha256.ok, "o digest de qualquer byte existe");
        }
    }

    // --- API em streaming (reader) ----------------------------------------

    struct ChunkedReader<'a> {
        bytes: &'a [u8],
        pos: usize,
        chunk_size: usize,
    }

    impl<'a> ChunkedReader<'a> {
        fn new(bytes: &'a [u8], chunk_size: usize) -> Self {
            Self {
                bytes,
                pos: 0,
                chunk_size,
            }
        }
    }

    impl Read for ChunkedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let remaining = &self.bytes[self.pos..];
            if remaining.is_empty() {
                return Ok(0);
            }
            let n = remaining.len().min(buf.len()).min(self.chunk_size);
            buf[..n].copy_from_slice(&remaining[..n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn model_digest_reader_matches_model_digest_across_sizes() {
        let mut large = header(3, 1, 0);
        large.resize(150_000, 0x5A);

        for bytes in [&b""[..], b"abc", &model(), &large] {
            let expected = model_digest(bytes);
            let actual = model_digest_reader(ChunkedReader::new(bytes, 13))
                .expect("leitura em memória não falha");
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn verify_model_attestation_reader_matches_slice_across_outcomes() {
        let mut large_model = header(3, 2, 5);
        large_model.extend(std::iter::repeat_n(0x3Cu8, 140_000));

        let truncated_16 = {
            let mut b = header(3, 0, 0);
            b.truncate(16);
            b
        };

        for bytes in [&b""[..], b"GGU", &truncated_16, &model(), &large_model] {
            let (valid_json, trust_root) = attestation_over(bytes);
            let digest_mismatch = with_field(
                &valid_json,
                "payload_sha256_hex",
                serde_json::Value::String("00".repeat(32)),
            );
            let (other_payload, other_root) = attestation_over(b"outro payload");
            let same_len_different_bytes = if !bytes.is_empty() {
                let mut flipped = bytes.to_vec();
                flipped[bytes.len() - 1] ^= 0xFF;
                let (json, root) = attestation_over(&flipped);
                Some((json, root))
            } else {
                None
            };

            let mut cases: Vec<(&str, &str, &TrustRoot)> = vec![
                ("valid", valid_json.as_str(), &trust_root),
                ("digest_mismatch", digest_mismatch.as_str(), &trust_root),
                ("other_payload", other_payload.as_str(), &other_root),
                ("invalid_json", "não é json", &trust_root),
            ];
            if let Some((ref json, ref root)) = same_len_different_bytes {
                cases.push(("same_len_mismatch", json.as_str(), root));
            }

            for (label, json, root) in cases {
                let expected = verify_model_attestation(bytes, json, root);
                let actual = verify_model_attestation_reader(
                    ChunkedReader::new(bytes, 17),
                    bytes.len() as u64,
                    json,
                    root,
                )
                .expect("leitura em memória não falha");
                assert_eq!(
                    actual,
                    expected,
                    "divergência entre reader e slice no caso {label} ({} bytes)",
                    bytes.len()
                );
            }
        }
    }

    #[test]
    fn verify_model_attestation_reader_detects_file_size_changes() {
        let bytes = model();
        let (json, trust_root) = attestation_over(&bytes);

        let shrunk = verify_model_attestation_reader(
            &bytes[..],
            (bytes.len() + 10) as u64,
            &json,
            &trust_root,
        )
        .expect_err("arquivo encolhido deve devolver erro de I/O");
        assert_eq!(shrunk.kind(), io::ErrorKind::UnexpectedEof);

        let grown = verify_model_attestation_reader(
            &bytes[..],
            (bytes.len() - 10) as u64,
            &json,
            &trust_root,
        )
        .expect_err("arquivo crescido deve devolver erro de I/O");
        assert_eq!(grown.kind(), io::ErrorKind::InvalidData);
    }

    // --- metadados KV em streaming limitado --------------------------------

    fn push_gguf_str(out: &mut Vec<u8>, text: &str) {
        out.extend_from_slice(&(text.len() as u64).to_le_bytes());
        out.extend_from_slice(text.as_bytes());
    }

    fn push_kv_string(out: &mut Vec<u8>, key: &str, value: &str) {
        push_gguf_str(out, key);
        out.extend_from_slice(&8u32.to_le_bytes());
        push_gguf_str(out, value);
    }

    fn push_kv_u32(out: &mut Vec<u8>, key: &str, value: u32) {
        push_gguf_str(out, key);
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_kv_i32(out: &mut Vec<u8>, key: &str, value: i32) {
        push_gguf_str(out, key);
        out.extend_from_slice(&5u32.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_kv_f32(out: &mut Vec<u8>, key: &str, value: f32) {
        push_gguf_str(out, key);
        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(&value.to_bits().to_le_bytes());
    }

    fn push_kv_bool(out: &mut Vec<u8>, key: &str, value: bool) {
        push_gguf_str(out, key);
        out.extend_from_slice(&7u32.to_le_bytes());
        out.push(u8::from(value));
    }

    fn push_kv_u64(out: &mut Vec<u8>, key: &str, value: u64) {
        push_gguf_str(out, key);
        out.extend_from_slice(&10u32.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn push_kv_u32_array(out: &mut Vec<u8>, key: &str, values: &[u32]) {
        push_gguf_str(out, key);
        out.extend_from_slice(&9u32.to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&(values.len() as u64).to_le_bytes());
        for &v in values {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }

    #[test]
    fn inspect_gguf_reader_extracts_metadata_and_matches_exact_digest() {
        let mut bytes = header(3, 12, 7);
        push_kv_string(&mut bytes, "general.architecture", "llama");
        push_kv_string(&mut bytes, "general.name", "Arkhe-7B-Q4");
        push_kv_u32(&mut bytes, "llama.context_length", 8192);
        push_kv_i32(&mut bytes, "llama.embedding_length", -16);
        push_kv_f32(&mut bytes, "llama.rope.freq_base", 500_000.0);
        push_kv_bool(&mut bytes, "tokenizer.ggml.add_bos_token", true);
        push_kv_u32_array(&mut bytes, "tokenizer.ggml.token_type", &[1, 2, 3, 4]);
        // Simula dados de tensores depois dos metadados
        bytes.extend(std::iter::repeat_n(0xABu8, 128));

        let inspection = inspect_gguf_reader(ChunkedReader::new(&bytes, 11))
            .expect("leitura em memória não falha");

        assert_eq!(inspection.bytes, bytes.len() as u64);
        assert_eq!(inspection.digest_hex, model_digest(&bytes));
        assert!(inspection.header.ok);
        assert_eq!(inspection.header.available_bytes, bytes.len());
        assert!(!inspection.metadata_truncated);
        assert!(inspection.metadata_error.is_none());
        assert_eq!(inspection.metadata_entries.len(), 7);
        assert_eq!(inspection.metadata_entries[0].key, "general.architecture");
        assert_eq!(inspection.metadata_entries[0].value_type, "string");
        assert_eq!(inspection.metadata_entries[0].value, "llama");
        assert!(!inspection.metadata_entries[0].truncated);
        assert_eq!(inspection.metadata_entries[2].key, "llama.context_length");
        assert_eq!(inspection.metadata_entries[2].value_type, "uint32");
        assert_eq!(inspection.metadata_entries[2].value, "8192");
        assert_eq!(inspection.metadata_entries[5].value_type, "bool");
        assert_eq!(inspection.metadata_entries[5].value, "true");
        assert_eq!(inspection.metadata_entries[6].value_type, "array<uint32>");
        assert_eq!(inspection.metadata_entries[6].value, "[1, 2, 3, 4]");
    }

    #[test]
    fn inspect_gguf_reader_truncates_long_strings_and_large_arrays_safely() {
        let mut bytes = header(3, 1, 3);
        let long_text = "x".repeat(4096);
        push_kv_string(&mut bytes, "general.description", &long_text);
        push_kv_u32_array(
            &mut bytes,
            "tokenizer.scores",
            &(0u32..32).collect::<Vec<_>>(),
        );
        push_kv_u64(&mut bytes, "general.parameter_count", 7_000_000_000);
        bytes.extend_from_slice(&[0x11; 64]);

        let limits = GgufMetadataLimits {
            max_entries: 10,
            max_key_bytes: 128,
            max_string_value_bytes: 32,
            max_array_preview_elements: 4,
            max_metadata_bytes: 16 * 1024,
        };
        let inspection = inspect_gguf_reader_with_limits(ChunkedReader::new(&bytes, 19), limits)
            .expect("leitura não falha");

        assert_eq!(inspection.digest_hex, model_digest(&bytes));
        assert!(inspection.header.ok);
        assert!(inspection.metadata_error.is_none());
        assert!(inspection.metadata_truncated);
        assert_eq!(inspection.metadata_entries.len(), 3);
        assert!(inspection.metadata_entries[0].truncated);
        assert!(inspection.metadata_entries[0].value.ends_with('…'));
        assert!(inspection.metadata_entries[1].truncated);
        assert!(inspection.metadata_entries[1].value.contains("32 items"));
        assert_eq!(inspection.metadata_entries[2].value, "7000000000");
        assert!(!inspection.metadata_entries[2].truncated);
    }

    #[test]
    fn inspect_gguf_reader_handles_hostile_kv_count_and_string_length_without_oom() {
        // Caso 1: kv_count hostil (2^40) em um arquivo pequeno
        let mut hostile_count = header(3, 0, 1i64 << 40);
        push_kv_string(&mut hostile_count, "general.architecture", "llama");
        push_kv_u32(&mut hostile_count, "llama.block_count", 32);

        let limits = GgufMetadataLimits {
            max_entries: 2,
            ..GgufMetadataLimits::default()
        };
        let report_count =
            inspect_gguf_reader_with_limits(&hostile_count[..], limits).expect("leitura não falha");
        assert_eq!(report_count.digest_hex, model_digest(&hostile_count));
        assert!(report_count.header.ok);
        assert!(report_count.metadata_truncated);
        assert_eq!(report_count.metadata_entries.len(), 2);

        // Caso 2: string com comprimento declarado de 1 TiB
        let mut hostile_str = header(3, 0, 1);
        push_gguf_str(&mut hostile_str, "general.name");
        hostile_str.extend_from_slice(&8u32.to_le_bytes());
        hostile_str.extend_from_slice(&(1u64 << 40).to_le_bytes());
        hostile_str.extend_from_slice(b"tail");

        let report_str = inspect_gguf_reader(&hostile_str[..])
            .expect("leitura não falha mesmo com tamanho hostil");
        assert_eq!(report_str.digest_hex, model_digest(&hostile_str));
        assert!(report_str.header.ok);
        assert!(report_str.metadata_truncated);
        assert!(report_str.metadata_entries.is_empty());
    }

    #[test]
    fn inspect_gguf_reader_reports_malformed_kv_without_failing_header_or_digest() {
        let mut bytes = header(3, 1, 2);
        push_kv_string(&mut bytes, "general.architecture", "mistral");
        // Segundo par tem tag de tipo inválida (99)
        push_gguf_str(&mut bytes, "broken.key");
        bytes.extend_from_slice(&99u32.to_le_bytes());
        bytes.extend_from_slice(&[0xFF; 16]);

        let inspection = inspect_gguf_reader(&bytes[..]).expect("leitura não falha");
        assert_eq!(inspection.digest_hex, model_digest(&bytes));
        assert!(inspection.header.ok);
        assert_eq!(inspection.metadata_entries.len(), 1);
        assert_eq!(inspection.metadata_entries[0].key, "general.architecture");
        assert!(inspection.metadata_error.is_some());
    }

    // --- atestação em streaming digest (>256 MiB / limiar customizado) -----

    /// Reader sintético sem alocação do corpo: emite um cabeçalho GGUF válido
    /// seguido de bytes repetidos até `total_len`.
    struct SyntheticLargeGgufReader {
        header: Vec<u8>,
        total_len: u64,
        pos: u64,
        fill_byte: u8,
    }

    impl SyntheticLargeGgufReader {
        fn new(total_len: u64, fill_byte: u8) -> Self {
            Self {
                header: header(3, 4, 0),
                total_len,
                pos: 0,
                fill_byte,
            }
        }
    }

    impl Read for SyntheticLargeGgufReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.total_len {
                return Ok(0);
            }
            let remaining = self.total_len - self.pos;
            let to_write = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let mut written = 0;

            let header_len = self.header.len() as u64;
            if self.pos < header_len {
                let start = self.pos as usize;
                let header_take = (self.header.len() - start).min(to_write);
                buf[..header_take].copy_from_slice(&self.header[start..start + header_take]);
                written += header_take;
                self.pos += header_take as u64;
            }
            if written < to_write {
                buf[written..to_write].fill(self.fill_byte);
                self.pos += (to_write - written) as u64;
                written = to_write;
            }
            Ok(written)
        }
    }

    /// Constrói uma atestação em modo digest-binding (onde o payload da folha
    /// Merkle é um manifesto leve, mas `payload_sha256_hex` é o digest SHA-256
    /// do modelo grande).
    fn digest_bound_attestation(model_digest_hex: &str) -> (String, TrustRoot) {
        let digest_bytes =
            arkhe_verify_primitives::hex::decode_hex(model_digest_hex).expect("hex válido");
        let digest: [u8; 32] = digest_bytes.try_into().expect("32 bytes");
        // Em modo digest-binding, a folha Merkle é um manifesto leve com o digest.
        let manifest = format!("{{\"model_sha256\":\"{model_digest_hex}\"}}");
        let leaves = vec![
            b"other-leaf".to_vec(),
            manifest.as_bytes().to_vec(),
            b"third-leaf".to_vec(),
        ];
        let leaf_index = 1u64;
        let tree_size = leaves.len() as u64;
        let root = merkle_root_from_leaves(&leaves);
        let proof: Vec<u8> =
            arkhe_verify_primitives::merkle::inclusion_proof(&leaves, leaf_index as usize)
                .expect("valid leaf index")
                .into_iter()
                .flatten()
                .collect();

        let subject = arkhe_verify_wasm::attestation::attestation_subject(
            &digest, &root, leaf_index, tree_size,
        );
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
            "payload_b64": base64_encode(manifest.as_bytes()),
            "payload_sha256_hex": model_digest_hex,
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
        .expect("parse");
        (json, trust_root)
    }

    #[test]
    fn streaming_digest_binding_verifies_model_above_threshold_without_full_payload() {
        let model_bytes = model();
        let model_hash = model_digest(&model_bytes);
        let (json, trust_root) = digest_bound_attestation(&model_hash);

        let report = verify_model_attestation_reader_with_threshold(
            ChunkedReader::new(&model_bytes, 19),
            model_bytes.len() as u64,
            &json,
            &trust_root,
            (model_bytes.len() - 1) as u64,
        )
        .expect("leitura não falha");

        assert!(report.ok, "erro: {:?}", report.error);
        assert_eq!(report.binding_mode, GgufBindingMode::StreamingDigest);
        assert!(!report.payload_is_model);
        assert!(report.header.ok);
        assert!(report.link.as_ref().is_some_and(|l| l.ok));
        assert!(report.attestation.ok);
        assert!(report.error.is_none());

        // Agora altera o último byte do modelo — o digest diverge e a verificação falha.
        let mut tampered = model_bytes.clone();
        *tampered.last_mut().expect("non-empty") ^= 0xFF;
        let failed = verify_model_attestation_reader_with_threshold(
            ChunkedReader::new(&tampered, 19),
            tampered.len() as u64,
            &json,
            &trust_root,
            (tampered.len() - 1) as u64,
        )
        .expect("leitura não falha");

        assert!(!failed.ok);
        assert_eq!(failed.binding_mode, GgufBindingMode::StreamingDigest);
        assert!(!failed.payload_is_model);
        assert!(failed.link.as_ref().is_some_and(|l| !l.ok));
        assert!(failed.error.is_some());
    }

    #[test]
    fn streaming_digest_binding_verifies_over_256_mib_synthetic_reader() {
        let large_len = MAX_FULL_PAYLOAD_BINDING_BYTES + 4096;
        let digest = model_digest_reader(SyntheticLargeGgufReader::new(large_len, 0x42))
            .expect("digest de leitor sintético >256 MiB");
        let (json, trust_root) = digest_bound_attestation(&digest);

        let report = verify_model_attestation_reader(
            SyntheticLargeGgufReader::new(large_len, 0x42),
            large_len,
            &json,
            &trust_root,
        )
        .expect("verificação em streaming >256 MiB não falha");

        assert!(report.ok, "erro: {:?}", report.error);
        assert_eq!(report.binding_mode, GgufBindingMode::StreamingDigest);
        assert!(!report.payload_is_model);
        assert!(report.header.ok);
        assert!(report.link.as_ref().is_some_and(|l| l.ok));
        assert!(report.attestation.ok);
    }

    #[test]
    fn gguf_pqc_strict_accepts_hybrid_and_ml_dsa_65_and_rejects_downgrade_partial_and_empty_context(
    ) {
        let model_bytes = model();
        let digest = sha256_bytes(&model_bytes);
        let digest_hex = encode_hex(&digest);
        let subject = gguf_signature_subject(&digest);

        let ed_sk = SigningKey::from_bytes(&[0x71u8; 32]);
        let ed_pk = ed_sk.verifying_key().to_bytes();
        let ed_sig = ed_sk.sign(&subject).to_bytes();

        let (ml_pk, ml_sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x72u8; 32]);
        let ml_pk_bytes = ml_pk.to_bytes().to_vec();
        let ml_sig = ml_sk
            .sign_deterministic(&subject, GGUF_FIPS204_CONTEXT)
            .expect("sign ml-dsa-65");

        let trusted = GgufTrustedKeys {
            ed25519_keys: vec![ed_pk],
            ml_dsa_65_keys: vec![ml_pk_bytes.clone()],
        };

        let ctx_str = String::from_utf8_lossy(GGUF_FIPS204_CONTEXT).into_owned();

        // 1. Downgrade clássico ED25519 DEVE falhar fail-closed sob PqcStrict.
        let legacy_ed_sig = GgufArtifactSignature {
            algorithm: GgufSignatureAlgorithm::Ed25519,
            model_sha256_hex: digest_hex.clone(),
            ed25519_public_key_hex: Some(encode_hex(&ed_pk)),
            ed25519_signature_hex: Some(encode_hex(&ed_sig)),
            ml_dsa_65_public_key_hex: None,
            ml_dsa_65_signature_hex: None,
            fips204_context: None,
        };
        let downgrade_report = verify_gguf_signature(
            &model_bytes,
            &legacy_ed_sig,
            &trusted,
            GgufPqcPolicy::PqcStrict,
        );
        assert!(!downgrade_report.ok);
        assert!(downgrade_report
            .error
            .as_deref()
            .is_some_and(|e| e.contains("pqc_strict")));

        // 2. Assinatura híbrida válida HYBRID_ED25519_ML_DSA_65 DEVE passar sob PqcStrict.
        let valid_hybrid = GgufArtifactSignature {
            algorithm: GgufSignatureAlgorithm::HybridEd25519MlDsa65,
            model_sha256_hex: digest_hex.clone(),
            ed25519_public_key_hex: Some(encode_hex(&ed_pk)),
            ed25519_signature_hex: Some(encode_hex(&ed_sig)),
            ml_dsa_65_public_key_hex: Some(encode_hex(&ml_pk_bytes)),
            ml_dsa_65_signature_hex: Some(encode_hex(&ml_sig)),
            fips204_context: Some(ctx_str.clone()),
        };
        let hybrid_report = verify_gguf_signature(
            &model_bytes,
            &valid_hybrid,
            &trusted,
            GgufPqcPolicy::PqcStrict,
        );
        assert!(hybrid_report.ok, "erro: {:?}", hybrid_report.error);
        assert_eq!(hybrid_report.ed25519_ok, Some(true));
        assert_eq!(hybrid_report.ml_dsa_65_ok, Some(true));

        // 3. Assinatura híbrida parcial (sem ML-DSA-65) DEVE falhar fail-closed.
        let mut partial_missing_ml = valid_hybrid.clone();
        partial_missing_ml.ml_dsa_65_signature_hex = None;
        let partial_report = verify_gguf_signature(
            &model_bytes,
            &partial_missing_ml,
            &trusted,
            GgufPqcPolicy::PqcStrict,
        );
        assert!(!partial_report.ok);
        assert_eq!(partial_report.ed25519_ok, Some(true));
        assert_eq!(partial_report.ml_dsa_65_ok, Some(false));

        // 4. Assinatura híbrida com ML-DSA-65 corrompido DEVE falhar fail-closed.
        let mut bad_ml = ml_sig;
        bad_ml[0] ^= 0xff;
        let mut corrupted_ml = valid_hybrid.clone();
        corrupted_ml.ml_dsa_65_signature_hex = Some(encode_hex(&bad_ml));
        let corrupted_ml_report = verify_gguf_signature(
            &model_bytes,
            &corrupted_ml,
            &trusted,
            GgufPqcPolicy::PqcStrict,
        );
        assert!(!corrupted_ml_report.ok);
        assert_eq!(corrupted_ml_report.ml_dsa_65_ok, Some(false));

        // 5. Assinatura híbrida com Ed25519 corrompido DEVE falhar fail-closed.
        let mut bad_ed = ed_sig;
        bad_ed[0] ^= 0xff;
        let mut corrupted_ed = valid_hybrid.clone();
        corrupted_ed.ed25519_signature_hex = Some(encode_hex(&bad_ed));
        let corrupted_ed_report = verify_gguf_signature(
            &model_bytes,
            &corrupted_ed,
            &trusted,
            GgufPqcPolicy::PqcStrict,
        );
        assert!(!corrupted_ed_report.ok);
        assert_eq!(corrupted_ed_report.ed25519_ok, Some(false));

        // 6. Contexto FIPS 204 vazio DEVE falhar fail-closed.
        let mut empty_ctx = valid_hybrid.clone();
        empty_ctx.fips204_context = Some(String::new());
        let empty_ctx_report =
            verify_gguf_signature(&model_bytes, &empty_ctx, &trusted, GgufPqcPolicy::PqcStrict);
        assert!(!empty_ctx_report.ok);

        // 7. Assinatura pura ML_DSA_65 válida DEVE passar sob PqcStrict.
        let valid_ml = GgufArtifactSignature {
            algorithm: GgufSignatureAlgorithm::MlDsa65,
            model_sha256_hex: digest_hex,
            ed25519_public_key_hex: None,
            ed25519_signature_hex: None,
            ml_dsa_65_public_key_hex: Some(encode_hex(&ml_pk_bytes)),
            ml_dsa_65_signature_hex: Some(encode_hex(&ml_sig)),
            fips204_context: Some(ctx_str),
        };
        let ml_report =
            verify_gguf_signature(&model_bytes, &valid_ml, &trusted, GgufPqcPolicy::PqcStrict);
        assert!(ml_report.ok, "erro: {:?}", ml_report.error);
        assert_eq!(ml_report.ed25519_ok, None);
        assert_eq!(ml_report.ml_dsa_65_ok, Some(true));

        // 8. Política legada explícita pré-2028 permite ED25519 válido.
        let legacy_ok = verify_gguf_signature(
            &model_bytes,
            &legacy_ed_sig,
            &trusted,
            GgufPqcPolicy::LegacyAllowEd25519,
        );
        assert!(legacy_ok.ok, "erro: {:?}", legacy_ok.error);
        assert_eq!(legacy_ok.ed25519_ok, Some(true));
    }

    #[test]
    fn gguf_attestation_with_pqc_strict_rejects_v1_classic_downgrade() {
        let model_bytes = model();
        let digest_hex = model_digest(&model_bytes);
        let (json, trust_root) = digest_bound_attestation(&digest_hex);

        let strict_report = verify_model_attestation_with_policy(
            &model_bytes,
            &json,
            &trust_root,
            GgufPqcPolicy::PqcStrict,
        );
        assert!(!strict_report.ok);
        assert!(strict_report
            .error
            .as_deref()
            .is_some_and(|e| e.contains("pqc_strict")));
    }
}
