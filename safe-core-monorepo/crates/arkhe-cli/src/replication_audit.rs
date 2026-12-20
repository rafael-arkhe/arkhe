//! Contrato canônico de auditoria de pacotes de replicação independente (`verify-replication`).
//!
//! Define exclusivamente os tipos de entrada, manifesto, veredito estruturado,
//! erros tipados e a trait de validação fail-closed para verificação determinística
//! de hashes SHA-256, seeds reproduzíveis, selo de protocolo e contabilidade de custo.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::fs;
use std::io::BufReader;
use std::path::{Component, Path, PathBuf};

use arkhe_verify::gguf::model_digest_reader;
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};

/// Tolerância numérica para comparação aritmética na contabilidade de custo.
const COST_EPSILON: f64 = 1e-6;

/// Código de saída para pacote 100% íntegro.
pub const REPLICATION_EXIT_OK: u8 = 0;

/// Código de saída para falha de verificação/integridade do pacote.
pub const REPLICATION_EXIT_VERIFICATION_FAILED: u8 = 1;

/// Código de saída para erro de entrada, argumento ou schema inválido.
pub const REPLICATION_EXIT_INVALID_INPUT: u8 = 2;

/// Nome padrão do arquivo de manifesto procurado quando um diretório é informado.
pub const DEFAULT_MANIFEST_FILENAME: &str = "replication_manifest.json";

/// Nome alternativo aceito quando um diretório é informado sem `replication_manifest.json`.
pub const FALLBACK_MANIFEST_FILENAME: &str = "manifest.json";

/// Formato de saída suportado pelo subcomando `verify-replication`.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplicationOutputFormat {
    /// Relatório estruturado em JSON (padrão fail-closed auditável).
    #[default]
    Json,
    /// Relatório resumido em texto legível.
    Text,
}

/// Argumentos do subcomando canônico `arkhe verify-replication`.
#[derive(Args, Debug, Clone)]
pub struct VerifyReplicationArgs {
    /// Caminho do arquivo de manifesto JSON ou do diretório do pacote de replicação.
    pub bundle: PathBuf,
    /// Diretório base para resolução dos caminhos relativos dos artefatos
    /// (padrão: diretório pai do arquivo de manifesto).
    #[arg(long = "base-dir")]
    pub base_dir: Option<PathBuf>,
    /// Emite o veredito em JSON estruturado (alias explícito de `--format json`).
    #[arg(long)]
    pub json: bool,
    /// Formato de saída do relatório (`json` ou `text`).
    #[arg(long, value_enum, default_value_t = ReplicationOutputFormat::Json)]
    pub format: ReplicationOutputFormat,
    /// Selo de protocolo esperado (digest SHA-256 em hex) para fixação estrita.
    #[arg(long = "expected-protocol-seal")]
    pub expected_protocol_seal: Option<String>,
    /// Teto máximo de custo total permitido para o pacote de replicação.
    #[arg(long = "max-cost")]
    pub max_cost: Option<f64>,
    /// Grava o relatório em arquivo em vez de stdout.
    #[arg(short = 'o', long = "output")]
    pub output: Option<PathBuf>,
}

impl VerifyReplicationArgs {
    /// Retorna o formato efetivo de saída, priorizando `--json` quando informado.
    #[must_use]
    pub fn effective_format(&self) -> ReplicationOutputFormat {
        if self.json {
            ReplicationOutputFormat::Json
        } else {
            self.format
        }
    }
}

/// Manifesto declarativo de um pacote de replicação independente.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationManifest {
    /// Versão do schema do manifesto (ex.: `"arkhe.replication.v1"`).
    pub schema_version: String,
    /// Identificador único do pacote de replicação.
    pub bundle_id: String,
    /// Selo criptográfico do protocolo de execução/avaliação.
    pub protocol_seal: ProtocolSeal,
    /// Lista não vazia e sem duplicatas de seeds reproduzíveis utilizadas no experimento.
    pub seeds: Vec<u64>,
    /// Lista não vazia de artefatos referenciados com seus hashes SHA-256 esperados.
    pub artifacts: Vec<ReplicationArtifactEntry>,
    /// Contabilidade determinística de custo do experimento.
    pub cost_accounting: CostAccounting,
}

/// Selo de protocolo que vincula o experimento a uma especificação versionada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolSeal {
    /// Identificador canônico do protocolo (ex.: `"acal-ablation-v1"`).
    pub protocol_id: String,
    /// Versão do protocolo (ex.: `"1.0.0"`).
    pub version: String,
    /// Digest SHA-256 hexadecimal (64 caracteres) do protocolo selado.
    pub seal_sha256: String,
}

/// Entrada de artefato referenciado no manifesto de replicação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationArtifactEntry {
    /// Papel do artefato no pacote (ex.: `"model"`, `"harness"`, `"dataset"`, `"report"`).
    pub role: String,
    /// Caminho relativo ao diretório base do pacote (sem `..` nem caminho absoluto).
    pub path: String,
    /// Hash SHA-256 hexadecimal esperado (64 caracteres).
    pub sha256: String,
    /// Tamanho esperado do arquivo em bytes, quando declarado.
    #[serde(default)]
    pub bytes: Option<u64>,
}

/// Contabilidade de custo declarada para a execução de replicação.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CostAccounting {
    /// Código da moeda (ex.: `"USD"`, `"BRL"`).
    pub currency: String,
    /// Custo de computação (finito e `>= 0.0`).
    pub compute_cost: f64,
    /// Custo de armazenamento (finito e `>= 0.0`).
    pub storage_cost: f64,
    /// Custo de rede/transferência (finito e `>= 0.0`).
    pub network_cost: f64,
    /// Outros custos operacionais (finito e `>= 0.0`; padrão `0.0`).
    #[serde(default)]
    pub other_cost: f64,
    /// Custo total declarado, que deve coincidir com a soma dos componentes.
    pub total_cost: f64,
    /// Limite orçamentário opcional; quando presente, `total_cost <= budget_limit`.
    #[serde(default)]
    pub budget_limit: Option<f64>,
}

/// Resultado individual da verificação de um artefato do manifesto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactVerificationResult {
    /// Papel do artefato no pacote.
    pub role: String,
    /// Caminho relativo declarado no manifesto.
    pub path: String,
    /// Hash SHA-256 esperado (normalizado em minúsculas quando válido).
    pub expected_sha256: String,
    /// Hash SHA-256 calculado a partir do arquivo em disco, quando legível.
    pub actual_sha256: Option<String>,
    /// Indica se o artefato passou integralmente em todas as verificações.
    pub ok: bool,
}

/// Erros estruturados emitidos durante a auditoria de um pacote de replicação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum ReplicationCheckError {
    /// Arquivo de manifesto não encontrado no caminho informado.
    ManifestNotFound {
        /// Caminho esperado do manifesto.
        path: String,
    },
    /// Falha de leitura de I/O ao abrir ou ler o manifesto.
    ManifestReadError {
        /// Caminho do manifesto.
        path: String,
        /// Detalhe do erro de I/O.
        detail: String,
    },
    /// Manifesto JSON sintaticamente inválido ou fora do schema estrito.
    InvalidManifestSchema {
        /// Detalhe da violação de schema.
        detail: String,
    },
    /// Argumento de linha de comando inválido (ex.: `--max-cost` negativo ou NaN).
    InvalidCliArgument {
        /// Detalhe do argumento inválido.
        detail: String,
    },
    /// Campo `schema_version` vazio ou apenas espaços.
    EmptySchemaVersion,
    /// Campo `bundle_id` vazio ou apenas espaços.
    EmptyBundleId,
    /// Lista `seeds` ausente ou vazia.
    MissingSeeds,
    /// Seed duplicada encontrada na lista de seeds reproduzíveis.
    DuplicateSeed {
        /// Valor da seed duplicada.
        seed: u64,
    },
    /// Selo de protocolo incompleto ou com digest SHA-256 malformado.
    InvalidProtocolSeal {
        /// Detalhe da violação no selo de protocolo.
        detail: String,
    },
    /// Selo de protocolo não corresponde ao esperado via `--expected-protocol-seal`.
    ProtocolSealMismatch {
        /// Digest esperado.
        expected: String,
        /// Digest presente no manifesto.
        actual: String,
    },
    /// Lista `artifacts` vazia.
    MissingArtifacts,
    /// Papel (`role`) de artefato vazio.
    EmptyArtifactRole {
        /// Caminho do artefato com papel inválido.
        path: String,
    },
    /// Caminho de artefato inseguro (absoluto, vazio ou com travessia `..`).
    UnsafeArtifactPath {
        /// Caminho rejeitado.
        path: String,
    },
    /// Caminho de artefato duplicado no manifesto.
    DuplicateArtifactPath {
        /// Caminho duplicado.
        path: String,
    },
    /// Hash SHA-256 esperado em formato inválido (não possui 64 dígitos hexadecimais).
    InvalidArtifactDigestFormat {
        /// Caminho do artefato.
        path: String,
        /// Valor inválido informado no manifesto.
        expected: String,
    },
    /// Artefato referenciado no manifesto não existe no disco ou não é arquivo regular.
    ArtifactNotFound {
        /// Caminho do artefato ausente.
        path: String,
    },
    /// Erro de I/O ao ler o artefato referenciado.
    ArtifactReadError {
        /// Caminho do artefato.
        path: String,
        /// Detalhe do erro de I/O.
        detail: String,
    },
    /// Tamanho real do artefato diverge do campo `bytes` declarado.
    ArtifactSizeMismatch {
        /// Caminho do artefato.
        path: String,
        /// Tamanho esperado em bytes.
        expected: u64,
        /// Tamanho real observado em bytes.
        actual: u64,
    },
    /// Hash SHA-256 real do artefato diverge do hash declarado no manifesto.
    ArtifactHashMismatch {
        /// Caminho do artefato adulterado.
        path: String,
        /// Hash SHA-256 esperado.
        expected: String,
        /// Hash SHA-256 calculado.
        actual: String,
    },
    /// Contabilidade de custo contém moeda vazia, valor negativo ou não finito.
    InvalidCostAccounting {
        /// Detalhe da inconsistência na contabilidade de custo.
        detail: String,
    },
    /// Soma dos custos componentes diverge de `total_cost`.
    CostTotalMismatch {
        /// Total declarado no manifesto.
        declared_total: String,
        /// Soma determinística calculada dos componentes.
        computed_total: String,
    },
    /// Custo total ultrapassa o orçamento declarado ou o teto `--max-cost`.
    CostBudgetExceeded {
        /// Custo total declarado.
        total_cost: String,
        /// Limite aplicável excedido.
        limit: String,
    },
}

impl ReplicationCheckError {
    /// Retorna o código de saída associado a esta classe de erro:
    /// `2` para entrada/schema inválido e `1` para falha de verificação/integridade.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::ManifestNotFound { .. }
            | Self::ManifestReadError { .. }
            | Self::InvalidManifestSchema { .. }
            | Self::InvalidCliArgument { .. } => REPLICATION_EXIT_INVALID_INPUT,
            _ => REPLICATION_EXIT_VERIFICATION_FAILED,
        }
    }
}

impl fmt::Display for ReplicationCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ManifestNotFound { path } => {
                write!(f, "manifesto de replicação não encontrado em `{path}`")
            }
            Self::ManifestReadError { path, detail } => {
                write!(f, "falha ao ler manifesto `{path}`: {detail}")
            }
            Self::InvalidManifestSchema { detail } => {
                write!(f, "schema inválido no manifesto de replicação: {detail}")
            }
            Self::InvalidCliArgument { detail } => {
                write!(f, "argumento inválido: {detail}")
            }
            Self::EmptySchemaVersion => write!(f, "campo `schema_version` não pode ser vazio"),
            Self::EmptyBundleId => write!(f, "campo `bundle_id` não pode ser vazio"),
            Self::MissingSeeds => {
                write!(f, "lista de seeds reproduzíveis ausente ou vazia")
            }
            Self::DuplicateSeed { seed } => {
                write!(f, "seed reproduzível duplicada no manifesto: {seed}")
            }
            Self::InvalidProtocolSeal { detail } => {
                write!(f, "selo de protocolo inválido: {detail}")
            }
            Self::ProtocolSealMismatch { expected, actual } => write!(
                f,
                "selo de protocolo divergente: esperado `{expected}`, encontrado `{actual}`"
            ),
            Self::MissingArtifacts => {
                write!(f, "lista de artefatos do manifesto não pode ser vazia")
            }
            Self::EmptyArtifactRole { path } => {
                write!(f, "artefato `{path}` possui campo `role` vazio")
            }
            Self::UnsafeArtifactPath { path } => {
                write!(f, "caminho de artefato inseguro rejeitado: `{path}`")
            }
            Self::DuplicateArtifactPath { path } => {
                write!(f, "caminho de artefato duplicado no manifesto: `{path}`")
            }
            Self::InvalidArtifactDigestFormat { path, expected } => write!(
                f,
                "hash SHA-256 inválido para `{path}`: `{expected}` (esperados 64 dígitos hex)"
            ),
            Self::ArtifactNotFound { path } => {
                write!(f, "artefato referenciado não encontrado: `{path}`")
            }
            Self::ArtifactReadError { path, detail } => {
                write!(f, "falha ao ler artefato `{path}`: {detail}")
            }
            Self::ArtifactSizeMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "tamanho divergente para `{path}`: esperado {expected} bytes, encontrado {actual} bytes"
            ),
            Self::ArtifactHashMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "hash SHA-256 divergente para `{path}`: esperado `{expected}`, calculado `{actual}`"
            ),
            Self::InvalidCostAccounting { detail } => {
                write!(f, "contabilidade de custo inválida: {detail}")
            }
            Self::CostTotalMismatch {
                declared_total,
                computed_total,
            } => write!(
                f,
                "soma de custos inconsistente: declarado {declared_total}, calculado {computed_total}"
            ),
            Self::CostBudgetExceeded { total_cost, limit } => write!(
                f,
                "custo total {total_cost} excede o limite permitido de {limit}"
            ),
        }
    }
}

impl std::error::Error for ReplicationCheckError {}

/// Veredito estruturado e auditável produzido pela verificação de um pacote de replicação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicationAuditVerdict {
    /// `true` somente quando 100% das verificações passam sem nenhum erro.
    pub ok: bool,
    /// Código de saída determinístico (`0`, `1` ou `2`).
    pub exit_code: u8,
    /// Caminho do manifesto avaliado.
    pub manifest_path: String,
    /// Identificador do pacote quando o manifesto foi carregado.
    pub bundle_id: Option<String>,
    /// Versão do schema quando o manifesto foi carregado.
    pub schema_version: Option<String>,
    /// Indica se o selo de protocolo passou na validação.
    pub protocol_seal_valid: bool,
    /// Quantidade de seeds declaradas no manifesto.
    pub seeds_count: usize,
    /// Indica se a lista de seeds é não vazia e sem duplicatas.
    pub seeds_valid: bool,
    /// Quantidade de artefatos que passaram integralmente na verificação SHA-256.
    pub artifacts_verified: usize,
    /// Quantidade total de artefatos listados no manifesto.
    pub artifacts_total: usize,
    /// Resultado detalhado por artefato verificado.
    pub artifact_results: Vec<ArtifactVerificationResult>,
    /// Indica se a contabilidade de custo passou nas verificações aritméticas e de orçamento.
    pub cost_accounting_valid: bool,
    /// Lista ordenada de violações detectadas (vazia se e somente se `ok == true`).
    pub errors: Vec<ReplicationCheckError>,
}

/// Contrato de validação fail-closed para pacotes de replicação independente.
pub trait ReplicationAuditor {
    /// Audita o pacote de replicação indicado em `args` e retorna um veredito estruturado.
    fn audit(&self, args: &VerifyReplicationArgs) -> ReplicationAuditVerdict;
}

/// Implementação canônica e determinística de [`ReplicationAuditor`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CanonicalReplicationAuditor;

impl ReplicationAuditor for CanonicalReplicationAuditor {
    fn audit(&self, args: &VerifyReplicationArgs) -> ReplicationAuditVerdict {
        if let Some(err) = validate_cli_args(args) {
            return invalid_input_verdict(args.bundle.display().to_string(), err);
        }

        let manifest_path = match resolve_manifest_path(&args.bundle) {
            Ok(path) => path,
            Err(err) => return invalid_input_verdict(args.bundle.display().to_string(), err),
        };
        let manifest_path_str = manifest_path.display().to_string();

        let raw = match fs::read_to_string(&manifest_path) {
            Ok(content) => content,
            Err(err) => {
                let check_err = if err.kind() == std::io::ErrorKind::NotFound {
                    ReplicationCheckError::ManifestNotFound {
                        path: manifest_path_str.clone(),
                    }
                } else {
                    ReplicationCheckError::ManifestReadError {
                        path: manifest_path_str.clone(),
                        detail: err.to_string(),
                    }
                };
                return invalid_input_verdict(manifest_path_str, check_err);
            }
        };

        let manifest: ReplicationManifest = match serde_json::from_str(&raw) {
            Ok(m) => m,
            Err(err) => {
                return invalid_input_verdict(
                    manifest_path_str,
                    ReplicationCheckError::InvalidManifestSchema {
                        detail: err.to_string(),
                    },
                );
            }
        };

        let base_dir = args
            .base_dir
            .clone()
            .or_else(|| {
                manifest_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
            })
            .unwrap_or_else(|| PathBuf::from("."));

        audit_manifest(&manifest, &manifest_path_str, &base_dir, args)
    }
}

/// Renderiza um [`ReplicationAuditVerdict`] em formato texto legível para terminais.
#[must_use]
pub fn render_verdict_text(verdict: &ReplicationAuditVerdict) -> String {
    let mut out = String::new();
    let status = if verdict.ok { "PASS" } else { "FAIL" };
    let _ = writeln!(out, "=== Auditoria de Pacote de Replicação ({status}) ===");
    let _ = writeln!(out, "Manifesto:        {}", verdict.manifest_path);
    if let Some(id) = &verdict.bundle_id {
        let _ = writeln!(out, "Pacote:           {id}");
    }
    if let Some(schema) = &verdict.schema_version {
        let _ = writeln!(out, "Schema:           {schema}");
    }
    let _ = writeln!(
        out,
        "Selo de protocolo: {}",
        if verdict.protocol_seal_valid {
            "OK"
        } else {
            "FALHA"
        }
    );
    let _ = writeln!(
        out,
        "Seeds:            {} ({})",
        verdict.seeds_count,
        if verdict.seeds_valid { "OK" } else { "FALHA" }
    );
    let _ = writeln!(
        out,
        "Artefatos:        {}/{}",
        verdict.artifacts_verified, verdict.artifacts_total
    );
    let _ = writeln!(
        out,
        "Custo:            {}",
        if verdict.cost_accounting_valid {
            "OK"
        } else {
            "FALHA"
        }
    );
    if !verdict.errors.is_empty() {
        let _ = writeln!(out, "Violações ({}):", verdict.errors.len());
        for err in &verdict.errors {
            let _ = writeln!(out, "  - {err}");
        }
    }
    out
}

fn validate_cli_args(args: &VerifyReplicationArgs) -> Option<ReplicationCheckError> {
    if let Some(max_cost) = args.max_cost {
        if !max_cost.is_finite() || max_cost < 0.0 {
            return Some(ReplicationCheckError::InvalidCliArgument {
                detail: format!(
                    "`--max-cost` deve ser finito e não negativo (recebido: {max_cost})"
                ),
            });
        }
    }
    if let Some(expected) = &args.expected_protocol_seal {
        if !is_valid_sha256_hex(expected) {
            return Some(ReplicationCheckError::InvalidCliArgument {
                detail: format!(
                    "`--expected-protocol-seal` deve conter 64 dígitos hexadecimais (recebido: `{expected}`)"
                ),
            });
        }
    }
    None
}

fn resolve_manifest_path(bundle: &Path) -> Result<PathBuf, ReplicationCheckError> {
    if !bundle.exists() {
        return Err(ReplicationCheckError::ManifestNotFound {
            path: bundle.display().to_string(),
        });
    }
    if bundle.is_dir() {
        let primary = bundle.join(DEFAULT_MANIFEST_FILENAME);
        if primary.is_file() {
            return Ok(primary);
        }
        let fallback = bundle.join(FALLBACK_MANIFEST_FILENAME);
        if fallback.is_file() {
            return Ok(fallback);
        }
        return Err(ReplicationCheckError::ManifestNotFound {
            path: primary.display().to_string(),
        });
    }
    Ok(bundle.to_path_buf())
}

fn invalid_input_verdict(
    manifest_path: String,
    err: ReplicationCheckError,
) -> ReplicationAuditVerdict {
    let exit_code = err.exit_code();
    ReplicationAuditVerdict {
        ok: false,
        exit_code,
        manifest_path,
        bundle_id: None,
        schema_version: None,
        protocol_seal_valid: false,
        seeds_count: 0,
        seeds_valid: false,
        artifacts_verified: 0,
        artifacts_total: 0,
        artifact_results: Vec::new(),
        cost_accounting_valid: false,
        errors: vec![err],
    }
}

fn audit_manifest(
    manifest: &ReplicationManifest,
    manifest_path: &str,
    base_dir: &Path,
    args: &VerifyReplicationArgs,
) -> ReplicationAuditVerdict {
    let mut errors = Vec::new();

    if manifest.schema_version.trim().is_empty() {
        errors.push(ReplicationCheckError::EmptySchemaVersion);
    }
    if manifest.bundle_id.trim().is_empty() {
        errors.push(ReplicationCheckError::EmptyBundleId);
    }

    let protocol_seal_valid = validate_protocol_seal(
        &manifest.protocol_seal,
        args.expected_protocol_seal.as_deref(),
        &mut errors,
    );
    let seeds_valid = validate_seeds(&manifest.seeds, &mut errors);
    let (artifact_results, artifacts_verified) =
        validate_artifacts(&manifest.artifacts, base_dir, &mut errors);
    let cost_accounting_valid =
        validate_cost_accounting(&manifest.cost_accounting, args.max_cost, &mut errors);

    let artifacts_total = manifest.artifacts.len();
    let ok = errors.is_empty()
        && protocol_seal_valid
        && seeds_valid
        && cost_accounting_valid
        && artifacts_total > 0
        && artifacts_verified == artifacts_total;

    let exit_code = if ok {
        REPLICATION_EXIT_OK
    } else if errors
        .iter()
        .any(|e| e.exit_code() == REPLICATION_EXIT_INVALID_INPUT)
    {
        REPLICATION_EXIT_INVALID_INPUT
    } else {
        REPLICATION_EXIT_VERIFICATION_FAILED
    };

    ReplicationAuditVerdict {
        ok,
        exit_code,
        manifest_path: manifest_path.to_string(),
        bundle_id: Some(manifest.bundle_id.clone()),
        schema_version: Some(manifest.schema_version.clone()),
        protocol_seal_valid,
        seeds_count: manifest.seeds.len(),
        seeds_valid,
        artifacts_verified,
        artifacts_total,
        artifact_results,
        cost_accounting_valid,
        errors,
    }
}

fn validate_protocol_seal(
    seal: &ProtocolSeal,
    expected_seal: Option<&str>,
    errors: &mut Vec<ReplicationCheckError>,
) -> bool {
    let start_len = errors.len();

    if seal.protocol_id.trim().is_empty() {
        errors.push(ReplicationCheckError::InvalidProtocolSeal {
            detail: "campo `protocol_id` não pode ser vazio".to_string(),
        });
    }
    if seal.version.trim().is_empty() {
        errors.push(ReplicationCheckError::InvalidProtocolSeal {
            detail: "campo `version` não pode ser vazio".to_string(),
        });
    }
    if !is_valid_sha256_hex(&seal.seal_sha256) {
        errors.push(ReplicationCheckError::InvalidProtocolSeal {
            detail: format!(
                "campo `seal_sha256` deve conter 64 dígitos hexadecimais (recebido: `{}`)",
                seal.seal_sha256
            ),
        });
    } else if let Some(expected) = expected_seal {
        let expected_norm = expected.to_ascii_lowercase();
        let actual_norm = seal.seal_sha256.to_ascii_lowercase();
        if actual_norm != expected_norm {
            errors.push(ReplicationCheckError::ProtocolSealMismatch {
                expected: expected_norm,
                actual: actual_norm,
            });
        }
    }

    errors.len() == start_len
}

fn validate_seeds(seeds: &[u64], errors: &mut Vec<ReplicationCheckError>) -> bool {
    if seeds.is_empty() {
        errors.push(ReplicationCheckError::MissingSeeds);
        return false;
    }
    let start_len = errors.len();
    let mut seen = BTreeSet::new();
    for &seed in seeds {
        if !seen.insert(seed) {
            errors.push(ReplicationCheckError::DuplicateSeed { seed });
        }
    }
    errors.len() == start_len
}

fn validate_artifacts(
    artifacts: &[ReplicationArtifactEntry],
    base_dir: &Path,
    errors: &mut Vec<ReplicationCheckError>,
) -> (Vec<ArtifactVerificationResult>, usize) {
    if artifacts.is_empty() {
        errors.push(ReplicationCheckError::MissingArtifacts);
        return (Vec::new(), 0);
    }

    let mut results = Vec::with_capacity(artifacts.len());
    let mut seen_paths = BTreeSet::new();
    let mut verified_count = 0usize;

    for entry in artifacts {
        let mut entry_ok = true;
        let expected_norm = entry.sha256.to_ascii_lowercase();

        if entry.role.trim().is_empty() {
            errors.push(ReplicationCheckError::EmptyArtifactRole {
                path: entry.path.clone(),
            });
            entry_ok = false;
        }

        if !seen_paths.insert(entry.path.clone()) {
            errors.push(ReplicationCheckError::DuplicateArtifactPath {
                path: entry.path.clone(),
            });
            entry_ok = false;
        }

        let path_safe = is_safe_relative_path(&entry.path);
        if !path_safe {
            errors.push(ReplicationCheckError::UnsafeArtifactPath {
                path: entry.path.clone(),
            });
            entry_ok = false;
        }

        let digest_format_valid = is_valid_sha256_hex(&entry.sha256);
        if !digest_format_valid {
            errors.push(ReplicationCheckError::InvalidArtifactDigestFormat {
                path: entry.path.clone(),
                expected: entry.sha256.clone(),
            });
            entry_ok = false;
        }

        let mut actual_sha256 = None;
        if path_safe {
            let full_path = base_dir.join(&entry.path);
            match fs::metadata(&full_path) {
                Ok(meta) if meta.is_file() => {
                    if let Some(expected_bytes) = entry.bytes {
                        if meta.len() != expected_bytes {
                            errors.push(ReplicationCheckError::ArtifactSizeMismatch {
                                path: entry.path.clone(),
                                expected: expected_bytes,
                                actual: meta.len(),
                            });
                            entry_ok = false;
                        }
                    }

                    match fs::File::open(&full_path)
                        .and_then(|file| model_digest_reader(BufReader::new(file)))
                    {
                        Ok(computed) => {
                            let computed_norm = computed.to_ascii_lowercase();
                            if digest_format_valid && computed_norm != expected_norm {
                                errors.push(ReplicationCheckError::ArtifactHashMismatch {
                                    path: entry.path.clone(),
                                    expected: expected_norm.clone(),
                                    actual: computed_norm.clone(),
                                });
                                entry_ok = false;
                            }
                            actual_sha256 = Some(computed_norm);
                        }
                        Err(err) => {
                            errors.push(ReplicationCheckError::ArtifactReadError {
                                path: entry.path.clone(),
                                detail: err.to_string(),
                            });
                            entry_ok = false;
                        }
                    }
                }
                Ok(_) => {
                    errors.push(ReplicationCheckError::ArtifactNotFound {
                        path: entry.path.clone(),
                    });
                    entry_ok = false;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    errors.push(ReplicationCheckError::ArtifactNotFound {
                        path: entry.path.clone(),
                    });
                    entry_ok = false;
                }
                Err(err) => {
                    errors.push(ReplicationCheckError::ArtifactReadError {
                        path: entry.path.clone(),
                        detail: err.to_string(),
                    });
                    entry_ok = false;
                }
            }
        }

        if entry_ok {
            verified_count += 1;
        }

        results.push(ArtifactVerificationResult {
            role: entry.role.clone(),
            path: entry.path.clone(),
            expected_sha256: expected_norm,
            actual_sha256,
            ok: entry_ok,
        });
    }

    (results, verified_count)
}

fn validate_cost_accounting(
    cost: &CostAccounting,
    max_cost: Option<f64>,
    errors: &mut Vec<ReplicationCheckError>,
) -> bool {
    let start_len = errors.len();

    if cost.currency.trim().is_empty() {
        errors.push(ReplicationCheckError::InvalidCostAccounting {
            detail: "campo `currency` não pode ser vazio".to_string(),
        });
    }

    let mut numbers_valid = true;
    for (name, val) in [
        ("compute_cost", cost.compute_cost),
        ("storage_cost", cost.storage_cost),
        ("network_cost", cost.network_cost),
        ("other_cost", cost.other_cost),
        ("total_cost", cost.total_cost),
    ] {
        if !val.is_finite() || val < 0.0 {
            errors.push(ReplicationCheckError::InvalidCostAccounting {
                detail: format!("campo `{name}` deve ser finito e não negativo (recebido: {val})"),
            });
            numbers_valid = false;
        }
    }

    if let Some(limit) = cost.budget_limit {
        if !limit.is_finite() || limit < 0.0 {
            errors.push(ReplicationCheckError::InvalidCostAccounting {
                detail: format!(
                    "campo `budget_limit` deve ser finito e não negativo (recebido: {limit})"
                ),
            });
            numbers_valid = false;
        }
    }

    if numbers_valid {
        let computed_total =
            cost.compute_cost + cost.storage_cost + cost.network_cost + cost.other_cost;
        if (computed_total - cost.total_cost).abs() > COST_EPSILON {
            errors.push(ReplicationCheckError::CostTotalMismatch {
                declared_total: format!("{:.6}", cost.total_cost),
                computed_total: format!("{computed_total:.6}"),
            });
        }
        if let Some(limit) = cost.budget_limit {
            if cost.total_cost > limit + COST_EPSILON {
                errors.push(ReplicationCheckError::CostBudgetExceeded {
                    total_cost: format!("{:.6}", cost.total_cost),
                    limit: format!("{limit:.6}"),
                });
            }
        }
        if let Some(limit) = max_cost {
            if cost.total_cost > limit + COST_EPSILON {
                errors.push(ReplicationCheckError::CostBudgetExceeded {
                    total_cost: format!("{:.6}", cost.total_cost),
                    limit: format!("{limit:.6}"),
                });
            }
        }
    }

    errors.len() == start_len
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_safe_relative_path(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\0') || raw.starts_with('/') || raw.starts_with('\\') {
        return false;
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return false;
    }
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    has_normal
}
