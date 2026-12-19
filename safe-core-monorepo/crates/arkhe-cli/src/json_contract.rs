//! Contrato canônico de saída JSON e códigos de saída determinísticos do `arkhe-cli`.
//!
//! Centraliza a taxonomia de códigos de saída (`0`, `1`, `2`, `3`), os códigos de erro
//! semânticos em `SCREAMING_SNAKE_CASE` e o envelope JSON versionado [`CliJsonEnvelope`],
//! garantindo respostas estruturadas e previsíveis em todos os subcomandos críticos.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::process::ExitCode;

use serde::{Deserialize, Serialize};

/// Versão canônica do esquema do envelope JSON emitido pelo `arkhe-cli`.
pub const CLI_JSON_SCHEMA_VERSION: &str = "arkhe.cli.v1";

/// Códigos de saída determinísticos do binário `arkhe`.
///
/// Separa de forma inequívoca sucesso (`0`), falha de verificação criptográfica ou
/// estrutural (`1`), erro de uso/entrada (`2`) e erro de I/O ou ambiente (`3`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CliExitCode {
    /// Execução concluída com sucesso.
    Ok = 0,
    /// Falha de verificação criptográfica, estrutural ou de quórum.
    VerificationFailed = 1,
    /// Argumentos inválidos, conflito de opções ou entrada malformada.
    InvalidInput = 2,
    /// Erro de I/O, arquivo inexistente, permissão negada ou falha de ambiente/subprocesso.
    IoOrEnvironment = 3,
}

impl CliExitCode {
    /// Retorna o valor numérico POSIX (`u8`) correspondente ao código de saída.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Converte para [`std::process::ExitCode`].
    pub fn into_exit_code(self) -> ExitCode {
        ExitCode::from(self.as_u8())
    }
}

impl From<CliExitCode> for u8 {
    fn from(code: CliExitCode) -> Self {
        code.as_u8()
    }
}

impl From<CliExitCode> for ExitCode {
    fn from(code: CliExitCode) -> Self {
        code.into_exit_code()
    }
}

/// Códigos semânticos estáveis de erro em `SCREAMING_SNAKE_CASE` para automação e CI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CliErrorCode {
    /// Erro de parsing de argumentos ou flags na linha de comando.
    InvalidArguments,
    /// Entrada inválida, JSON/manifesto malformado, conflito de opções ou pré-requisito ausente.
    InvalidInput,
    /// Recurso de destino já existe e `--force` não foi informado.
    AlreadyExists,
    /// Verificação criptográfica, de assinatura, MMR, quórum ou cabeçalho falhou.
    VerificationFailed,
    /// Arquivo, diretório ou perfil informado não foi encontrado.
    FileNotFound,
    /// Permissão negada pelo sistema operacional ao acessar recurso.
    PermissionDenied,
    /// Falha geral de leitura, gravação ou sistema de arquivos.
    IoError,
    /// Falha ao localizar ou iniciar binário auxiliar delegado (`oracle`, `release`, `tui`).
    HelperExecutionFailed,
    /// Variável de ambiente obrigatória ausente ou erro interno de ambiente de execução.
    EnvironmentError,
}

impl CliErrorCode {
    /// Retorna o [`CliExitCode`] determinístico associado a este código de erro.
    #[must_use]
    pub const fn exit_code(self) -> CliExitCode {
        match self {
            Self::VerificationFailed => CliExitCode::VerificationFailed,
            Self::InvalidArguments | Self::InvalidInput | Self::AlreadyExists => {
                CliExitCode::InvalidInput
            }
            Self::FileNotFound
            | Self::PermissionDenied
            | Self::IoError
            | Self::HelperExecutionFailed
            | Self::EnvironmentError => CliExitCode::IoOrEnvironment,
        }
    }

    /// Retorna a representação textual estável (`SCREAMING_SNAKE_CASE`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArguments => "INVALID_ARGUMENTS",
            Self::InvalidInput => "INVALID_INPUT",
            Self::AlreadyExists => "ALREADY_EXISTS",
            Self::VerificationFailed => "VERIFICATION_FAILED",
            Self::FileNotFound => "FILE_NOT_FOUND",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::IoError => "IO_ERROR",
            Self::HelperExecutionFailed => "HELPER_EXECUTION_FAILED",
            Self::EnvironmentError => "ENVIRONMENT_ERROR",
        }
    }
}

impl fmt::Display for CliErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Erro tipado do `arkhe-cli` que transporta um [`CliErrorCode`] determinístico
/// através da cadeia de erros `anyhow::Error`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    code: CliErrorCode,
    message: String,
}

impl CliError {
    /// Cria um novo erro tipado com código semântico e mensagem legível.
    #[must_use]
    pub fn new(code: CliErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Retorna o código semântico associado a este erro.
    #[must_use]
    pub const fn code(&self) -> CliErrorCode {
        self.code
    }

    /// Retorna a mensagem descritiva do erro.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

/// Envelope JSON canônico emitido pelo `arkhe-cli` em respostas estruturadas e erros.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliJsonEnvelope<T> {
    /// Versão estável do esquema do envelope JSON.
    pub schema_version: String,
    /// Indica se a operação concluiu sem falhas.
    pub ok: bool,
    /// Código de saída POSIX numérico (`0`, `1`, `2` ou `3`).
    pub exit_code: u8,
    /// Código semântico estável de erro (`SCREAMING_SNAKE_CASE`), presente em falhas.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<CliErrorCode>,
    /// Mensagem descritiva legível para operadores e logs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Carga útil estruturada específica do subcomando.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
}

impl<T> CliJsonEnvelope<T> {
    /// Constrói um envelope de sucesso (`exit_code = 0`) com carga útil `data`.
    #[must_use]
    pub fn ok(data: T) -> Self {
        Self {
            schema_version: CLI_JSON_SCHEMA_VERSION.to_string(),
            ok: true,
            exit_code: CliExitCode::Ok.as_u8(),
            error_code: None,
            message: None,
            data: Some(data),
        }
    }

    /// Constrói um envelope de sucesso (`exit_code = 0`) com mensagem e carga útil `data`.
    #[must_use]
    pub fn ok_with_message(message: impl Into<String>, data: T) -> Self {
        Self {
            schema_version: CLI_JSON_SCHEMA_VERSION.to_string(),
            ok: true,
            exit_code: CliExitCode::Ok.as_u8(),
            error_code: None,
            message: Some(message.into()),
            data: Some(data),
        }
    }

    /// Constrói um envelope de erro determinístico sem carga útil adicional.
    #[must_use]
    pub fn error(error_code: CliErrorCode, message: impl Into<String>) -> Self {
        Self {
            schema_version: CLI_JSON_SCHEMA_VERSION.to_string(),
            ok: false,
            exit_code: error_code.exit_code().as_u8(),
            error_code: Some(error_code),
            message: Some(message.into()),
            data: None,
        }
    }
}

/// Classifica um [`io::ErrorKind`] no [`CliErrorCode`] correspondente.
#[must_use]
pub const fn classify_io_error_kind(kind: io::ErrorKind) -> CliErrorCode {
    match kind {
        io::ErrorKind::NotFound => CliErrorCode::FileNotFound,
        io::ErrorKind::PermissionDenied => CliErrorCode::PermissionDenied,
        io::ErrorKind::AlreadyExists => CliErrorCode::AlreadyExists,
        _ => CliErrorCode::IoError,
    }
}

/// Detecta se a invocação bruta da linha de comando solicitou saída JSON (`--json`,
/// `--format json` ou `--format=json`), respeitando o delimitador `--`.
///
/// Utilizado antes do parsing do `clap` para garantir que falhas de parsing também
/// emitam [`CliJsonEnvelope`] válido em vez de texto livre.
#[must_use]
pub fn raw_args_want_json<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut expect_format_value = false;
    for arg in args.into_iter().skip(1) {
        let Some(s) = arg.as_ref().to_str() else {
            expect_format_value = false;
            continue;
        };
        if s == "--" {
            break;
        }
        if expect_format_value {
            if s.eq_ignore_ascii_case("json") {
                return true;
            }
            expect_format_value = false;
            continue;
        }
        if s == "--json" {
            return true;
        }
        if let Some(val) = s.strip_prefix("--format=") {
            if val.eq_ignore_ascii_case("json") {
                return true;
            }
        } else if s == "--format" {
            expect_format_value = true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_deterministic_contract() {
        assert_eq!(CliExitCode::Ok.as_u8(), 0);
        assert_eq!(CliExitCode::VerificationFailed.as_u8(), 1);
        assert_eq!(CliExitCode::InvalidInput.as_u8(), 2);
        assert_eq!(CliExitCode::IoOrEnvironment.as_u8(), 3);

        assert_eq!(
            CliErrorCode::VerificationFailed.exit_code(),
            CliExitCode::VerificationFailed
        );
        assert_eq!(
            CliErrorCode::InvalidArguments.exit_code(),
            CliExitCode::InvalidInput
        );
        assert_eq!(
            CliErrorCode::InvalidInput.exit_code(),
            CliExitCode::InvalidInput
        );
        assert_eq!(
            CliErrorCode::AlreadyExists.exit_code(),
            CliExitCode::InvalidInput
        );
        assert_eq!(
            CliErrorCode::FileNotFound.exit_code(),
            CliExitCode::IoOrEnvironment
        );
        assert_eq!(
            CliErrorCode::PermissionDenied.exit_code(),
            CliExitCode::IoOrEnvironment
        );
        assert_eq!(
            CliErrorCode::IoError.exit_code(),
            CliExitCode::IoOrEnvironment
        );
        assert_eq!(
            CliErrorCode::HelperExecutionFailed.exit_code(),
            CliExitCode::IoOrEnvironment
        );
        assert_eq!(
            CliErrorCode::EnvironmentError.exit_code(),
            CliExitCode::IoOrEnvironment
        );
    }

    #[test]
    fn json_envelope_serializes_stable_screaming_snake_case_error_code() {
        let env = CliJsonEnvelope::<serde_json::Value>::error(
            CliErrorCode::FileNotFound,
            "arquivo não encontrado",
        );
        let value = serde_json::to_value(&env).expect("serializar envelope de erro");
        assert_eq!(value["schema_version"], CLI_JSON_SCHEMA_VERSION);
        assert_eq!(value["ok"], false);
        assert_eq!(value["exit_code"], 3);
        assert_eq!(value["error_code"], "FILE_NOT_FOUND");
        assert_eq!(value["message"], "arquivo não encontrado");
        assert!(value.get("data").is_none());

        let ok_env = CliJsonEnvelope::ok(serde_json::json!({ "version": "0.1.0" }));
        let ok_val = serde_json::to_value(&ok_env).expect("serializar envelope ok");
        assert_eq!(ok_val["schema_version"], CLI_JSON_SCHEMA_VERSION);
        assert_eq!(ok_val["ok"], true);
        assert_eq!(ok_val["exit_code"], 0);
        assert!(ok_val.get("error_code").is_none());
        assert_eq!(ok_val["data"]["version"], "0.1.0");
    }

    #[test]
    fn raw_args_want_json_detects_flags_and_stops_at_double_dash() {
        assert!(raw_args_want_json(["arkhe", "verify", "ovb", "--json"]));
        assert!(raw_args_want_json([
            "arkhe", "verify", "ovb", "--format", "json"
        ]));
        assert!(raw_args_want_json([
            "arkhe",
            "verify",
            "ovb",
            "--format=json"
        ]));
        assert!(!raw_args_want_json([
            "arkhe", "verify", "ovb", "--format", "sarif"
        ]));
        assert!(!raw_args_want_json(["arkhe", "tui", "--", "--json"]));
        assert!(!raw_args_want_json(["arkhe", "--help"]));
    }

    #[test]
    fn classify_io_error_kind_maps_standard_kinds() {
        assert_eq!(
            classify_io_error_kind(io::ErrorKind::NotFound),
            CliErrorCode::FileNotFound
        );
        assert_eq!(
            classify_io_error_kind(io::ErrorKind::PermissionDenied),
            CliErrorCode::PermissionDenied
        );
        assert_eq!(
            classify_io_error_kind(io::ErrorKind::AlreadyExists),
            CliErrorCode::AlreadyExists
        );
        assert_eq!(
            classify_io_error_kind(io::ErrorKind::BrokenPipe),
            CliErrorCode::IoError
        );
    }
}
