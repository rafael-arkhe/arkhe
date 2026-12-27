//! `arkhe-verify` — o CLI que corre o pipeline de verificação sobre um ficheiro
//! GGUF e reporta **cada gate**, com o exit code correspondente.
//!
//! Uso:
//!
//! ```text
//! cargo run -p arkhe-verify -- <ficheiro.gguf> [--manifest <path>] [--trust-root <path>] [--verbose] [--strict]
//! ```
//!
//! # Porque este binário está em `src/main.rs` e **não** em `src/bin/`
//!
//! O caminho natural de um binário em Cargo seria
//! `crates/arkhe-verify/src/bin/arkhe-verify.rs`. Não é o usado aqui, e o motivo
//! é concreto: uma regra do gitignore **global** desta máquina
//! (`~/.gitignore_global:80`, o padrão `bin/`) torna qualquer `src/bin/`
//! invisível ao git. O ficheiro existiria no disco e nunca entraria no
//! repositório. `src/main.rs` é o caminho por omissão de um binário de Cargo e
//! não é coberto por essa regra — `git check-ignore -v` sobre ele devolve exit
//! 1 —, e o nome do binário fica sendo o nome do pacote: `arkhe-verify`.
//!
//! # O que este CLI liga, e o que ele não liga
//!
//! O CLI **não** verifica nada por conta própria: cada gate é uma chamada à API
//! real da casca nativa, e o veredito vem de lá. As funções usadas, com o
//! ficheiro e a linha onde vivem:
//!
//! | Gate | API real |
//! |:---|:---|
//! | sanitização (**Gate 0**) | `arkhe_verify::sanitize::sanitize_gguf` (`sanitize.rs:578`) |
//! | cabeçalho | `arkhe_verify::gguf::parse_header` (`gguf.rs:192`) |
//! | digest | `arkhe_verify::gguf::model_digest` (`gguf.rs:326`), comparado por `arkhe_verify::facade::verify_sha256` (`facade.rs:51`, ligado em `gguf.rs:415`) |
//! | assinatura, inclusão, quórum | o pipeline de `arkhe_verify::gguf::verify_model_attestation` (`gguf.rs:395`), que delega a `arkhe_verify::facade::verify_attestation` (`facade.rs:155`) |
//! | trust root | `TrustRoot::parse` (`arkhe-verify-wasm/src/encoding.rs:82`) |
//! | consistência | **nenhuma** — não existe no core, e o gate diz isso |
//!
//! O gate da **sanitização** é o primeiro e é **exclusivo**: se ele recusar os
//! bytes, nenhum outro gate corre. Não é uma preferência de ordenação — é o
//! ponto do gate. A classe de vulnerabilidade que ele fecha é a de leitores que
//! alocam ou leem com base em metadados declarados antes de confirmar que eles
//! correspondem aos dados reais (seis CVEs: 2026-5757, 2026-86289, 2026-65315,
//! 2026-7482, 2026-53923 e 2025-53630, na nota de `sanitize.rs`), e um gate
//! construído sobre um parser já teria alocado quando chegasse a vez dele. Por
//! isso, quando o Gate 0 recusa, o CLI reporta os restantes como **não
//! avaliados** com o motivo — sem os invocar. Ver [`gate_0_refused_gates`].
//!
//! O gate da **consistência** é o caso em que o CLI reporta
//! [`Status::Skipped`] com o motivo em vez de fingir sucesso: o core não tem um
//! verificador de prova de consistência (`arkhe-verify/src/lib.rs:54-57`), e
//! `RekorClient::consistency_proof` apenas **busca** os bytes. Escrever a
//! verificação aqui seria duplicar lógica de verificação fora do core — o que a
//! arquitetura "um core, duas cascas" existe para impedir.
//!
//! Consequência que vale declarar: como este gate nunca passa, `--strict`
//! **não pode** devolver exit 0 enquanto o core não tiver esse verificador.
//!
//! # O que é o `--manifest`
//!
//! O manifesto é a **atestação** no formato que o core consome — exatamente o
//! JSON documentado em `arkhe-verify-wasm/src/attestation.rs:37-52`
//! (`payload_b64`, `payload_sha256_hex`, `merkle_*`, `signer_public_key_hex`,
//! `signature_hex`, `witnesses`, `quorum_threshold`). Não é um formato novo
//! inventado por este CLI: é o mesmo documento que o pipeline verifica.
//!
//! # Exit codes
//!
//! | Code | Quando |
//! |:---|:---|
//! | 0 | nenhum gate falhou, e (sem `--strict`) os não avaliados são tolerados |
//! | 1 | algum gate **falhou** — mesmo sem `--strict` —, ou `--strict` com gate(s) não avaliado(s) |
//! | 2 | erro de **entrada**: ficheiro, manifesto ou trust root ilegível ou ininterpretável (`clap` também usa 2 para uso incorrecto) |
//!
//! Um gate que **falhou** sai com 1 mesmo sem `--strict`: uma ferramenta de
//! verificação não pode devolver sucesso quando uma verificação que correu deu
//! negativo. O que `--strict` acrescenta é tratar os gates **não avaliados**
//! como falha também.

#![deny(unsafe_code)]

use std::borrow::Cow;
use std::fs;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use arkhe_l10n::{t_fmt_for, t_for, Locale};
use clap::Parser;

use arkhe_verify::gguf::{
    model_digest_reader, parse_header, verify_model_attestation_reader, GgufHeaderReport,
    HEADER_LEN,
};
use arkhe_verify::sanitize::{sanitize_gguf_reader_with_limits, SanitizeLimits};
use arkhe_verify::TrustRoot;

mod cli_report;

use cli_report::{
    consistency_gate, digest_gate, gate_0_refused_gates, header_gate, print_report, stage_gate,
    Stage,
};

/// Exit code de um erro de entrada (arquivo, manifesto ou trust root).
const EXIT_INPUT: u8 = 2;

/// Exit code de um veredito negativo (um gate falhado, ou `--strict` com gates
/// não avaliados).
pub(crate) const EXIT_GATES: u8 = 1;

/// Exit code de sucesso.
const EXIT_OK: u8 = 0;

/// Tamanho máximo (em bytes) aceito para o arquivo `--trust-root`.
const MAX_TRUST_ROOT_BYTES: usize = 256 * 1024;

/// Tamanho máximo (em bytes) aceito para o arquivo `--manifest`.
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

/// Verificação de um modelo GGUF: executa o pipeline da casca nativa de
/// `arkhe-verify` sobre um arquivo e reporta cada gate.
#[derive(Debug, Parser)]
#[command(
    name = "arkhe-verify",
    version,
    about = "Verifica um modelo GGUF e reporta cada gate do pipeline",
    long_about = "Verifica um modelo GGUF pelo pipeline da casca nativa de `arkhe-verify`, gate a gate.\n\n\
                  Sem `--manifest`, só o cabeçalho do arquivo é estruturalmente verificável: o digest \
                  SHA-256 é calculado e impresso, mas não há valor com que compará-lo. Com `--manifest`, \
                  o manifesto é a atestação no formato do core e o pipeline inteiro corre sobre ela; \
                  `--trust-root` é o que torna os gates de assinatura e de quórum avaliáveis.\n\n\
                  O gate de consistência nunca passa: o core não tem verificador de prova de \
                  consistência, e o CLI não escreve um."
)]
pub(crate) struct Args {
    /// Arquivo GGUF a verificar.
    #[arg(value_name = "FILE")]
    pub(crate) file: PathBuf,

    /// Atestação no formato do core (o JSON que o pipeline consome). Ativa os
    /// gates de assinatura, inclusão e quórum, e dá ao gate do digest o valor
    /// esperado (`payload_sha256_hex`).
    #[arg(long, value_name = "PATH")]
    pub(crate) manifest: Option<PathBuf>,

    /// Trust root: um array JSON de chaves públicas Ed25519 em hex. Sem este
    /// argumento (ou com uma lista vazia) nenhuma chave é confiável, e os gates
    /// de assinatura e de quórum ficam **não avaliados** — o core devolveria
    /// `false` por falta de confiança, e reportar isso como falha diria algo
    /// que não foi medido.
    #[arg(long = "trust-root", value_name = "PATH")]
    pub(crate) trust_root: Option<PathBuf>,

    /// Acrescenta o detalhe de cada gate: o motivo completo dos não avaliados e
    /// os fatos por trás de cada veredito.
    #[arg(long)]
    pub(crate) verbose: bool,

    /// Trata gate não avaliado como gate não passado: se algum gate não tiver
    /// passado, o exit code é de falha.
    #[arg(long)]
    pub(crate) strict: bool,
}

/// O veredito de um gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    /// A verificação correu e passou.
    Passed,
    /// A verificação correu e deu negativo.
    Failed,
    /// A verificação **não** correu (ou não existe) — nunca reportado como
    /// sucesso.
    Skipped,
}

impl Status {
    /// A marca de uma linha de gate.
    pub(crate) fn mark(self, locale: Locale) -> &'static str {
        match self {
            Status::Passed => t_for(locale, "verify.status.passed"),
            Status::Failed => t_for(locale, "verify.status.failed"),
            Status::Skipped => t_for(locale, "verify.status.skipped"),
        }
    }
}

/// Um gate do relatório: o veredito, o fato principal numa linha e o detalhe
/// que só `--verbose` mostra.
#[derive(Debug)]
pub(crate) struct Gate {
    pub(crate) name: Cow<'static, str>,
    pub(crate) status: Status,
    pub(crate) summary: String,
    pub(crate) detail: Vec<String>,
}

impl Gate {
    /// Um gate que passou.
    pub(crate) fn passed(name: impl Into<Cow<'static, str>>, summary: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: Status::Passed,
            summary: summary.into(),
            detail: Vec::new(),
        }
    }

    /// Um gate que correu e foi recusado.
    pub(crate) fn failed(name: impl Into<Cow<'static, str>>, summary: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: Status::Failed,
            summary: summary.into(),
            detail: Vec::new(),
        }
    }

    /// Um gate que não foi avaliado, com o motivo **completo** em `reason`.
    pub(crate) fn skipped(
        locale: Locale,
        name: impl Into<Cow<'static, str>>,
        summary: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        let reason_str = reason.into();
        Self {
            name: name.into(),
            status: Status::Skipped,
            summary: summary.into(),
            detail: vec![t_fmt_for(
                locale,
                "verify.report.reason_prefix",
                &[("reason", &reason_str)],
            )],
        }
    }

    /// Acrescenta uma linha de detalhe.
    pub(crate) fn detail(mut self, line: impl Into<String>) -> Self {
        self.detail.push(line.into());
        self
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    let locale = Locale::from_env();

    match run(&args, locale) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("arkhe-verify: {err:#}");
            ExitCode::from(EXIT_INPUT)
        }
    }
}

fn run(args: &Args, locale: Locale) -> Result<ExitCode> {
    let file_display = args.file.display().to_string();
    let read_file_err = || t_fmt_for(locale, "verify.err.read_file", &[("path", &file_display)]);

    let mut file = fs::File::open(&args.file).with_context(read_file_err)?;
    let file_len = file.metadata().with_context(read_file_err)?.len();

    let limits = SanitizeLimits::default();
    let sanitize = sanitize_gguf_reader_with_limits(BufReader::new(&mut file), file_len, &limits)
        .with_context(read_file_err)?;
    if !sanitize.ok {
        let gates = gate_0_refused_gates(locale);
        print_report(
            args, locale, file_len, &sanitize, &limits, None, None, &gates,
        );
        return Ok(ExitCode::from(EXIT_GATES));
    }

    let trust_root = match &args.trust_root {
        Some(path) => {
            let path_str = path.display().to_string();
            let json = read_to_string_bounded(path, MAX_TRUST_ROOT_BYTES, "trust root")
                .with_context(|| {
                    t_fmt_for(locale, "verify.err.read_trust_root", &[("path", &path_str)])
                })?;
            TrustRoot::parse(&json).with_context(|| {
                t_fmt_for(
                    locale,
                    "verify.err.invalid_trust_root",
                    &[("path", &path_str)],
                )
            })?
        }
        None => TrustRoot::default(),
    };

    let manifest = match &args.manifest {
        Some(path) => {
            let path_str = path.display().to_string();
            Some(
                read_to_string_bounded(path, MAX_MANIFEST_BYTES, "manifesto").with_context(
                    || t_fmt_for(locale, "verify.err.read_manifest", &[("path", &path_str)]),
                )?,
            )
        }
        None => None,
    };

    file.seek(SeekFrom::Start(0)).with_context(read_file_err)?;

    let (header, standalone_digest, report) = match manifest.as_deref() {
        Some(json) => {
            let report = verify_model_attestation_reader(
                BufReader::new(&mut file),
                file_len,
                json,
                &trust_root,
            )
            .with_context(read_file_err)?;

            if report.link.is_none() {
                let cause =
                    report.attestation.error.clone().unwrap_or_else(|| {
                        t_for(locale, "verify.err.no_pipeline_cause").to_string()
                    });
                let path = args
                    .manifest
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default();
                bail!(
                    "{}",
                    t_fmt_for(
                        locale,
                        "verify.err.unparseable_manifest",
                        &[("path", &path), ("cause", &cause)],
                    )
                );
            }

            let header = report.header.clone();
            (header, None, Some(report))
        }
        None => {
            let header = read_header_from_file(&mut file, file_len).with_context(read_file_err)?;
            file.seek(SeekFrom::Start(0)).with_context(read_file_err)?;
            let computed =
                model_digest_reader(BufReader::new(&mut file)).with_context(read_file_err)?;
            (header, Some(computed), None)
        }
    };

    let gates = vec![
        header_gate(locale, &header),
        digest_gate(locale, standalone_digest.as_deref(), report.as_ref()),
        stage_gate(locale, Stage::Signature, report.as_ref(), &trust_root),
        stage_gate(locale, Stage::Inclusion, report.as_ref(), &trust_root),
        stage_gate(locale, Stage::Quorum, report.as_ref(), &trust_root),
        consistency_gate(locale),
    ];

    print_report(
        args,
        locale,
        file_len,
        &sanitize,
        &limits,
        Some(&trust_root),
        report.as_ref(),
        &gates,
    );

    let failed = gates.iter().filter(|g| g.status == Status::Failed).count();
    let skipped = gates.iter().filter(|g| g.status == Status::Skipped).count();

    if failed > 0 {
        return Ok(ExitCode::from(EXIT_GATES));
    }
    if args.strict && skipped > 0 {
        return Ok(ExitCode::from(EXIT_GATES));
    }
    Ok(ExitCode::from(EXIT_OK))
}

/// Lê até `max_bytes` de `path` como UTF-8 via `File::open` + `.take(max_bytes + 1)`,
/// falhando fechado se o arquivo exceder o limite configurado.
fn read_to_string_bounded(path: &Path, max_bytes: usize, label: &str) -> Result<String> {
    let file = fs::File::open(path)?;
    let limit = (max_bytes as u64).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        bail!(
            "{label} '{}' excede o limite máximo de {max_bytes} bytes",
            path.display()
        );
    }
    String::from_utf8(bytes)
        .with_context(|| format!("{label} '{}' não contém UTF-8 válido", path.display()))
}

/// Lê até [`HEADER_LEN`] bytes do arquivo e interpreta o cabeçalho com
/// [`parse_header`], preservando `available_bytes` a partir de `file_len`.
fn read_header_from_file(file: &mut fs::File, file_len: u64) -> io::Result<GgufHeaderReport> {
    let mut buf = [0u8; HEADER_LEN];
    let mut filled = 0usize;
    while filled < HEADER_LEN {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    let mut header = parse_header(&buf[..filled]);
    if filled >= HEADER_LEN {
        header.available_bytes = usize::try_from(file_len).unwrap_or(usize::MAX);
    }
    Ok(header)
}
