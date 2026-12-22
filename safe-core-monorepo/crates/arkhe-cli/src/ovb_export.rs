//! Empacotamento, exportação de pacotes `.ovb` e geração de chaves ML-DSA-65.

use std::path::{Path, PathBuf};

use anyhow::Result;
use arkhe_l10n::Locale;
use arkhe_safe_cli::json_contract::CliExitCode;

use crate::cli_args::ExportOvbArgs;

pub(crate) fn run_pack_ovb(
    artifacts: &[PathBuf],
    signing_key: &Path,
    policy: Option<&Path>,
    output: &Path,
    json: bool,
    locale: Locale,
) -> Result<CliExitCode> {
    crate::run_pack_ovb_impl(artifacts, signing_key, policy, output, json, locale)
}

pub(crate) fn run_keygen(
    output_key: &Path,
    output_pub: &Path,
    force: bool,
    json: bool,
    locale: Locale,
) -> Result<CliExitCode> {
    crate::run_keygen_impl(output_key, output_pub, force, json, locale)
}

pub(crate) fn run_export_ovb(args: &ExportOvbArgs, locale: Locale) -> Result<CliExitCode> {
    crate::run_export_ovb_impl(args, locale)
}
