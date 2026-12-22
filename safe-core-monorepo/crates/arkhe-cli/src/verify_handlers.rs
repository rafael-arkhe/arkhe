//! Manipuladores de verificação e inspeção offline (OVB em lote, atestações e modelos GGUF).

#![allow(dead_code, unused_variables)]

use std::path::Path;

use anyhow::Result;
use arkhe_l10n::Locale;
use arkhe_safe_cli::json_contract::CliExitCode;

use crate::VerifyOvbArgs;

pub(crate) fn run_verify_ovb_batch(
    args: &VerifyOvbArgs,
    default_verbose: bool,
    locale: Locale,
) -> Result<CliExitCode> {
    todo!("implementação movida no próximo commit")
}

pub(crate) fn run_inspect_ovb(
    bundle: &Path,
    json: bool,
    trust_root_path: Option<&Path>,
    allow_untrusted_signer: bool,
    output: Option<&Path>,
    locale: Locale,
) -> Result<CliExitCode> {
    todo!("implementação movida no próximo commit")
}

pub(crate) fn run_verify_attestation(
    attestation: &Path,
    trust_root: Option<&Path>,
    json: bool,
    output: Option<&Path>,
    locale: Locale,
) -> Result<CliExitCode> {
    todo!("implementação movida no próximo commit")
}

pub(crate) fn run_verify_gguf(
    file: &Path,
    manifest: Option<&Path>,
    trust_root: Option<&Path>,
    json: bool,
    output: Option<&Path>,
    locale: Locale,
) -> Result<CliExitCode> {
    todo!("implementação movida no próximo commit")
}

pub(crate) fn run_inspect_gguf(
    file: &Path,
    json: bool,
    output: Option<&Path>,
    locale: Locale,
) -> Result<CliExitCode> {
    todo!("implementação movida no próximo commit")
}
