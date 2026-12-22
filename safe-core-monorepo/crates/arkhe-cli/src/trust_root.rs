//! Gerenciamento do trust root local, perfis e inicialização (`arkhe trust-root` e `arkhe init`).

#![allow(dead_code, unused_variables)]

use std::path::Path;

use anyhow::Result;
use arkhe_l10n::Locale;
use arkhe_safe_cli::json_contract::CliExitCode;
use arkhe_verify::TrustRoot;

use crate::TrustRootCommands;

pub(crate) fn run_trust_root(command: TrustRootCommands, locale: Locale) -> Result<CliExitCode> {
    todo!("implementação movida no próximo commit")
}

pub(crate) fn run_init(
    trust_root: Option<&Path>,
    public_keys: &[String],
    force: bool,
    json: bool,
    locale: Locale,
) -> Result<CliExitCode> {
    todo!("implementação movida no próximo commit")
}

pub(crate) fn load_optional_trust_root(
    path: Option<&Path>,
    allow_untrusted_signer: bool,
    locale: Locale,
) -> Result<Option<TrustRoot>> {
    todo!("implementação movida no próximo commit")
}

pub(crate) fn load_required_trust_root(path: Option<&Path>, locale: Locale) -> Result<TrustRoot> {
    todo!("implementação movida no próximo commit")
}
