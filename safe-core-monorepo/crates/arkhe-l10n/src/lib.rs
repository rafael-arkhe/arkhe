//! Shared compile-time i18n catalog for Arkhe (`pt-BR` default, optional `en-US`).
//!
//! Locale resolution precedence:
//! 1. `ARKHE_LANG` environment variable
//! 2. `LANG` environment variable
//! 3. Default: [`Locale::PtBr`] (`pt-BR`)
//!
//! All catalog strings are embedded at compile time with zero runtime file I/O
//! so offline verification binaries remain completely self-contained.

#![deny(unsafe_code)]

use std::env;

/// Supported locales for Arkhe user-facing diagnostics and catalogs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Locale {
    /// Brazilian Portuguese (`pt-BR`, default).
    #[default]
    PtBr,
    /// US English (`en-US`, opt-in).
    EnUs,
}

impl Locale {
    /// Returns the BCP-47 tag for this locale.
    pub const fn as_str(self) -> &'static str {
        match self {
            Locale::PtBr => "pt-BR",
            Locale::EnUs => "en-US",
        }
    }

    /// Parses a locale string (such as `pt-BR`, `pt_BR.UTF-8`, `en-US`, `en_US.UTF-8`).
    /// Returns `None` if the value is empty or not recognized.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let base = trimmed.split('.').next().unwrap_or(trimmed);
        let base = base.split('@').next().unwrap_or(base);
        let normalized = base.to_ascii_lowercase().replace('_', "-");
        if normalized == "pt" || normalized.starts_with("pt-") {
            Some(Locale::PtBr)
        } else if normalized == "en" || normalized.starts_with("en-") {
            Some(Locale::EnUs)
        } else {
            None
        }
    }

    /// Resolves the active locale using precedence: `ARKHE_LANG` -> `LANG` -> `pt-BR`.
    pub fn from_env() -> Self {
        Self::resolve_from(
            env::var("ARKHE_LANG").ok().as_deref(),
            env::var("LANG").ok().as_deref(),
        )
    }

    /// Pure locale resolution helper for deterministic testing.
    pub fn resolve_from(arkhe_lang: Option<&str>, lang: Option<&str>) -> Self {
        if let Some(val) = arkhe_lang.and_then(Self::parse) {
            return val;
        }
        if let Some(val) = lang.and_then(Self::parse) {
            return val;
        }
        Locale::PtBr
    }
}

include!(concat!(env!("OUT_DIR"), "/catalog_generated.rs"));

/// Looks up a static message for the specified locale.
/// Falls back to `pt-BR` if missing, or returns `key` as a last resort.
pub fn t_for(locale: Locale, key: &str) -> &'static str {
    if let Some(msg) = lookup_generated(locale, key) {
        return msg;
    }
    if let Some(msg) = lookup_generated(Locale::PtBr, key) {
        return msg;
    }
    ""
}

/// Looks up a static message using the current environment locale (`ARKHE_LANG` -> `LANG` -> `pt-BR`).
pub fn t(key: &str) -> &'static str {
    t_for(Locale::from_env(), key)
}

/// Formats a localized template by replacing `{name}` placeholders with provided values.
pub fn t_fmt_for(locale: Locale, key: &str, args: &[(&str, &str)]) -> String {
    let mut rendered = t_for(locale, key).to_owned();
    for (name, value) in args {
        let needle = format!("{{{name}}}");
        rendered = rendered.replace(&needle, value);
    }
    rendered
}

/// Formats a localized template using the current environment locale.
pub fn t_fmt(key: &str, args: &[(&str, &str)]) -> String {
    t_fmt_for(Locale::from_env(), key, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_resolution_precedence() {
        assert_eq!(Locale::resolve_from(None, None), Locale::PtBr);
        assert_eq!(Locale::resolve_from(None, Some("C.UTF-8")), Locale::PtBr);
        assert_eq!(
            Locale::resolve_from(None, Some("en_US.UTF-8")),
            Locale::EnUs
        );
        assert_eq!(
            Locale::resolve_from(Some("pt-BR"), Some("en_US.UTF-8")),
            Locale::PtBr
        );
        assert_eq!(
            Locale::resolve_from(Some("en-US"), Some("pt_BR.UTF-8")),
            Locale::EnUs
        );
    }

    #[test]
    fn all_catalog_keys_exist_in_both_locales() {
        assert!(!CATALOG_KEYS.is_empty());
        for key in CATALOG_KEYS {
            let pt = t_for(Locale::PtBr, key);
            let en = t_for(Locale::EnUs, key);
            assert!(!pt.is_empty(), "empty pt-BR translation for {key}");
            assert!(!en.is_empty(), "empty en-US translation for {key}");
        }
    }

    #[test]
    fn template_formatting_replaces_placeholders() {
        let msg_pt = t_fmt_for(
            Locale::PtBr,
            "verify_error.wrong_length",
            &[("expected", "32"), ("actual", "16")],
        );
        let msg_en = t_fmt_for(
            Locale::EnUs,
            "verify_error.wrong_length",
            &[("expected", "32"), ("actual", "16")],
        );
        assert!(msg_pt.contains("32") && msg_pt.contains("16"));
        assert!(msg_en.contains("32") && msg_en.contains("16"));
        assert_ne!(msg_pt, msg_en);
    }

    #[test]
    fn ovb_keys_are_localized_in_pt_br_and_en_us() {
        let ovb_keys = [
            "ovb.phase.zip_parse",
            "ovb.phase.manifest_cbor",
            "ovb.phase.mldsa65_signature",
            "ovb.phase.bundle_id",
            "ovb.phase.file_integrity",
            "ovb.phase.wasm_digest",
            "ovb.phase.execution_policy",
            "ovb.phase.afir_receipts",
            "ovb.phase.mmr_consistency",
            "ovb.phase.final_verdict",
            "ovb.err.non_text_file_key",
            "ovb.err.manifest_cbor_decode_failed",
            "ovb.check.manifest_cbor_decode",
            "ovb.check.canonical_signing_payload",
            "ovb.check.canonical_bundle_id",
            "ovb.check.policy_cbor_decode",
        ];
        for key in ovb_keys {
            let pt = t_for(Locale::PtBr, key);
            let en = t_for(Locale::EnUs, key);
            assert!(!pt.is_empty(), "missing pt-BR value for {key}");
            assert!(!en.is_empty(), "missing en-US value for {key}");
            assert_ne!(pt, en, "expected distinct pt-BR and en-US values for {key}");
            for forbidden in ["ficheiro", "Descodificação", "descodificado", "canónico"] {
                assert!(
                    !pt.contains(forbidden),
                    "pt-BR value for {key} contains pt-PT term '{forbidden}': {pt}"
                );
            }
        }
        assert_eq!(
            t_for(Locale::PtBr, "ovb.phase.file_integrity"),
            "5. Integridade de arquivos"
        );
        assert_eq!(
            t_for(Locale::EnUs, "ovb.phase.file_integrity"),
            "5. File integrity"
        );
    }
}
