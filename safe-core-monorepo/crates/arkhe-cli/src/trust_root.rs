//! Gerenciamento do trust root local, perfis e inicialização (`arkhe trust-root` e `arkhe init`).

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{bail, Context, Result};
use arkhe_l10n::Locale;
use arkhe_safe_cli::json_contract::{CliError, CliErrorCode, CliExitCode};
use arkhe_verify::TrustRoot;
use serde::{Deserialize, Serialize};

use crate::cli_l10n::{t_fmt_for, t_for};
use crate::{
    default_trust_root_path, default_trust_roots_dir, emit_json_ok, normalize_public_key_input,
    read_input_string, TrustRootCommands,
};

pub(crate) fn run_trust_root(command: TrustRootCommands, locale: Locale) -> Result<CliExitCode> {
    match command {
        TrustRootCommands::Inspect { trust_root, json } => {
            run_trust_root_inspect(trust_root.as_deref(), json, locale)
        }
        TrustRootCommands::List { json } => run_trust_root_list(json, locale),
        TrustRootCommands::Add {
            public_keys,
            keys,
            trust_root,
            json,
        } => {
            let mut combined = Vec::with_capacity(public_keys.len() + keys.len());
            combined.extend(public_keys);
            combined.extend(keys);
            run_trust_root_add(&combined, trust_root.as_deref(), json, locale)
        }
        TrustRootCommands::Remove {
            public_keys,
            keys,
            fingerprints,
            allow_empty,
            trust_root,
            json,
        } => {
            let mut combined = Vec::with_capacity(public_keys.len() + keys.len());
            combined.extend(public_keys);
            combined.extend(keys);
            run_trust_root_remove(
                &combined,
                &fingerprints,
                allow_empty,
                trust_root.as_deref(),
                json,
                locale,
            )
        }
        TrustRootCommands::Use { profile, json } => run_trust_root_use(&profile, json, locale),
    }
}

fn run_trust_root_inspect(
    explicit_path: Option<&Path>,
    json: bool,
    locale: Locale,
) -> Result<CliExitCode> {
    let path = match explicit_path {
        Some(p) => p.to_path_buf(),
        None => default_trust_root_path().ok_or_else(|| {
            CliError::new(
                CliErrorCode::EnvironmentError,
                t_for(locale, "cli.trust_root.err.home_unavailable"),
            )
        })?,
    };
    let path_disp = path.display().to_string();
    if !path.exists() {
        return Err(CliError::new(
            CliErrorCode::FileNotFound,
            t_fmt_for(
                locale,
                "cli.trust_root.err.not_found",
                &[("path", &path_disp)],
            ),
        )
        .into());
    }

    let tr = load_trust_root_file(&path, locale)?;
    let fingerprints = tr.short_fingerprints();
    if json {
        let payload = serde_json::json!({
            "ok": true,
            "path": path_disp,
            "key_count": tr.len(),
            "fingerprints": fingerprints,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.trust_root.out.inspect_path",
                &[("path", &path_disp)],
            )
        );
        let count_str = tr.len().to_string();
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.trust_root.out.inspect_keys",
                &[("count", &count_str)],
            )
        );
        if fingerprints.is_empty() {
            println!("{}", t_for(locale, "cli.trust_root.out.inspect_empty"));
        } else {
            let fp_joined = fingerprints.join(", ");
            println!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.trust_root.out.inspect_fingerprints",
                    &[("fingerprints", &fp_joined)],
                )
            );
        }
    }
    Ok(CliExitCode::Ok)
}

#[derive(Serialize)]
struct TrustRootProfileSummary {
    name: String,
    path: String,
    valid: bool,
    key_count: usize,
    fingerprints: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn run_trust_root_list(json: bool, locale: Locale) -> Result<CliExitCode> {
    let active_path = default_trust_root_path().ok_or_else(|| {
        CliError::new(
            CliErrorCode::EnvironmentError,
            t_for(locale, "cli.trust_root.err.home_unavailable"),
        )
    })?;
    let profiles_dir = default_trust_roots_dir().ok_or_else(|| {
        CliError::new(
            CliErrorCode::EnvironmentError,
            t_for(locale, "cli.trust_root.err.home_unavailable"),
        )
    })?;
    let active_disp = active_path.display().to_string();
    let profiles_dir_disp = profiles_dir.display().to_string();

    let active_exists = active_path.exists();
    let active_loaded = if active_exists {
        Some(load_trust_root_file(&active_path, locale))
    } else {
        None
    };

    let mut profiles: Vec<TrustRootProfileSummary> = Vec::new();
    if profiles_dir.is_dir() {
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&profiles_dir).with_context(|| {
            t_fmt_for(locale, "cli.err.list_dir", &[("path", &profiles_dir_disp)])
        })? {
            let entry = entry.with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.read_dir_entries",
                    &[("path", &profiles_dir_disp)],
                )
            })?;
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("json") {
                entries.push(path);
            }
        }
        entries.sort();
        for path in entries {
            let name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unnamed")
                .to_string();
            let path_str = path.display().to_string();
            match load_trust_root_file(&path, locale) {
                Ok(tr) => profiles.push(TrustRootProfileSummary {
                    name,
                    path: path_str,
                    valid: true,
                    key_count: tr.len(),
                    fingerprints: tr.short_fingerprints(),
                    error: None,
                }),
                Err(err) => profiles.push(TrustRootProfileSummary {
                    name,
                    path: path_str,
                    valid: false,
                    key_count: 0,
                    fingerprints: Vec::new(),
                    error: Some(format!("{err:#}")),
                }),
            }
        }
    }

    if json {
        let active_json = match &active_loaded {
            None => serde_json::json!({
                "path": active_disp,
                "exists": false,
                "valid": false,
                "key_count": 0,
                "fingerprints": [],
            }),
            Some(Ok(tr)) => serde_json::json!({
                "path": active_disp,
                "exists": true,
                "valid": true,
                "key_count": tr.len(),
                "fingerprints": tr.short_fingerprints(),
            }),
            Some(Err(err)) => serde_json::json!({
                "path": active_disp,
                "exists": true,
                "valid": false,
                "key_count": 0,
                "fingerprints": [],
                "error": format!("{err:#}"),
            }),
        };
        let payload = serde_json::json!({
            "ok": true,
            "active": active_json,
            "profiles_dir": profiles_dir_disp,
            "profiles": profiles,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        match &active_loaded {
            None => println!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.trust_root.out.list_active_missing",
                    &[("path", &active_disp)],
                )
            ),
            Some(Ok(tr)) => {
                let count_str = tr.len().to_string();
                println!(
                    "{}",
                    t_fmt_for(
                        locale,
                        "cli.trust_root.out.list_active",
                        &[("path", &active_disp), ("count", &count_str)],
                    )
                );
            }
            Some(Err(err)) => {
                let err_str = format!("{err:#}");
                println!(
                    "{}",
                    t_fmt_for(
                        locale,
                        "cli.trust_root.out.list_active_invalid",
                        &[("path", &active_disp), ("error", &err_str)],
                    )
                );
            }
        }

        if profiles.is_empty() {
            println!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.trust_root.out.list_profiles_empty",
                    &[("dir", &profiles_dir_disp)],
                )
            );
        } else {
            println!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.trust_root.out.list_profiles_header",
                    &[("dir", &profiles_dir_disp)],
                )
            );
            for profile in &profiles {
                if profile.valid {
                    let count_str = profile.key_count.to_string();
                    let fps = profile.fingerprints.join(", ");
                    println!(
                        "{}",
                        t_fmt_for(
                            locale,
                            "cli.trust_root.out.list_profile_entry",
                            &[
                                ("name", &profile.name),
                                ("count", &count_str),
                                ("fingerprints", &fps),
                                ("path", &profile.path),
                            ],
                        )
                    );
                } else {
                    let err_str = profile.error.as_deref().unwrap_or("unknown");
                    println!(
                        "{}",
                        t_fmt_for(
                            locale,
                            "cli.trust_root.out.list_profile_invalid",
                            &[
                                ("name", &profile.name),
                                ("error", err_str),
                                ("path", &profile.path),
                            ],
                        )
                    );
                }
            }
        }
    }

    Ok(CliExitCode::Ok)
}

fn run_trust_root_add(
    raw_keys: &[String],
    explicit_path: Option<&Path>,
    json: bool,
    locale: Locale,
) -> Result<CliExitCode> {
    if raw_keys.is_empty() {
        bail!("{}", t_for(locale, "cli.trust_root.err.no_keys"));
    }

    let dest = match explicit_path {
        Some(p) => p.to_path_buf(),
        None => default_trust_root_path().ok_or_else(|| {
            CliError::new(
                CliErrorCode::EnvironmentError,
                t_for(locale, "cli.trust_root.err.home_unavailable"),
            )
        })?,
    };
    let dest_disp = dest.display().to_string();

    // Carrega e valida o arquivo existente antes de qualquer modificação.
    let mut merged: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let existed = dest.exists();
    if existed {
        let existing_str = fs::read_to_string(&dest)
            .with_context(|| t_fmt_for(locale, "cli.err.read_file", &[("path", &dest_disp)]))?;
        TrustRoot::parse(&existing_str).map_err(|e| {
            let err = e.to_string();
            anyhow::anyhow!(
                "{}",
                t_fmt_for(locale, "cli.err.invalid_trust_root", &[("detail", &err)])
            )
        })?;
        let existing_raw: Vec<String> = serde_json::from_str(&existing_str)
            .with_context(|| t_fmt_for(locale, "cli.err.invalid_json", &[("path", &dest_disp)]))?;
        for entry in existing_raw {
            let stripped = entry
                .trim()
                .strip_prefix("0x")
                .or_else(|| entry.trim().strip_prefix("0X"))
                .unwrap_or_else(|| entry.trim())
                .to_ascii_lowercase();
            if seen.insert(stripped.clone()) {
                merged.push(stripped);
            }
        }
    }

    // Normaliza e valida todas as novas chaves antes de gravar em disco.
    let mut normalized_new = Vec::with_capacity(raw_keys.len());
    for raw in raw_keys {
        normalized_new.push(normalize_public_key_input(raw, locale)?);
    }
    let new_payload = serde_json::to_string(&normalized_new)?;
    TrustRoot::parse(&new_payload).map_err(|e| {
        let err = e.to_string();
        anyhow::anyhow!(
            "{}",
            t_fmt_for(locale, "cli.err.invalid_trust_root", &[("detail", &err)])
        )
    })?;

    let mut added = 0usize;
    for key in normalized_new {
        if seen.insert(key.clone()) {
            merged.push(key);
            added += 1;
        }
    }

    let serialized = format!("{}\n", serde_json::to_string_pretty(&merged)?);
    let parsed = TrustRoot::parse(&serialized).map_err(|e| {
        let err = e.to_string();
        anyhow::anyhow!(
            "{}",
            t_fmt_for(locale, "cli.err.invalid_trust_root", &[("detail", &err)])
        )
    })?;

    if added > 0 || !existed {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    t_fmt_for(
                        locale,
                        "cli.err.write_file",
                        &[("path", &parent.display().to_string())],
                    )
                })?;
            }
        }
        fs::write(&dest, serialized.as_bytes())
            .with_context(|| t_fmt_for(locale, "cli.err.write_file", &[("path", &dest_disp)]))?;
    }

    let total_str = parsed.len().to_string();
    if json {
        emit_json_ok(serde_json::json!({
            "path": dest_disp,
            "added": added,
            "total": parsed.len(),
        }))?;
    } else if added > 0 || !existed {
        let added_str = added.to_string();
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.trust_root.out.add_success",
                &[
                    ("path", &dest_disp),
                    ("added", &added_str),
                    ("total", &total_str),
                ],
            )
        );
    } else {
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.trust_root.out.add_unchanged",
                &[("path", &dest_disp), ("total", &total_str)],
            )
        );
    }
    Ok(CliExitCode::Ok)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum TrustRootEntryJson {
    Hex(String),
    Typed(TypedTrustRootEntryJson),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TypedTrustRootEntryJson {
    suite: String,
    public_key_hex: String,
}

impl TrustRootEntryJson {
    fn normalized_hex(&self) -> String {
        let raw = match self {
            Self::Hex(s) => s.as_str(),
            Self::Typed(typed) => typed.public_key_hex.as_str(),
        };
        let trimmed = raw.trim();
        let stripped = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        stripped.to_ascii_lowercase()
    }

    fn effective_suite(&self, normalized_hex: &str) -> &str {
        match self {
            Self::Typed(typed) => typed.suite.as_str(),
            Self::Hex(_) => {
                if normalized_hex.len() == 64 {
                    "ed25519"
                } else {
                    "ml-dsa-65"
                }
            }
        }
    }

    fn short_fingerprint(&self) -> String {
        let hex = self.normalized_hex();
        format!("{}…{}", &hex[..4], &hex[hex.len() - 4..])
    }
}

fn normalize_short_fingerprint(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (prefix, suffix) = trimmed
        .split_once('…')
        .or_else(|| trimmed.split_once("..."))?;
    if prefix.len() != 4
        || suffix.len() != 4
        || !prefix.bytes().all(|b| b.is_ascii_hexdigit())
        || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(format!(
        "{}…{}",
        prefix.to_ascii_lowercase(),
        suffix.to_ascii_lowercase()
    ))
}

fn validate_profile_name(profile: &str, locale: Locale) -> Result<&str> {
    let name = profile.trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
    {
        bail!(
            "{}",
            t_fmt_for(
                locale,
                "cli.trust_root.err.invalid_profile_name",
                &[("profile", profile)],
            )
        );
    }
    Ok(name)
}

static ATOMIC_TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn write_file_atomic(dest: &Path, bytes: &[u8], locale: Locale) -> Result<()> {
    let dest_disp = dest.display().to_string();
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p).with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.write_file",
                    &[("path", &p.display().to_string())],
                )
            })?;
            p
        }
        _ => Path::new("."),
    };
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("trusted_root.json");
    let pid = std::process::id();
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    let write_result = (|| -> io::Result<()> {
        let mut tmp_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp_file.write_all(bytes)?;
        tmp_file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| t_fmt_for(locale, "cli.err.write_file", &[("path", &dest_disp)]));
    }

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| t_fmt_for(locale, "cli.err.write_file", &[("path", &dest_disp)]));
    }
    Ok(())
}

fn run_trust_root_remove(
    raw_keys: &[String],
    raw_fingerprints: &[String],
    allow_empty: bool,
    explicit_path: Option<&Path>,
    json: bool,
    locale: Locale,
) -> Result<CliExitCode> {
    if raw_keys.is_empty() && raw_fingerprints.is_empty() {
        bail!("{}", t_for(locale, "cli.trust_root.err.no_remove_targets"));
    }

    let dest = match explicit_path {
        Some(p) => p.to_path_buf(),
        None => default_trust_root_path().ok_or_else(|| {
            CliError::new(
                CliErrorCode::EnvironmentError,
                t_for(locale, "cli.trust_root.err.home_unavailable"),
            )
        })?,
    };
    let dest_disp = dest.display().to_string();
    if !dest.exists() {
        return Err(CliError::new(
            CliErrorCode::FileNotFound,
            t_fmt_for(
                locale,
                "cli.trust_root.err.not_found",
                &[("path", &dest_disp)],
            ),
        )
        .into());
    }

    // Carrega e valida o trust root existente antes de qualquer alteração.
    let existing_str = fs::read_to_string(&dest)
        .with_context(|| t_fmt_for(locale, "cli.err.read_file", &[("path", &dest_disp)]))?;
    let before_parsed = TrustRoot::parse(&existing_str).map_err(|e| {
        let err = e.to_string();
        anyhow::anyhow!(
            "{}",
            t_fmt_for(locale, "cli.err.invalid_trust_root", &[("detail", &err)])
        )
    })?;
    let entries: Vec<TrustRootEntryJson> = serde_json::from_str(&existing_str)
        .with_context(|| t_fmt_for(locale, "cli.err.invalid_json", &[("path", &dest_disp)]))?;

    let mut remove_indices: BTreeSet<usize> = BTreeSet::new();

    for raw in raw_keys {
        let target_hex = normalize_public_key_input(raw, locale)?;
        let mut matched = false;
        for (idx, entry) in entries.iter().enumerate() {
            if entry.normalized_hex() == target_hex {
                remove_indices.insert(idx);
                matched = true;
            }
        }
        if !matched {
            bail!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.trust_root.err.key_not_found",
                    &[("path", &dest_disp)],
                )
            );
        }
    }

    for raw_fp in raw_fingerprints {
        let normalized_fp = normalize_short_fingerprint(raw_fp).ok_or_else(|| {
            anyhow::anyhow!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.trust_root.err.invalid_fingerprint",
                    &[("fingerprint", raw_fp)],
                )
            )
        })?;

        let mut matched_indices: Vec<usize> = Vec::new();
        let mut distinct_keys: BTreeSet<(String, String)> = BTreeSet::new();
        for (idx, entry) in entries.iter().enumerate() {
            if entry.short_fingerprint() == normalized_fp {
                let hex = entry.normalized_hex();
                let suite = entry.effective_suite(&hex).to_string();
                distinct_keys.insert((suite, hex));
                matched_indices.push(idx);
            }
        }

        if distinct_keys.is_empty() {
            bail!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.trust_root.err.fingerprint_not_found",
                    &[("fingerprint", &normalized_fp), ("path", &dest_disp)],
                )
            );
        }
        if distinct_keys.len() > 1 {
            let count_str = distinct_keys.len().to_string();
            bail!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.trust_root.err.ambiguous_fingerprint",
                    &[
                        ("fingerprint", &normalized_fp),
                        ("count", &count_str),
                        ("path", &dest_disp),
                    ],
                )
            );
        }
        remove_indices.extend(matched_indices);
    }

    let remaining: Vec<TrustRootEntryJson> = entries
        .into_iter()
        .enumerate()
        .filter(|(idx, _)| !remove_indices.contains(idx))
        .map(|(_, entry)| entry)
        .collect();

    if remaining.is_empty() && !allow_empty {
        bail!(
            "{}",
            t_fmt_for(
                locale,
                "cli.trust_root.err.cannot_empty",
                &[("path", &dest_disp)],
            )
        );
    }

    let serialized = format!("{}\n", serde_json::to_string_pretty(&remaining)?);
    let parsed = TrustRoot::parse(&serialized).map_err(|e| {
        let err = e.to_string();
        anyhow::anyhow!(
            "{}",
            t_fmt_for(locale, "cli.err.invalid_trust_root", &[("detail", &err)])
        )
    })?;

    write_file_atomic(&dest, serialized.as_bytes(), locale)?;

    let removed = before_parsed.len().saturating_sub(parsed.len());
    if json {
        emit_json_ok(serde_json::json!({
            "path": dest_disp,
            "removed": removed,
            "remaining": parsed.len(),
        }))?;
    } else {
        let removed_str = removed.to_string();
        let remaining_str = parsed.len().to_string();
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.trust_root.out.remove_success",
                &[
                    ("path", &dest_disp),
                    ("removed", &removed_str),
                    ("remaining", &remaining_str),
                ],
            )
        );
    }
    Ok(CliExitCode::Ok)
}

fn run_trust_root_use(profile: &str, json: bool, locale: Locale) -> Result<CliExitCode> {
    let name = validate_profile_name(profile, locale)?;
    let profiles_dir = default_trust_roots_dir().ok_or_else(|| {
        CliError::new(
            CliErrorCode::EnvironmentError,
            t_for(locale, "cli.trust_root.err.home_unavailable"),
        )
    })?;
    let active_path = default_trust_root_path().ok_or_else(|| {
        CliError::new(
            CliErrorCode::EnvironmentError,
            t_for(locale, "cli.trust_root.err.home_unavailable"),
        )
    })?;

    let profile_path = profiles_dir.join(format!("{name}.json"));
    let profile_disp = profile_path.display().to_string();
    if !profile_path.exists() {
        return Err(CliError::new(
            CliErrorCode::FileNotFound,
            t_fmt_for(
                locale,
                "cli.trust_root.err.profile_not_found",
                &[("profile", name), ("path", &profile_disp)],
            ),
        )
        .into());
    }

    // Valida o perfil com `load_trust_root_file` antes de substituir o trust root ativo.
    let parsed = load_trust_root_file(&profile_path, locale)?;
    let profile_bytes = fs::read(&profile_path)
        .with_context(|| t_fmt_for(locale, "cli.err.read_file", &[("path", &profile_disp)]))?;

    write_file_atomic(&active_path, &profile_bytes, locale)?;

    let active_disp = active_path.display().to_string();
    if json {
        emit_json_ok(serde_json::json!({
            "profile": name,
            "path": active_disp,
            "key_count": parsed.len(),
        }))?;
    } else {
        let count_str = parsed.len().to_string();
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.trust_root.out.use_success",
                &[
                    ("profile", name),
                    ("path", &active_disp),
                    ("count", &count_str),
                ],
            )
        );
    }
    Ok(CliExitCode::Ok)
}

pub(crate) fn run_init(
    trust_root: Option<&Path>,
    public_keys: &[String],
    force: bool,
    json: bool,
    locale: Locale,
) -> Result<CliExitCode> {
    if trust_root.is_none() && public_keys.is_empty() {
        bail!("informe --trust-root <arquivo> ou --public-key <chave-hex-ou-arquivo>");
    }

    let dest = default_trust_root_path().ok_or_else(|| {
        CliError::new(
            CliErrorCode::EnvironmentError,
            "não foi possível determinar o diretório local (defina ARKHE_HOME ou HOME)",
        )
    })?;
    if dest.exists() && !force {
        return Err(CliError::new(
            CliErrorCode::AlreadyExists,
            format!(
                "trust root local já existe em `{}` (use --force para sobrescrever)",
                dest.display()
            ),
        )
        .into());
    }

    let json_payload = if let Some(tr_path) = trust_root {
        read_input_string(tr_path, locale)?
    } else {
        let mut normalized_keys = Vec::with_capacity(public_keys.len());
        for raw in public_keys {
            normalized_keys.push(normalize_public_key_input(raw, locale)?);
        }
        serde_json::to_string_pretty(&normalized_keys)?
    };

    let parsed = TrustRoot::parse(&json_payload).map_err(|e| {
        anyhow::anyhow!(
            "{}",
            t_fmt_for(
                locale,
                "cli.err.invalid_trust_root",
                &[("detail", &e.to_string())],
            )
        )
    })?;

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).with_context(|| {
            t_fmt_for(
                locale,
                "cli.err.write_file",
                &[("path", &parent.display().to_string())],
            )
        })?;
    }
    let to_write = if json_payload.ends_with('\n') {
        json_payload
    } else {
        format!("{json_payload}\n")
    };
    fs::write(&dest, to_write.as_bytes()).with_context(|| {
        t_fmt_for(
            locale,
            "cli.err.write_file",
            &[("path", &dest.display().to_string())],
        )
    })?;

    if json {
        emit_json_ok(serde_json::json!({
            "path": dest.display().to_string(),
            "key_count": parsed.len(),
        }))?;
    } else {
        println!(
            "Trust root inicializado em {} ({} chave(s))",
            dest.display(),
            parsed.len()
        );
    }
    Ok(CliExitCode::Ok)
}

fn load_trust_root_file(path: &Path, locale: Locale) -> Result<TrustRoot> {
    let tr_disp = path.display().to_string();
    let tr_str = fs::read_to_string(path)
        .with_context(|| t_fmt_for(locale, "cli.err.read_file", &[("path", &tr_disp)]))?;
    TrustRoot::parse(&tr_str).map_err(|e| {
        let err = e.to_string();
        anyhow::anyhow!(t_fmt_for(
            locale,
            "cli.err.invalid_trust_root",
            &[("detail", &err)]
        ))
    })
}

pub(crate) fn load_optional_trust_root(
    path: Option<&Path>,
    allow_untrusted_signer: bool,
    locale: Locale,
) -> Result<Option<TrustRoot>> {
    match path {
        Some(tr_path) => Ok(Some(load_trust_root_file(tr_path, locale)?)),
        None if allow_untrusted_signer => Ok(None),
        None => {
            if let Some(default_path) = default_trust_root_path() {
                if default_path.exists() {
                    return Ok(Some(load_trust_root_file(&default_path, locale)?));
                }
            }
            Ok(None)
        }
    }
}

pub(crate) fn load_required_trust_root(path: Option<&Path>, locale: Locale) -> Result<TrustRoot> {
    if let Some(tr) = load_optional_trust_root(path, false, locale)? {
        return Ok(tr);
    }
    let default_hint = default_trust_root_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "~/.arkhe/trusted_root.json".to_string());
    bail!(
        "--trust-root <arquivo> é obrigatório quando nenhum trust root local foi inicializado em `{default_hint}` (execute `arkhe init --trust-root <arquivo>` ou `--public-key <chave>`)"
    )
}
