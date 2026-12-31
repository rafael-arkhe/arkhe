//! Binário autônomo de testemunha independente (`arkhe-witness`).
//!
//! Executa em processo OS separado (idealmente sob conta de usuário OS dedicada e
//! diretório de estado isolado), carregando sua chave privada Ed25519 e token Bearer
//! a partir de arquivos `0o600`, persistindo `(tree_size, mmr_root_hex)` em disco
//! e rejeitando equivocação ou regressão de altura.

#![deny(unsafe_code)]
#![warn(missing_docs)]

use std::io::Write;
use std::path::{Path, PathBuf};

use arkhe_evidence_service::{
    current_process_uid, load_auth_token_file, load_ed25519_signing_key_file,
    spawn_witness_unix_server, sync_parent_dir, WitnessServerConfig,
};
use serde::Serialize;

#[derive(Serialize)]
struct WitnessReadyMetadata {
    witness_id: String,
    public_key_hex: String,
    socket_path: String,
}

fn required_env(key: &str) -> Result<String, String> {
    std::env::var(key).map_err(|_| format!("variável de ambiente obrigatória ausente: {key}"))
}

fn parse_allowed_uids() -> Result<Vec<u32>, String> {
    match std::env::var("ARKHE_WITNESS_ALLOWED_UIDS") {
        Ok(raw) if !raw.trim().is_empty() => {
            let mut uids = Vec::new();
            for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let uid: u32 = entry.parse().map_err(|e| {
                    format!("UID inválido '{entry}' em ARKHE_WITNESS_ALLOWED_UIDS: {e}")
                })?;
                uids.push(uid);
            }
            if uids.is_empty() {
                return Err("ARKHE_WITNESS_ALLOWED_UIDS não contém nenhum UID válido".to_string());
            }
            Ok(uids)
        }
        _ => current_process_uid()
            .map(|uid| vec![uid])
            .map_err(|e| format!("falha ao determinar UID padrão da testemunha: {e}")),
    }
}

fn parse_socket_mode() -> Result<u32, String> {
    match std::env::var("ARKHE_WITNESS_SOCKET_MODE") {
        Ok(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim().trim_start_matches("0o").trim_start_matches("0O");
            u32::from_str_radix(trimmed, 8).map_err(|e| {
                format!("modo octal inválido '{raw}' em ARKHE_WITNESS_SOCKET_MODE: {e}")
            })
        }
        _ => Ok(0o600),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let witness_id = required_env("ARKHE_WITNESS_ID")?;
    let key_file = PathBuf::from(required_env("ARKHE_WITNESS_KEY_FILE")?);
    let token_file = PathBuf::from(required_env("ARKHE_WITNESS_AUTH_TOKEN_FILE")?);
    let socket_path = PathBuf::from(required_env("ARKHE_WITNESS_SOCKET_PATH")?);
    let state_path = PathBuf::from(required_env("ARKHE_WITNESS_STATE_PATH")?);
    let allowed_peer_uids = parse_allowed_uids()?;
    let socket_mode = parse_socket_mode()?;

    let signing_key = load_ed25519_signing_key_file(&key_file)
        .map_err(|e| format!("falha ao carregar chave privada da testemunha: {e}"))?;
    let auth_token = load_auth_token_file(&token_file)
        .map_err(|e| format!("falha ao carregar token Bearer da testemunha: {e}"))?;

    let handle = spawn_witness_unix_server(WitnessServerConfig {
        witness_id,
        signing_key,
        auth_token,
        socket_path,
        state_path,
        allowed_peer_uids,
        socket_mode,
        max_concurrent_connections:
            arkhe_evidence_service::witness_socket::DEFAULT_MAX_CONCURRENT_WITNESS_CONNECTIONS,
        read_timeout: arkhe_evidence_service::DEFAULT_WITNESS_IO_TIMEOUT,
    })
    .await
    .map_err(|e| format!("falha ao iniciar servidor da testemunha: {e}"))?;

    if let Ok(ready_path) = std::env::var("ARKHE_WITNESS_READY_FILE") {
        let meta = WitnessReadyMetadata {
            witness_id: handle.descriptor.witness_id.clone(),
            public_key_hex: handle.descriptor.public_key_hex.clone(),
            socket_path: handle.socket_path.display().to_string(),
        };
        let payload = serde_json::to_vec_pretty(&meta)?;
        let tmp_path = format!("{ready_path}.tmp.{}", std::process::id());
        let mut tmp_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        if let Err(e) = tmp_file
            .write_all(&payload)
            .and_then(|()| tmp_file.sync_all())
        {
            drop(tmp_file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        drop(tmp_file);
        if let Err(e) = std::fs::rename(&tmp_path, &ready_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        sync_parent_dir(Path::new(&ready_path))?;
    }

    eprintln!(
        "arkhe-witness '{}' escutando em {}",
        handle.descriptor.witness_id,
        handle.socket_path.display()
    );

    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
