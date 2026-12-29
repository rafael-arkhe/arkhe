//! Persistent append-only storage for snapshots (the Shadow / block ledger on
//! disk).
//!
//! This closes the checklist item *"armazenamento persistente da Sombra"* with
//! a `Result`-based (no `unwrap`) file-backed store keyed by block height.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Prefixo mágico do formato versionado de snapshot em disco.
pub const SNAPSHOT_FORMAT_MAGIC: [u8; 4] = *b"AKSS";

/// Versão atual do formato de snapshot em disco.
pub const SNAPSHOT_FORMAT_VERSION: u8 = 1;

const SNAPSHOT_HEADER_LEN: usize = SNAPSHOT_FORMAT_MAGIC.len() + 1;

/// Anything that can be snapshotted across heights.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot<T> {
    pub height: u64,
    pub payload: T,
    pub written_at: f64,
}

/// A persistent, height-keyed snapshot store.
///
/// Only the last snapshot per height is retained (append-only semantics per
/// key). All errors are surfaced via `Result` — never `unwrap`.
#[derive(Debug, Clone)]
pub struct PersistentStore<P: AsRef<Path>> {
    /// Directory where `.bin` snapshots live.
    pub dir: P,
}

impl<P: AsRef<Path>> PersistentStore<P> {
    /// Open (creating if needed) the store directory.
    pub fn open(dir: P) -> Result<Self, StorageError> {
        fs::create_dir_all(dir.as_ref()).map_err(|e| StorageError::Io {
            path: dir.as_ref().display().to_string(),
            source: e,
        })?;
        Ok(Self { dir })
    }

    fn path_for(&self, height: u64) -> std::path::PathBuf {
        self.dir.as_ref().join(format!("snapshot_{height}.bin"))
    }

    /// Persist a snapshot with a versioned header and `postcard` payload,
    /// overwriting an existing height.
    pub fn save<T: Serialize>(&self, snapshot: &Snapshot<T>) -> Result<(), StorageError> {
        let payload =
            postcard::to_allocvec(snapshot).map_err(|e| StorageError::Encode(e.to_string()))?;
        let mut bytes = Vec::with_capacity(SNAPSHOT_HEADER_LEN + payload.len());
        bytes.extend_from_slice(&SNAPSHOT_FORMAT_MAGIC);
        bytes.push(SNAPSHOT_FORMAT_VERSION);
        bytes.extend_from_slice(&payload);
        fs::write(self.path_for(snapshot.height), bytes).map_err(|e| StorageError::Io {
            path: self.path_for(snapshot.height).display().to_string(),
            source: e,
        })
    }

    /// Load a snapshot by height, failing closed on invalid header, version mismatch,
    /// malformed payload, or trailing bytes.
    pub fn load<T: DeserializeOwned>(&self, height: u64) -> Result<Snapshot<T>, StorageError> {
        let path = self.path_for(height);
        let bytes = fs::read(&path).map_err(|e| StorageError::Read {
            path: path.display().to_string(),
            source: e,
        })?;
        if bytes.len() < SNAPSHOT_HEADER_LEN || bytes[..4] != SNAPSHOT_FORMAT_MAGIC {
            return Err(StorageError::InvalidFormat);
        }
        let version = bytes[4];
        if version != SNAPSHOT_FORMAT_VERSION {
            return Err(StorageError::UnsupportedVersion {
                expected: SNAPSHOT_FORMAT_VERSION,
                found: version,
            });
        }
        let (snapshot, rest) =
            postcard::take_from_bytes::<Snapshot<T>>(&bytes[SNAPSHOT_HEADER_LEN..])
                .map_err(|e| StorageError::Decode(e.to_string()))?;
        if !rest.is_empty() {
            return Err(StorageError::Decode(format!(
                "trailing bytes after snapshot payload: {} byte(s)",
                rest.len()
            )));
        }
        Ok(snapshot)
    }

    /// List all heights currently stored, ascending.
    pub fn list_heights(&self) -> Result<Vec<u64>, StorageError> {
        let mut out = Vec::new();
        for entry in fs::read_dir(self.dir.as_ref()).map_err(StorageError::ReadDir)? {
            let entry = entry.map_err(StorageError::ReadDir)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(stripped) = name
                .strip_prefix("snapshot_")
                .and_then(|s| s.strip_suffix(".bin"))
            {
                if let Ok(h) = stripped.parse::<u64>() {
                    out.push(h);
                }
            }
        }
        out.sort_unstable();
        Ok(out)
    }
}

/// Storage failure modes.
#[derive(Debug)]
pub enum StorageError {
    Io {
        path: String,
        source: std::io::Error,
    },
    Read {
        path: String,
        source: std::io::Error,
    },
    ReadDir(std::io::Error),
    InvalidFormat,
    UnsupportedVersion {
        expected: u8,
        found: u8,
    },
    Encode(String),
    Decode(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, .. } => write!(f, "I/O error on {path}"),
            Self::Read { path, .. } => write!(f, "read error on {path}"),
            Self::ReadDir(e) => write!(f, "read-dir error: {e}"),
            Self::InvalidFormat => write!(f, "invalid snapshot header format"),
            Self::UnsupportedVersion { expected, found } => write!(
                f,
                "unsupported snapshot version: expected v{expected}, found v{found}"
            ),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Decode(e) => write!(f, "decode error: {e}"),
        }
    }
}

impl std::error::Error for StorageError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_roundtrip_and_version_validation() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe_timechain_storage_unit_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let store = PersistentStore::open(&dir).expect("abertura do store deve funcionar");

        let snap = Snapshot {
            height: 7,
            payload: vec![1u128, u128::MAX, 42],
            written_at: 3.125,
        };
        store.save(&snap).expect("save de snapshot deve funcionar");

        let raw = fs::read(dir.join("snapshot_7.bin")).expect("arquivo de snapshot deve existir");
        assert_eq!(&raw[..4], &SNAPSHOT_FORMAT_MAGIC);
        assert_eq!(raw[4], SNAPSHOT_FORMAT_VERSION);

        let loaded: Snapshot<Vec<u128>> = store.load(7).expect("load de snapshot deve funcionar");
        assert_eq!(loaded.height, snap.height);
        assert_eq!(loaded.payload, snap.payload);
        assert_eq!(loaded.written_at.to_bits(), snap.written_at.to_bits());

        // Cabeçalho inválido falha de forma fechada.
        fs::write(dir.join("snapshot_8.bin"), b"INVALID").unwrap();
        assert!(matches!(
            store.load::<Vec<u128>>(8),
            Err(StorageError::InvalidFormat)
        ));

        // Versão incompatível falha de forma fechada.
        let mut wrong_version = raw.clone();
        wrong_version[4] = SNAPSHOT_FORMAT_VERSION + 1;
        fs::write(dir.join("snapshot_9.bin"), &wrong_version).unwrap();
        assert!(matches!(
            store.load::<Vec<u128>>(9),
            Err(StorageError::UnsupportedVersion {
                expected: SNAPSHOT_FORMAT_VERSION,
                found,
            }) if found == SNAPSHOT_FORMAT_VERSION + 1
        ));

        // Bytes excedentes após o payload falham de forma fechada.
        let mut trailing = raw;
        trailing.push(0xFF);
        fs::write(dir.join("snapshot_10.bin"), &trailing).unwrap();
        assert!(matches!(
            store.load::<Vec<u128>>(10),
            Err(StorageError::Decode(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
