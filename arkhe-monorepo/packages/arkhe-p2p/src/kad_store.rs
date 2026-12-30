//! Armazenamento persistente de registros Kademlia DHT em SQLite WAL (`P2P-AC06`).
//!
//! Cada registro (`Record`) e registro de provedor (`ProviderRecord`) é persistido em disco
//! em modo WAL (`PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`) com:
//! - Checksum criptográfico BLAKE3 com separação de domínio;
//! - Política explícita de TTL (`default_ttl`, `max_ttl`) persistida em milissegundos Unix;
//! - Postura fail-closed na leitura: registros corrompidos, malformados ou expirados são
//!   rejeitados silenciosamente (nunca retornados ao chamador) e contabilizados em métricas.

use std::borrow::Cow;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use libp2p::kad::store::{Error as StoreError, RecordStore, Result as StoreResult};
use libp2p::kad::{ProviderRecord, Record, RecordKey, K_VALUE};
use libp2p::{Multiaddr, PeerId};
use rusqlite::{params, Connection, OptionalExtension};
use tempfile::TempDir;

const RECORD_CHECKSUM_DOMAIN: &[u8] = b"arkhe-p2p:kad-record:v1";
const PROVIDER_CHECKSUM_DOMAIN: &[u8] = b"arkhe-p2p:kad-provider:v1";

/// Configuração do armazenamento persistente Kademlia em SQLite WAL.
#[derive(Debug, Clone)]
pub struct PersistentKadStoreConfig {
    /// Número máximo de registros de valor armazenados simultaneamente.
    pub max_records: usize,
    /// Tamanho máximo permitido para o payload `value` de um registro, em bytes.
    pub max_value_bytes: usize,
    /// Número máximo de provedores armazenados por chave.
    pub max_providers_per_key: usize,
    /// Número máximo de chaves distintas com provedores armazenados.
    pub max_provided_keys: usize,
    /// TTL padrão aplicado a registros inseridos sem `expires` explícito.
    pub default_ttl: Duration,
    /// TTL máximo permitido para registros de valor (limita expiração infinita).
    pub max_ttl: Duration,
    /// TTL padrão aplicado a registros de provedor sem `expires` explícito.
    pub default_provider_ttl: Duration,
    /// TTL máximo permitido para registros de provedor.
    pub max_provider_ttl: Duration,
}

impl Default for PersistentKadStoreConfig {
    fn default() -> Self {
        Self {
            max_records: 1024,
            max_value_bytes: 65 * 1024,
            max_providers_per_key: K_VALUE.get(),
            max_provided_keys: 1024,
            default_ttl: Duration::from_secs(24 * 60 * 60),
            max_ttl: Duration::from_secs(48 * 60 * 60),
            default_provider_ttl: Duration::from_secs(24 * 60 * 60),
            max_provider_ttl: Duration::from_secs(48 * 60 * 60),
        }
    }
}

/// Erros de inicialização ou manutenção do [`PersistentKadStore`].
#[derive(Debug)]
pub enum KadStoreError {
    Io(std::io::Error),
    Sqlite(rusqlite::Error),
    WalNotEnabled { actual_mode: String },
    LockPoisoned,
}

impl fmt::Display for KadStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "erro de E/S no armazenamento Kademlia: {err}"),
            Self::Sqlite(err) => write!(f, "erro SQLite no armazenamento Kademlia: {err}"),
            Self::WalNotEnabled { actual_mode } => write!(
                f,
                "modo WAL obrigatório não pôde ser ativado no SQLite (modo atual: {actual_mode})"
            ),
            Self::LockPoisoned => {
                write!(f, "mutex interno do armazenamento Kademlia envenenado")
            }
        }
    }
}

impl std::error::Error for KadStoreError {}

impl From<std::io::Error> for KadStoreError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<rusqlite::Error> for KadStoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}

/// Implementação persistente de [`RecordStore`] em SQLite WAL com checksum BLAKE3 e TTL.
pub struct PersistentKadStore {
    local_peer_id: PeerId,
    db_path: PathBuf,
    config: PersistentKadStoreConfig,
    conn: Mutex<Connection>,
    _ephemeral_dir: Option<TempDir>,
    rejected_corrupted_reads: AtomicU64,
    rejected_expired_reads: AtomicU64,
}

impl PersistentKadStore {
    /// Abre (ou cria) um armazenamento Kademlia persistente em disco em modo SQLite WAL.
    ///
    /// Construtor canônico para Full Nodes que devem preservar registros DHT entre reinicializações.
    pub fn open(
        local_peer_id: PeerId,
        db_path: impl AsRef<Path>,
        config: PersistentKadStoreConfig,
    ) -> Result<Self, KadStoreError> {
        let db_path = db_path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Self::open_and_init_connection(&db_path)?;
        Ok(Self {
            local_peer_id,
            db_path,
            config,
            conn: Mutex::new(conn),
            _ephemeral_dir: None,
            rejected_corrupted_reads: AtomicU64::new(0),
            rejected_expired_reads: AtomicU64::new(0),
        })
    }

    /// Abre um armazenamento SQLite WAL real em diretório temporário isolado.
    ///
    /// Utilizado quando um caminho persistente explícito não é fornecido (ex.: testes locais),
    /// mantendo 100% de paridade com o motor SQLite WAL, checksums BLAKE3 e política de TTL.
    pub fn open_ephemeral(
        local_peer_id: PeerId,
        config: PersistentKadStoreConfig,
    ) -> Result<Self, KadStoreError> {
        let temp_dir = TempDir::new()?;
        let db_path = temp_dir.path().join("kad_store.sqlite");
        let conn = Self::open_and_init_connection(&db_path)?;
        Ok(Self {
            local_peer_id,
            db_path,
            config,
            conn: Mutex::new(conn),
            _ephemeral_dir: Some(temp_dir),
            rejected_corrupted_reads: AtomicU64::new(0),
            rejected_expired_reads: AtomicU64::new(0),
        })
    }

    fn open_and_init_connection(db_path: &Path) -> Result<Connection, KadStoreError> {
        let conn = Connection::open(db_path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let journal_mode: String =
            conn.query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(KadStoreError::WalNotEnabled {
                actual_mode: journal_mode,
            });
        }
        conn.execute_batch(
            "
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS kad_records (
                key BLOB PRIMARY KEY NOT NULL,
                value BLOB NOT NULL,
                publisher BLOB,
                expires_at_ms INTEGER NOT NULL,
                checksum BLOB NOT NULL
            ) STRICT;
            CREATE INDEX IF NOT EXISTS idx_kad_records_expires
                ON kad_records (expires_at_ms);

            CREATE TABLE IF NOT EXISTS kad_providers (
                key BLOB NOT NULL,
                provider BLOB NOT NULL,
                addresses BLOB NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                checksum BLOB NOT NULL,
                PRIMARY KEY (key, provider)
            ) STRICT;
            CREATE INDEX IF NOT EXISTS idx_kad_providers_expires
                ON kad_providers (expires_at_ms);
            ",
        )?;
        Ok(conn)
    }

    /// Caminho do arquivo SQLite WAL subjacente.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Consulta o `journal_mode` ativo na conexão SQLite.
    pub fn journal_mode(&self) -> Result<String, KadStoreError> {
        let conn = self.conn.lock().map_err(|_| KadStoreError::LockPoisoned)?;
        let mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
        Ok(mode)
    }

    /// Executa checkpoint do WAL para consolidar páginas gravadas no arquivo principal.
    pub fn flush_wal(&self) -> Result<(), KadStoreError> {
        let conn = self.conn.lock().map_err(|_| KadStoreError::LockPoisoned)?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    /// Remove registros e provedores expirados do banco SQLite.
    pub fn purge_expired(&mut self) -> Result<usize, KadStoreError> {
        let now_ms = current_unix_ms();
        let conn = self.conn.lock().map_err(|_| KadStoreError::LockPoisoned)?;
        let removed_records = conn.execute(
            "DELETE FROM kad_records WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;
        let removed_providers = conn.execute(
            "DELETE FROM kad_providers WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;
        Ok(removed_records + removed_providers)
    }

    /// Quantidade de leituras rejeitadas por corrupção de checksum ou formato inválido.
    pub fn rejected_corrupted_reads(&self) -> u64 {
        self.rejected_corrupted_reads.load(Ordering::Relaxed)
    }

    /// Quantidade de leituras rejeitadas por expiração de TTL.
    pub fn rejected_expired_reads(&self) -> u64 {
        self.rejected_expired_reads.load(Ordering::Relaxed)
    }

    fn compute_record_checksum(
        key: &[u8],
        value: &[u8],
        publisher: Option<&[u8]>,
        expires_at_ms: i64,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(RECORD_CHECKSUM_DOMAIN);
        hasher.update(&(key.len() as u32).to_le_bytes());
        hasher.update(key);
        hasher.update(&(value.len() as u32).to_le_bytes());
        hasher.update(value);
        match publisher {
            Some(pub_bytes) => {
                hasher.update(&[1u8]);
                hasher.update(&(pub_bytes.len() as u32).to_le_bytes());
                hasher.update(pub_bytes);
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
        hasher.update(&expires_at_ms.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    fn compute_provider_checksum(
        key: &[u8],
        provider: &[u8],
        addresses_blob: &[u8],
        expires_at_ms: i64,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PROVIDER_CHECKSUM_DOMAIN);
        hasher.update(&(key.len() as u32).to_le_bytes());
        hasher.update(key);
        hasher.update(&(provider.len() as u32).to_le_bytes());
        hasher.update(provider);
        hasher.update(&(addresses_blob.len() as u32).to_le_bytes());
        hasher.update(addresses_blob);
        hasher.update(&expires_at_ms.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    fn resolve_expiry_ms(
        expires: Option<Instant>,
        default_ttl: Duration,
        max_ttl: Duration,
    ) -> Option<i64> {
        let now_inst = Instant::now();
        let now_ms = current_unix_ms();
        let ttl = match expires {
            Some(exp) => {
                if exp <= now_inst {
                    return None;
                }
                exp.saturating_duration_since(now_inst).min(max_ttl)
            }
            None => default_ttl.min(max_ttl),
        };
        let ttl_ms = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
        Some(now_ms.saturating_add(ttl_ms))
    }
}

struct RawRecordRow {
    key: Vec<u8>,
    value: Vec<u8>,
    publisher_bytes: Option<Vec<u8>>,
    expires_at_ms: i64,
    stored_checksum: Vec<u8>,
}

struct RawProviderRow {
    key: Vec<u8>,
    provider_bytes: Vec<u8>,
    addresses_blob: Vec<u8>,
    expires_at_ms: i64,
    stored_checksum: Vec<u8>,
}

impl PersistentKadStore {
    fn decode_verified_record(
        &self,
        row: RawRecordRow,
        now_ms: i64,
        now_inst: Instant,
    ) -> Option<Record> {
        let expected = Self::compute_record_checksum(
            &row.key,
            &row.value,
            row.publisher_bytes.as_deref(),
            row.expires_at_ms,
        );
        if row.stored_checksum.len() != 32 || row.stored_checksum.as_slice() != expected.as_slice()
        {
            self.rejected_corrupted_reads
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if row.expires_at_ms <= now_ms {
            self.rejected_expired_reads.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let publisher = match row.publisher_bytes {
            Some(bytes) => match PeerId::from_bytes(&bytes) {
                Ok(peer_id) => Some(peer_id),
                Err(_) => {
                    self.rejected_corrupted_reads
                        .fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            },
            None => None,
        };
        let remaining_ms = u64::try_from(row.expires_at_ms - now_ms).ok()?;
        let expires = Some(now_inst + Duration::from_millis(remaining_ms));
        Some(Record {
            key: RecordKey::from(row.key),
            value: row.value,
            publisher,
            expires,
        })
    }

    fn decode_verified_provider(
        &self,
        row: RawProviderRow,
        now_ms: i64,
        now_inst: Instant,
    ) -> Option<ProviderRecord> {
        let expected = Self::compute_provider_checksum(
            &row.key,
            &row.provider_bytes,
            &row.addresses_blob,
            row.expires_at_ms,
        );
        if row.stored_checksum.len() != 32 || row.stored_checksum.as_slice() != expected.as_slice()
        {
            self.rejected_corrupted_reads
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if row.expires_at_ms <= now_ms {
            self.rejected_expired_reads.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let provider = match PeerId::from_bytes(&row.provider_bytes) {
            Ok(peer_id) => peer_id,
            Err(_) => {
                self.rejected_corrupted_reads
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        let raw_addrs: Vec<Vec<u8>> = match serde_json::from_slice(&row.addresses_blob) {
            Ok(v) => v,
            Err(_) => {
                self.rejected_corrupted_reads
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        let mut addresses = Vec::with_capacity(raw_addrs.len());
        for raw in raw_addrs {
            match Multiaddr::try_from(raw) {
                Ok(addr) => addresses.push(addr),
                Err(_) => {
                    self.rejected_corrupted_reads
                        .fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
        }
        let remaining_ms = u64::try_from(row.expires_at_ms - now_ms).ok()?;
        let expires = Some(now_inst + Duration::from_millis(remaining_ms));
        Some(ProviderRecord {
            key: RecordKey::from(row.key),
            provider,
            expires,
            addresses,
        })
    }
}

impl RecordStore for PersistentKadStore {
    type RecordsIter<'a> = std::vec::IntoIter<Cow<'a, Record>>;
    type ProvidedIter<'a> = std::vec::IntoIter<Cow<'a, ProviderRecord>>;

    fn get(&self, k: &RecordKey) -> Option<Cow<'_, Record>> {
        let conn = self.conn.lock().ok()?;
        let row = conn
            .query_row(
                "SELECT key, value, publisher, expires_at_ms, checksum FROM kad_records WHERE key = ?1",
                params![k.as_ref()],
                |r| {
                    Ok(RawRecordRow {
                        key: r.get(0)?,
                        value: r.get(1)?,
                        publisher_bytes: r.get(2)?,
                        expires_at_ms: r.get(3)?,
                        stored_checksum: r.get(4)?,
                    })
                },
            )
            .optional()
            .ok()??;

        let now_ms = current_unix_ms();
        let now_inst = Instant::now();
        self.decode_verified_record(row, now_ms, now_inst)
            .map(Cow::Owned)
    }

    fn put(&mut self, r: Record) -> StoreResult<()> {
        if r.value.len() >= self.config.max_value_bytes {
            return Err(StoreError::ValueTooLarge);
        }

        let Some(expires_at_ms) =
            Self::resolve_expiry_ms(r.expires, self.config.default_ttl, self.config.max_ttl)
        else {
            // Registro já expirado na chegada: rejeita fail-closed e remove eventual valor antigo.
            self.rejected_expired_reads.fetch_add(1, Ordering::Relaxed);
            self.remove(&r.key);
            return Ok(());
        };

        let key_bytes = r.key.as_ref();
        let publisher_bytes = r.publisher.map(|p| p.to_bytes());
        let checksum = Self::compute_record_checksum(
            key_bytes,
            &r.value,
            publisher_bytes.as_deref(),
            expires_at_ms,
        );

        let conn = self.conn.lock().map_err(|_| StoreError::MaxRecords)?;
        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM kad_records WHERE key = ?1",
                params![key_bytes],
                |_| Ok(true),
            )
            .optional()
            .map_err(|_| StoreError::MaxRecords)?
            .unwrap_or(false);

        if !exists {
            let now_ms = current_unix_ms();
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM kad_records", [], |row| row.get(0))
                .map_err(|_| StoreError::MaxRecords)?;
            if count as usize >= self.config.max_records {
                let _ = conn.execute(
                    "DELETE FROM kad_records WHERE expires_at_ms <= ?1",
                    params![now_ms],
                );
                let active_count: i64 = conn
                    .query_row("SELECT COUNT(*) FROM kad_records", [], |row| row.get(0))
                    .map_err(|_| StoreError::MaxRecords)?;
                if active_count as usize >= self.config.max_records {
                    return Err(StoreError::MaxRecords);
                }
            }
        }

        conn.execute(
            "INSERT OR REPLACE INTO kad_records (key, value, publisher, expires_at_ms, checksum)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                key_bytes,
                &r.value,
                publisher_bytes.as_deref(),
                expires_at_ms,
                checksum.as_slice(),
            ],
        )
        .map_err(|_| StoreError::MaxRecords)?;

        Ok(())
    }

    fn remove(&mut self, k: &RecordKey) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "DELETE FROM kad_records WHERE key = ?1",
                params![k.as_ref()],
            );
        }
    }

    fn records(&self) -> Self::RecordsIter<'_> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new().into_iter();
        };
        let Ok(mut stmt) =
            conn.prepare("SELECT key, value, publisher, expires_at_ms, checksum FROM kad_records")
        else {
            return Vec::new().into_iter();
        };
        let now_ms = current_unix_ms();
        let now_inst = Instant::now();
        let rows = match stmt.query_map([], |r| {
            Ok(RawRecordRow {
                key: r.get(0)?,
                value: r.get(1)?,
                publisher_bytes: r.get(2)?,
                expires_at_ms: r.get(3)?,
                stored_checksum: r.get(4)?,
            })
        }) {
            Ok(iter) => iter,
            Err(_) => return Vec::new().into_iter(),
        };

        let mut valid_records = Vec::new();
        for row in rows.flatten() {
            if let Some(rec) = self.decode_verified_record(row, now_ms, now_inst) {
                valid_records.push(Cow::Owned(rec));
            }
        }
        valid_records.into_iter()
    }

    fn add_provider(&mut self, record: ProviderRecord) -> StoreResult<()> {
        let Some(expires_at_ms) = Self::resolve_expiry_ms(
            record.expires,
            self.config.default_provider_ttl,
            self.config.max_provider_ttl,
        ) else {
            self.rejected_expired_reads.fetch_add(1, Ordering::Relaxed);
            self.remove_provider(&record.key, &record.provider);
            return Ok(());
        };

        let key_bytes = record.key.as_ref();
        let provider_bytes = record.provider.to_bytes();
        let raw_addrs: Vec<Vec<u8>> = record.addresses.iter().map(|a| a.to_vec()).collect();
        let addresses_blob =
            serde_json::to_vec(&raw_addrs).map_err(|_| StoreError::ValueTooLarge)?;
        let checksum = Self::compute_provider_checksum(
            key_bytes,
            &provider_bytes,
            &addresses_blob,
            expires_at_ms,
        );

        let conn = self.conn.lock().map_err(|_| StoreError::MaxProvidedKeys)?;
        let exists_for_pair: bool = conn
            .query_row(
                "SELECT 1 FROM kad_providers WHERE key = ?1 AND provider = ?2",
                params![key_bytes, provider_bytes.as_slice()],
                |_| Ok(true),
            )
            .optional()
            .map_err(|_| StoreError::MaxProvidedKeys)?
            .unwrap_or(false);

        if !exists_for_pair {
            let now_ms = current_unix_ms();
            let _ = conn.execute(
                "DELETE FROM kad_providers WHERE expires_at_ms <= ?1",
                params![now_ms],
            );

            let key_providers: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM kad_providers WHERE key = ?1",
                    params![key_bytes],
                    |row| row.get(0),
                )
                .map_err(|_| StoreError::MaxProvidedKeys)?;
            if key_providers == 0 {
                let distinct_keys: i64 = conn
                    .query_row("SELECT COUNT(DISTINCT key) FROM kad_providers", [], |row| {
                        row.get(0)
                    })
                    .map_err(|_| StoreError::MaxProvidedKeys)?;
                if distinct_keys as usize >= self.config.max_provided_keys {
                    return Err(StoreError::MaxProvidedKeys);
                }
            } else if key_providers as usize >= self.config.max_providers_per_key {
                // Mitigação anti-Sybil padrão do libp2p-kad ao atingir max_providers_per_key.
                return Ok(());
            }
        }

        conn.execute(
            "INSERT OR REPLACE INTO kad_providers (key, provider, addresses, expires_at_ms, checksum)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                key_bytes,
                provider_bytes.as_slice(),
                addresses_blob.as_slice(),
                expires_at_ms,
                checksum.as_slice(),
            ],
        )
        .map_err(|_| StoreError::MaxProvidedKeys)?;

        Ok(())
    }

    fn providers(&self, key: &RecordKey) -> Vec<ProviderRecord> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT key, provider, addresses, expires_at_ms, checksum
             FROM kad_providers WHERE key = ?1",
        ) else {
            return Vec::new();
        };
        let now_ms = current_unix_ms();
        let now_inst = Instant::now();
        let rows = match stmt.query_map(params![key.as_ref()], |r| {
            Ok(RawProviderRow {
                key: r.get(0)?,
                provider_bytes: r.get(1)?,
                addresses_blob: r.get(2)?,
                expires_at_ms: r.get(3)?,
                stored_checksum: r.get(4)?,
            })
        }) {
            Ok(iter) => iter,
            Err(_) => return Vec::new(),
        };

        let mut providers = Vec::new();
        for row in rows.flatten() {
            if let Some(rec) = self.decode_verified_provider(row, now_ms, now_inst) {
                providers.push(rec);
            }
        }
        providers
    }

    fn provided(&self) -> Self::ProvidedIter<'_> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new().into_iter();
        };
        let local_bytes = self.local_peer_id.to_bytes();
        let Ok(mut stmt) = conn.prepare(
            "SELECT key, provider, addresses, expires_at_ms, checksum
             FROM kad_providers WHERE provider = ?1",
        ) else {
            return Vec::new().into_iter();
        };
        let now_ms = current_unix_ms();
        let now_inst = Instant::now();
        let rows = match stmt.query_map(params![local_bytes.as_slice()], |r| {
            Ok(RawProviderRow {
                key: r.get(0)?,
                provider_bytes: r.get(1)?,
                addresses_blob: r.get(2)?,
                expires_at_ms: r.get(3)?,
                stored_checksum: r.get(4)?,
            })
        }) {
            Ok(iter) => iter,
            Err(_) => return Vec::new().into_iter(),
        };

        let mut provided = Vec::new();
        for row in rows.flatten() {
            if let Some(rec) = self.decode_verified_provider(row, now_ms, now_inst) {
                provided.push(Cow::Owned(rec));
            }
        }
        provided.into_iter()
    }

    fn remove_provider(&mut self, k: &RecordKey, p: &PeerId) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "DELETE FROM kad_providers WHERE key = ?1 AND provider = ?2",
                params![k.as_ref(), p.to_bytes().as_slice()],
            );
        }
    }
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
