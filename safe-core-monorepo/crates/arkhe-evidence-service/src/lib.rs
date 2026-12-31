//! Serviço evidencial remoto em enclave TEE/HSM (`arkhe-evidence-service`).
//!
//! Este crate é implantado em processo/enclave isolado e **nunca** deve ser
//! adicionado como dependência de crates operacionais (`arkhe-agi`,
//! `arkhe-web3-security`, `arkhe-wormgraph`, `arkhe-geometric-verifier`).

#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(all(feature = "local-dev-simulator", not(debug_assertions), not(test)))]
compile_error!("a feature `local-dev-simulator` nunca pode ser habilitada em builds de produção");

pub mod chain;
pub mod enclave;
pub mod grpc_server;
pub mod keys;
pub mod kms;
pub mod service;
pub mod witness;
pub mod witness_node;
pub mod witness_socket;

pub use arkhe_evidence_client::GrpcTransportConfig;
pub use chain::EvidenceChain;
#[cfg(any(test, feature = "local-dev-simulator"))]
pub use enclave::SealedEnclaveSigner;
pub use enclave::{
    EnclaveSigner, HardwareSealingKeyProvider, LinuxTdxQuoteProvider, MonotonicEnclaveClock,
    SealedKeyBlob, TdxEnclaveSigner, TdxHardwareSealingKeyProvider, TdxQuoteProvider,
    MAX_SEALED_KEY_BLOB_BYTES,
};
pub use grpc_server::{
    spawn_spiffe_tls_incoming_with_limits, SpiffeConnectInfo, SpiffeTlsStream, TlsIncomingLimits,
    DEFAULT_MAX_CONCURRENT_TLS_HANDSHAKES, DEFAULT_SERVER_TLS_HANDSHAKE_TIMEOUT,
};
pub use keys::{
    decode_strict_json, load_auth_token_file, load_ed25519_signing_key_file,
    load_ml_dsa_65_signing_key_file, load_secret_bytes_strict, read_file_bounded,
    read_file_to_string_bounded, sync_parent_dir, MAX_CONFIG_JSON_BYTES, MAX_PEM_CERT_BUNDLE_BYTES,
    MAX_SECRET_FILE_BYTES,
};
pub use kms::{
    KmsEnclaveSigner, KmsSessionConfig, KmsSignRequest, KmsSignResponse, KmsSignerConfig,
    DEFAULT_KMS_CONNECT_TIMEOUT, DEFAULT_KMS_IDLE_TIMEOUT, DEFAULT_KMS_MAX_CONNECTION_AGE,
    DEFAULT_KMS_RPC_TIMEOUT, MAX_KMS_RESPONSE_LINE_BYTES,
};
pub use service::{
    spawn_mtls_service, spawn_mtls_service_with_config, MtlsServerConfig, MtlsServerHandle,
    PersistWorkerConfig, TeeEvidentialService, DEFAULT_MAX_BATCH_SIZE,
    DEFAULT_PERSIST_QUEUE_CAPACITY, MAX_WAL_FILE_BYTES,
};
#[cfg(any(test, feature = "local-dev-simulator"))]
pub use witness::InMemoryWitness;
pub use witness::{
    RemoteMtlsWitness, RemoteMtlsWitnessConfig, RemoteWitness, WitnessQuorumAnchor,
    WitnessRpcRequest, WitnessRpcResponse, DEFAULT_WITNESS_CONNECT_TIMEOUT,
    DEFAULT_WITNESS_RPC_TIMEOUT,
};
pub use witness_node::{
    load_ed25519_signing_key_from_path, spawn_witness_mtls_server,
    spawn_witness_mtls_server_with_config, WitnessDiskState, WitnessNodeServerHandle,
    WitnessNodeService, MAX_WITNESS_KEY_FILE_BYTES,
};
pub use witness_socket::{
    current_process_uid, load_witness_state, spawn_witness_unix_server,
    spawn_witness_unix_server_with_limits, RemoteSocketWitness, WitnessPersistedState,
    WitnessServerConfig, WitnessServerHandle, WitnessServerLimits, DEFAULT_WITNESS_IO_TIMEOUT,
    DEFAULT_WITNESS_MAX_CONCURRENT_CONNECTIONS, DEFAULT_WITNESS_READ_TIMEOUT,
    MAX_WITNESS_RPC_LINE_BYTES, MAX_WITNESS_STATE_BYTES,
};
