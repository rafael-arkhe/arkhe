//! Traits públicos de provedor de domínio para o servidor `arkhe-mcp` unificado.
//!
//! Mantém o servidor `arkhe-mcp` completamente desacoplado de dependências de banco
//! de dados (Postgres/SQLx), cobrança Stripe ou SDKs específicos de blockchain no
//! perfil padrão de compilação. Cada repositório consumidor implementa apenas o
//! trait do seu domínio e o registra em [`crate::ArkheMcp`].

use async_trait::async_trait;
use serde_json::Value;

/// Provedor de proveniência e verificação on-chain (`arkhe-chain`).
#[async_trait]
pub trait ChainProvenanceProvider: Send + Sync {
    /// Verifica um recibo de proveniência (`verify_receipt`).
    async fn verify_receipt(&self, request: Value) -> Result<Value, String>;

    /// Verifica inclusão `AKG-MMR-v2` contra uma raiz esperada (`verify_mmr`).
    async fn verify_mmr(&self, request: Value) -> Result<Value, String>;

    /// Verifica assinatura de declaração C2PA offline (`verify_c2pa_claim_signature`).
    async fn verify_c2pa_claim_signature(&self, request: Value) -> Result<Value, String>;

    /// Calcula digest BLAKE3 ou canonicaliza metadados de artefato (`verify_artifact`).
    async fn verify_artifact(&self, request: Value) -> Result<Value, String>;
}

/// Provedor de preflight, ancoragem e royalties Solana (`arkhe-solana`).
#[async_trait]
pub trait SolanaPreflightProvider: Send + Sync {
    /// Verifica proveniência pré-voo para artefatos Solana (`verify_provenance`).
    async fn verify_provenance(&self, request: Value) -> Result<Value, String>;

    /// Verifica transação de ancoragem Solana (`verify_anchor_transaction`).
    async fn verify_anchor_transaction(&self, request: Value) -> Result<Value, String>;

    /// Consulta status de royalties e reconciliação (`get_royalty_status`).
    async fn get_royalty_status(&self, request: Value) -> Result<Value, String>;

    /// Consulta evidência de runtime associada ao digest (`get_runtime_evidence`).
    async fn get_runtime_evidence(&self, request: Value) -> Result<Value, String>;
}

/// Provedor de operações de runtime do sistema operacional (`arkhe-os`).
#[async_trait]
pub trait OsRuntimeProvider: Send + Sync {
    /// Consulta saúde e estado do runtime OS (`arkhe_os_status`).
    async fn status(&self) -> Result<Value, String>;

    /// Submete trabalho governado ao runtime OS (`arkhe_os_submit_work`).
    async fn submit_work(&self, payload: Value) -> Result<Value, String>;

    /// Consulta evidência por digest BLAKE3 no runtime OS (`arkhe_os_get_evidence`).
    async fn get_evidence(&self, digest: &str) -> Result<Value, String>;
}
