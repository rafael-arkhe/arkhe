//! O handler MCP — as quatro ferramentas registradas no roteador do `rmcp`.
//!
//! Este módulo é o único ponto do crate que conhece o protocolo. Cada método
//! `#[tool]` abaixo faz três coisas e nenhuma a mais: recebe os argumentos já
//! desserializados pelo `rmcp`, chama a função correspondente de [`crate::tools`]
//! e traduz o resultado na resposta MCP.
//!
//! # O que o `rmcp` gera daqui
//!
//! - **Os schemas.** O `#[tool]` deriva o JSON Schema de cada argumento de
//!   `Parameters<T>` a partir do `#[derive(JsonSchema)]` de `T` — os tipos de
//!   [`crate::tools`] —, então o schema que o agente vê e o tipo que o handler
//!   recebe são a mesma declaração. Não há um segundo schema escrito à mão para
//!   divergir.
//! - **O roteamento.** O `#[tool_router]` monta o `ToolRouter` a partir dos
//!   métodos, e o `#[tool_handler]` implementa `call_tool`/`list_tools`/
//!   `get_tool`/`get_info`. Um nome de ferramenta que não existe vira
//!   `method not found` do próprio SDK, sem passar por este código.
//!
//! # A tradução do resultado
//!
//! [`into_response`] é a fronteira descrita na documentação do [`crate`]: um relatório
//! (inclusive reprovado) vira resultado estruturado; uma entrada que não se
//! interpretou vira erro estruturado. As duas formas carregam o JSON em
//! `structured_content`, então o agente lê os mesmos campos nos dois casos.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use arkhe_l10n::{t_for, Locale};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::ToolCallContext;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::RequestContext;
use rmcp::{tool, tool_router, ErrorData as McpError, RoleServer, ServerHandler};
#[cfg(any(feature = "chain", feature = "solana", feature = "os"))]
use serde_json::{json, Value};

use crate::providers::{ChainProvenanceProvider, OsRuntimeProvider, SolanaPreflightProvider};
use crate::tools::{
    self, AttestationArgs, ConsistencyArgs, InclusionArgs, MlDsa65SignatureArgs, RekorSetArgs,
    Sha256Args, SignatureArgs, SuiteSignatureArgs, ToolOutcome,
};

/// Argumento genérico JSON encaminhado a provedores de domínio opcionais.
#[cfg(any(feature = "chain", feature = "solana", feature = "os"))]
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
pub struct DomainPayloadArgs {
    /// Carga útil estruturada encaminhada diretamente ao provedor de domínio.
    pub payload: Value,
}

/// Argumento para consulta de evidência no runtime OS por digest BLAKE3.
#[cfg(feature = "os")]
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
pub struct OsEvidenceArgs {
    /// Digest BLAKE3 em 64 caracteres hexadecimais.
    pub digest: String,
}

/// O servidor MCP unificado do Arkhe.
///
/// No perfil padrão (`core`), todas as ferramentas são funções puras delegadas a
/// [`arkhe_verify`] sem estado nem dependências externas de rede/banco.
/// Quando as features opcionais (`chain`, `solana`, `os`) estão habilitadas,
/// provedores de domínio podem ser injetados via builder sem acoplar este crate
/// a Postgres, cobrança ou SDKs específicos.
#[derive(Clone, Default)]
pub struct ArkheMcp {
    chain_provider: Option<Arc<dyn ChainProvenanceProvider>>,
    solana_provider: Option<Arc<dyn SolanaPreflightProvider>>,
    os_provider: Option<Arc<dyn OsRuntimeProvider>>,
}

impl fmt::Debug for ArkheMcp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArkheMcp")
            .field("chain_provider", &self.chain_provider.is_some())
            .field("solana_provider", &self.solana_provider.is_some())
            .field("os_provider", &self.os_provider.is_some())
            .finish()
    }
}

impl ArkheMcp {
    /// Um servidor com as ferramentas registradas e sem provedores externos acoplados.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registra o provedor de proveniência on-chain (`arkhe-chain`).
    pub fn with_chain_provider(mut self, provider: Arc<dyn ChainProvenanceProvider>) -> Self {
        self.chain_provider = Some(provider);
        self
    }

    /// Registra o provedor de preflight/ancoragem Solana (`arkhe-solana`).
    pub fn with_solana_provider(mut self, provider: Arc<dyn SolanaPreflightProvider>) -> Self {
        self.solana_provider = Some(provider);
        self
    }

    /// Registra o provedor de runtime OS (`arkhe-os`).
    pub fn with_os_provider(mut self, provider: Arc<dyn OsRuntimeProvider>) -> Self {
        self.os_provider = Some(provider);
        self
    }

    /// Constrói o roteador de ferramentas com descrições localizadas dinamicamente
    /// a partir do catálogo `arkhe-l10n` para o `locale` informado.
    pub fn localized_tool_router(locale: Locale) -> ToolRouter<Self> {
        #[allow(unused_mut)]
        let mut router = Self::tool_router();
        #[cfg(feature = "chain")]
        {
            router += Self::chain_tool_router();
        }
        #[cfg(feature = "solana")]
        {
            router += Self::solana_tool_router();
        }
        #[cfg(feature = "os")]
        {
            router += Self::os_tool_router();
        }
        let descriptions = [
            ("arkhe_verify_sha256", "mcp.tool.verify_sha256.description"),
            (
                "arkhe_verify_signature",
                "mcp.tool.verify_signature.description",
            ),
            (
                "arkhe_verify_inclusion",
                "mcp.tool.verify_inclusion.description",
            ),
            (
                "arkhe_verify_attestation",
                "mcp.tool.verify_attestation.description",
            ),
            (
                "arkhe_verify_consistency",
                "mcp.tool.verify_consistency.description",
            ),
            (
                "arkhe_verify_rekor_set",
                "mcp.tool.verify_rekor_set.description",
            ),
            (
                "arkhe_verify_ml_dsa_65",
                "mcp.tool.verify_ml_dsa_65.description",
            ),
            (
                "arkhe_verify_signature_for_suite",
                "mcp.tool.verify_signature_for_suite.description",
            ),
        ];
        for (tool_name, key) in descriptions {
            if let Some(route) = router.map.get_mut(tool_name) {
                route.attr.description = Some(Cow::Borrowed(t_for(locale, key)));
            }
        }
        router
    }

    /// Retorna os metadados do servidor MCP (`ServerConfig`) com instruções localizadas
    /// para o `locale` informado.
    pub fn server_info_for(locale: Locale) -> ServerConfig {
        let mut info = ServerConfig::default();
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info.server_info = Implementation::new("arkhe-mcp", env!("CARGO_PKG_VERSION"));
        info.instructions = Some(t_for(locale, "mcp.server.instructions").to_string());
        info
    }
}

#[tool_router]
impl ArkheMcp {
    /// Confere o digest SHA-256 de um payload.
    ///
    /// Delega a [`arkhe_verify::verify_sha256`]. Um digest declarado que não é
    /// hex não é rejeitado aqui: o core o reporta como veredito reprovado e
    /// devolve o digest calculado de qualquer forma.
    #[tool(
        description = "Verifica se SHA-256(payload) é igual ao resumo declarado. \
                       Executa a verificação central do Arkhe sem alterações e retorna seu relatório: \
                       ok, computed_hex, expected_hex e a causa quando divergirem. \
                       Um veredito negativo é um resultado, não um erro."
    )]
    fn arkhe_verify_sha256(&self, Parameters(args): Parameters<Sha256Args>) -> CallToolResult {
        into_response(tools::verify_sha256(args))
    }

    /// Confere uma assinatura Ed25519 e que a chave está no trust root.
    ///
    /// Delega a [`arkhe_verify::verify_signature`]. Os dois fatos são reportados
    /// em campos separados (`ok` e `trusted`): uma assinatura válida por uma
    /// chave não confiável é uma rejeição, e o relatório diz qual dos dois
    /// falhou.
    #[tool(
        description = "Verifica uma assinatura Ed25519 sobre uma mensagem e se a chave assinante está \
                       na raiz de confiança do Arkhe. Reporta `ok` e `trusted` separadamente: uma \
                       assinatura criptograficamente válida de uma chave não confiável é rejeitada, \
                       e o relatório informa qual dos dois falhou."
    )]
    fn arkhe_verify_signature(
        &self,
        Parameters(args): Parameters<SignatureArgs>,
    ) -> CallToolResult {
        into_response(tools::verify_signature(args))
    }

    /// Confere uma assinatura ML-DSA-65 (FIPS 204) e que a chave está no trust root.
    #[tool(
        description = "Verifica uma assinatura pós-quântica ML-DSA-65 (FIPS 204) sobre uma mensagem \
                       e se a chave signatária está na raiz de confiança do Arkhe, aceitando \
                       contexto FIPS 204 opcional em hex."
    )]
    fn arkhe_verify_ml_dsa_65(
        &self,
        Parameters(args): Parameters<MlDsa65SignatureArgs>,
    ) -> CallToolResult {
        into_response(tools::verify_ml_dsa_65(args))
    }

    /// Confere uma assinatura despachando pela suíte criptográfica declarada (`v1-classic` ou `v2-pqc`).
    #[tool(
        description = "Verifica uma assinatura despachando pela suíte criptográfica declarada \
                       (`v1-classic` Ed25519 ou `v2-pqc` ML-DSA-65) contra a raiz de confiança do Arkhe."
    )]
    fn arkhe_verify_signature_for_suite(
        &self,
        Parameters(args): Parameters<SuiteSignatureArgs>,
    ) -> CallToolResult {
        into_response(tools::verify_signature_for_suite(args))
    }

    /// Confere uma prova de inclusão Merkle RFC 6962 contra uma raiz conhecida.
    ///
    /// Delega a [`arkhe_verify::verify_inclusion`]. Não confere *prova de
    /// consistência* entre tamanhos de árvore: o core não tem esse verificador,
    /// e escrever um aqui seria duplicar lógica de verificação fora do core.
    #[tool(
        description = "Verifica uma prova de inclusão Merkle RFC 6962 para uma folha contra uma raiz \
                       de árvore conhecida. Retorna ok, leaf_index, tree_size, a raiz declarada e a causa \
                       quando a prova não a reconstrói."
    )]
    fn arkhe_verify_inclusion(
        &self,
        Parameters(args): Parameters<InclusionArgs>,
    ) -> CallToolResult {
        into_response(tools::verify_inclusion(args))
    }

    /// O pipeline completo de atestação — as quatro verificações compostas.
    ///
    /// Delega a [`arkhe_verify::verify_attestation`], que avalia os quatro
    /// estágios de forma independente e reporta cada um. É por aqui que o
    /// quórum de witnesses é verificado: a ferramenta recebe o documento com os
    /// witnesses e o `quorum_threshold`, e o pipeline chama o quórum do core.
    #[tool(
        description = "Executa o pipeline completo de atestação do Arkhe sobre um documento de atestação: \
                       SHA-256 do payload, assinatura Ed25519 do assinante contra a raiz de confiança, \
                       inclusão Merkle RFC 6962 e quórum de testemunhas. Os quatro estágios são avaliados \
                       de forma independente e reportados separadamente, de modo que uma atestação que \
                       falhe apenas no quórum retorna quorum=false e os outros três como true."
    )]
    fn arkhe_verify_attestation(
        &self,
        Parameters(args): Parameters<AttestationArgs>,
    ) -> CallToolResult {
        into_response(tools::verify_attestation(args))
    }

    /// Confere uma prova de consistência Merkle RFC 6962 entre duas raízes.
    #[tool(
        description = "Verifica uma prova de consistência Merkle RFC 6962 entre dois tamanhos e raízes \
                       de árvore usando a verificação central do Arkhe."
    )]
    fn arkhe_verify_consistency(
        &self,
        Parameters(args): Parameters<ConsistencyArgs>,
    ) -> CallToolResult {
        into_response(tools::verify_consistency(args))
    }

    /// Confere um Rekor `signedEntryTimestamp` (SET) contra um trust root.
    #[tool(
        description = "Verifica um signedEntryTimestamp (SET) do Rekor sobre metadados canônicos de entrada \
                       de log contra a raiz de confiança do Arkhe (suporta v1-classic Ed25519 e v2-pqc ML-DSA-65)."
    )]
    fn arkhe_verify_rekor_set(&self, Parameters(args): Parameters<RekorSetArgs>) -> CallToolResult {
        into_response(tools::verify_rekor_set(args))
    }
}

#[cfg(feature = "chain")]
#[tool_router(router = chain_tool_router)]
impl ArkheMcp {
    /// Verifica um recibo de proveniência via `ChainProvenanceProvider`.
    #[tool(
        description = "Verifica um recibo de proveniência on-chain delegando ao ChainProvenanceProvider configurado."
    )]
    async fn verify_receipt(
        &self,
        Parameters(args): Parameters<DomainPayloadArgs>,
    ) -> CallToolResult {
        match &self.chain_provider {
            Some(provider) => provider_result(provider.verify_receipt(args.payload).await),
            None => provider_unconfigured("chain", "verify_receipt"),
        }
    }

    /// Verifica inclusão `AKG-MMR-v2` via `ChainProvenanceProvider`.
    #[tool(
        description = "Verifica uma prova de inclusão AKG-MMR-v2 delegando ao ChainProvenanceProvider configurado."
    )]
    async fn verify_mmr(&self, Parameters(args): Parameters<DomainPayloadArgs>) -> CallToolResult {
        match &self.chain_provider {
            Some(provider) => provider_result(provider.verify_mmr(args.payload).await),
            None => provider_unconfigured("chain", "verify_mmr"),
        }
    }

    /// Verifica declaração C2PA offline via `ChainProvenanceProvider`.
    #[tool(
        description = "Verifica uma assinatura de declaração C2PA delegando ao ChainProvenanceProvider configurado."
    )]
    async fn verify_c2pa_claim_signature(
        &self,
        Parameters(args): Parameters<DomainPayloadArgs>,
    ) -> CallToolResult {
        match &self.chain_provider {
            Some(provider) => {
                provider_result(provider.verify_c2pa_claim_signature(args.payload).await)
            }
            None => provider_unconfigured("chain", "verify_c2pa_claim_signature"),
        }
    }

    /// Verifica digest/canonicalização de artefato via `ChainProvenanceProvider`.
    #[tool(
        description = "Calcula digest BLAKE3 ou canonicaliza metadados de artefato delegando ao ChainProvenanceProvider configurado."
    )]
    async fn verify_artifact(
        &self,
        Parameters(args): Parameters<DomainPayloadArgs>,
    ) -> CallToolResult {
        match &self.chain_provider {
            Some(provider) => provider_result(provider.verify_artifact(args.payload).await),
            None => provider_unconfigured("chain", "verify_artifact"),
        }
    }
}

#[cfg(feature = "solana")]
#[tool_router(router = solana_tool_router)]
impl ArkheMcp {
    /// Verifica proveniência Solana via `SolanaPreflightProvider`.
    #[tool(
        description = "Verifica proveniência de artefato Solana delegando ao SolanaPreflightProvider configurado."
    )]
    async fn verify_provenance(
        &self,
        Parameters(args): Parameters<DomainPayloadArgs>,
    ) -> CallToolResult {
        match &self.solana_provider {
            Some(provider) => provider_result(provider.verify_provenance(args.payload).await),
            None => provider_unconfigured("solana", "verify_provenance"),
        }
    }

    /// Verifica transação de ancoragem Solana via `SolanaPreflightProvider`.
    #[tool(
        description = "Verifica uma transação de ancoragem Solana delegando ao SolanaPreflightProvider configurado."
    )]
    async fn verify_anchor_transaction(
        &self,
        Parameters(args): Parameters<DomainPayloadArgs>,
    ) -> CallToolResult {
        match &self.solana_provider {
            Some(provider) => {
                provider_result(provider.verify_anchor_transaction(args.payload).await)
            }
            None => provider_unconfigured("solana", "verify_anchor_transaction"),
        }
    }

    /// Consulta status de royalties Solana via `SolanaPreflightProvider`.
    #[tool(
        description = "Consulta o status de royalties e reconciliação Solana delegando ao SolanaPreflightProvider configurado."
    )]
    async fn get_royalty_status(
        &self,
        Parameters(args): Parameters<DomainPayloadArgs>,
    ) -> CallToolResult {
        match &self.solana_provider {
            Some(provider) => provider_result(provider.get_royalty_status(args.payload).await),
            None => provider_unconfigured("solana", "get_royalty_status"),
        }
    }

    /// Consulta evidência de runtime Solana via `SolanaPreflightProvider`.
    #[tool(
        description = "Consulta evidência de runtime por digest delegando ao SolanaPreflightProvider configurado."
    )]
    async fn get_runtime_evidence(
        &self,
        Parameters(args): Parameters<DomainPayloadArgs>,
    ) -> CallToolResult {
        match &self.solana_provider {
            Some(provider) => provider_result(provider.get_runtime_evidence(args.payload).await),
            None => provider_unconfigured("solana", "get_runtime_evidence"),
        }
    }
}

#[cfg(feature = "os")]
#[tool_router(router = os_tool_router)]
impl ArkheMcp {
    /// Consulta status de runtime do sistema operacional via `OsRuntimeProvider`.
    #[tool(
        description = "Consulta o estado de saúde do runtime do sistema operacional delegando ao OsRuntimeProvider configurado."
    )]
    async fn arkhe_os_status(&self) -> CallToolResult {
        match &self.os_provider {
            Some(provider) => provider_result(provider.status().await),
            None => provider_unconfigured("os", "arkhe_os_status"),
        }
    }

    /// Submete trabalho governado ao runtime OS via `OsRuntimeProvider`.
    #[tool(
        description = "Submete trabalho governado ao runtime OS delegando ao OsRuntimeProvider configurado."
    )]
    async fn arkhe_os_submit_work(
        &self,
        Parameters(args): Parameters<DomainPayloadArgs>,
    ) -> CallToolResult {
        match &self.os_provider {
            Some(provider) => provider_result(provider.submit_work(args.payload).await),
            None => provider_unconfigured("os", "arkhe_os_submit_work"),
        }
    }

    /// Consulta evidência no runtime OS por digest BLAKE3 via `OsRuntimeProvider`.
    #[tool(
        description = "Consulta evidência no runtime OS por digest BLAKE3 delegando ao OsRuntimeProvider configurado."
    )]
    async fn arkhe_os_get_evidence(
        &self,
        Parameters(args): Parameters<OsEvidenceArgs>,
    ) -> CallToolResult {
        match &self.os_provider {
            Some(provider) => provider_result(provider.get_evidence(&args.digest).await),
            None => provider_unconfigured("os", "arkhe_os_get_evidence"),
        }
    }
}

#[cfg(any(feature = "chain", feature = "solana", feature = "os"))]
fn provider_result(res: Result<Value, String>) -> CallToolResult {
    match res {
        Ok(value) => CallToolResult::structured(value),
        Err(err) => CallToolResult::structured_error(json!({
            "ok": false,
            "stage": "provider",
            "error": err,
        })),
    }
}

#[cfg(any(feature = "chain", feature = "solana", feature = "os"))]
fn provider_unconfigured(domain: &str, tool_name: &str) -> CallToolResult {
    CallToolResult::structured_error(json!({
        "ok": false,
        "stage": "provider",
        "domain": domain,
        "tool": tool_name,
        "error": format!("FAIL_CLOSED: provedor de domínio `{domain}` não configurado para `{tool_name}`"),
    }))
}

/// Constrói o roteador Axum Streamable HTTP do `arkhe-mcp` protegido por autenticação
/// JWT/Bearer fail-closed em `/mcp` e sonda de saúde em `/healthz`.
#[cfg(feature = "http")]
pub fn http_router(server: ArkheMcp, auth: crate::auth::HttpAuthConfig) -> axum::Router {
    use axum::{middleware, routing::get, Router};
    use rmcp::transport::streamable_http_server::{
        session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
    };
    use tokio_util::sync::CancellationToken;

    let service_server = server.clone();
    let mut http_config = StreamableHttpServerConfig::default();
    http_config.cancellation_token = CancellationToken::new();
    let mcp_service = StreamableHttpService::new(
        move || Ok(service_server.clone()),
        LocalSessionManager::default().into(),
        http_config,
    );

    let protected =
        Router::new()
            .nest_service("/mcp", mcp_service)
            .layer(middleware::from_fn_with_state(
                Arc::new(auth),
                crate::auth::auth_middleware,
            ));

    Router::new()
        .route(
            "/healthz",
            get(|| async { axum::Json(serde_json::json!({ "ok": true, "service": "arkhe-mcp" })) }),
        )
        .merge(protected)
}

impl ServerHandler for ArkheMcp {
    fn get_info(&self) -> ServerConfig {
        Self::server_info_for(Locale::from_env())
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let router = Self::localized_tool_router(Locale::from_env());
        Ok(ListToolsResult {
            tools: router.list_all(),
            ..Default::default()
        })
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        let router = Self::localized_tool_router(Locale::from_env());
        router.get(name).cloned()
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let router = Self::localized_tool_router(Locale::from_env());
        router
            .call(ToolCallContext::new(self, request, context))
            .await
    }
}

/// Traduz o resultado de uma ferramenta na resposta MCP.
///
/// A distinção é a documentada em [`crate`], e o `rmcp` a torna explícita:
/// `CallToolResult::structured` é um resultado que o chamador lê,
/// `CallToolResult::structured_error` é uma falha que o chamador vê. Nenhum dos
/// dois é `Err(McpError)` — um erro de protocolo não chega à interface do
/// usuário, e uma verificação que reprovou (ou uma entrada que não se
/// interpretou) precisa chegar.
fn into_response(outcome: ToolOutcome) -> CallToolResult {
    match outcome {
        ToolOutcome::Report(value) => CallToolResult::structured(value),
        ToolOutcome::Invalid(value) => CallToolResult::structured_error(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use rmcp::handler::server::router::tool::ToolRouter;
    use serde_json::Value;

    /// Os nomes que o servidor publica — a lista inteira, e nada além dela.
    const TOOLS: [&str; 8] = [
        "arkhe_verify_attestation",
        "arkhe_verify_consistency",
        "arkhe_verify_inclusion",
        "arkhe_verify_ml_dsa_65",
        "arkhe_verify_rekor_set",
        "arkhe_verify_sha256",
        "arkhe_verify_signature",
        "arkhe_verify_signature_for_suite",
    ];

    fn router() -> ToolRouter<ArkheMcp> {
        ArkheMcp::tool_router()
    }

    #[test]
    fn the_router_registers_exactly_the_documented_tools() {
        let mut names: Vec<String> = router()
            .list_all()
            .iter()
            .map(|tool| tool.name.to_string())
            .collect();
        names.sort();

        #[cfg(not(any(feature = "chain", feature = "solana", feature = "os")))]
        assert_eq!(
            names, TOOLS,
            "o roteador padrão tem de publicar exatamente as ferramentas core"
        );

        #[cfg(any(feature = "chain", feature = "solana", feature = "os"))]
        for core_tool in TOOLS {
            assert!(
                names.iter().any(|n| n == core_tool),
                "ferramenta core `{core_tool}` deve permanecer registrada com provedores opcionais"
            );
        }
    }

    #[test]
    fn every_tool_documents_itself_and_declares_its_arguments() {
        let router = router();

        for name in TOOLS {
            let tool = router
                .get(name)
                .unwrap_or_else(|| panic!("`{name}` não está no roteador"));

            let description = tool.description.as_deref().unwrap_or_default();
            assert!(
                !description.is_empty(),
                "`{name}` sem descrição: o agente não tem como saber o que ela faz"
            );

            // O schema é derivado de `Parameters<T>`, então cada campo do tipo de
            // argumentos tem de aparecer aqui. A lista é a declarada no corpo da
            // ferramenta, não o que o `rmcp` por acaso gerou.
            let expected: &[&str] = match name {
                "arkhe_verify_sha256" => &["payload_b64", "expected_hex"],
                "arkhe_verify_signature" => &[
                    "message_b64",
                    "signature_hex",
                    "public_key_hex",
                    "trust_root",
                    "suite",
                ],
                "arkhe_verify_ml_dsa_65" => &[
                    "message_b64",
                    "signature_hex",
                    "public_key_hex",
                    "trust_root",
                    "fips204_context_hex",
                ],
                "arkhe_verify_signature_for_suite" => &[
                    "suite",
                    "message_b64",
                    "signature_hex",
                    "public_key_hex",
                    "trust_root",
                ],
                "arkhe_verify_inclusion" => &[
                    "leaf_b64",
                    "leaf_index",
                    "tree_size",
                    "proof_hex",
                    "root_hex",
                ],
                "arkhe_verify_attestation" => &["attestation_json", "trust_root"],
                "arkhe_verify_consistency" => &[
                    "first_size",
                    "second_size",
                    "first_root_hex",
                    "second_root_hex",
                    "proof_hex",
                ],
                "arkhe_verify_rekor_set" => &[
                    "body",
                    "integrated_time",
                    "log_id",
                    "log_index",
                    "signed_entry_timestamp_b64",
                    "log_public_key_hex",
                    "suite",
                    "trust_root",
                ],
                other => panic!("ferramenta sem schema declarado no teste: {other}"),
            };

            let properties = tool
                .input_schema
                .get("properties")
                .and_then(Value::as_object)
                .expect("o schema gerado tem `properties`");

            for field in expected {
                assert!(
                    properties.contains_key(*field),
                    "`{name}` não declara o argumento `{field}`"
                );
            }
            assert_eq!(
                properties.len(),
                expected.len(),
                "`{name}` declara argumentos além dos documentados"
            );
        }
    }

    #[test]
    fn the_handler_advertises_the_tools_capability() {
        let info = ArkheMcp::new().get_info();

        assert!(
            info.capabilities.tools.is_some(),
            "sem a capability de tools o cliente não chama nenhuma ferramenta"
        );
        assert_eq!(info.server_info.name, "arkhe-mcp");
        assert!(
            info.instructions.is_some(),
            "as instruções viajam no handshake e dizem como ler os dois tipos de resposta"
        );
    }

    #[cfg(all(feature = "chain", feature = "solana", feature = "os"))]
    #[tokio::test]
    async fn domain_tools_fail_closed_without_provider_and_delegate_when_configured() {
        use async_trait::async_trait;

        struct StubChain;
        #[async_trait]
        impl ChainProvenanceProvider for StubChain {
            async fn verify_receipt(&self, request: Value) -> Result<Value, String> {
                Ok(json!({ "ok": true, "provider": "chain", "echo": request }))
            }
            async fn verify_mmr(&self, request: Value) -> Result<Value, String> {
                Ok(json!({ "ok": true, "tool": "verify_mmr", "echo": request }))
            }
            async fn verify_c2pa_claim_signature(&self, request: Value) -> Result<Value, String> {
                Ok(json!({ "ok": true, "tool": "verify_c2pa_claim_signature", "echo": request }))
            }
            async fn verify_artifact(&self, request: Value) -> Result<Value, String> {
                Ok(json!({ "ok": true, "tool": "verify_artifact", "echo": request }))
            }
        }

        let unconfigured = ArkheMcp::new();
        let err = unconfigured
            .verify_receipt(Parameters(DomainPayloadArgs { payload: json!({}) }))
            .await;
        assert_eq!(err.is_error, Some(true));

        let configured = ArkheMcp::new().with_chain_provider(Arc::new(StubChain));
        let ok = configured
            .verify_receipt(Parameters(DomainPayloadArgs {
                payload: json!({ "id": "rcpt-1" }),
            }))
            .await;
        assert_ne!(ok.is_error, Some(true));
        assert_eq!(
            ok.structured_content
                .as_ref()
                .and_then(|v| v.get("provider"))
                .and_then(Value::as_str),
            Some("chain")
        );
    }

    #[test]
    fn tool_descriptions_and_instructions_localize_for_pt_br_and_en_us() {
        let pt_info = ArkheMcp::server_info_for(Locale::PtBr);
        let en_info = ArkheMcp::server_info_for(Locale::EnUs);
        assert!(pt_info
            .instructions
            .as_deref()
            .unwrap_or_default()
            .contains("Servidor de verificação do Arkhe"));
        assert!(en_info
            .instructions
            .as_deref()
            .unwrap_or_default()
            .contains("Arkhe verification server"));

        let pt_router = ArkheMcp::localized_tool_router(Locale::PtBr);
        let en_router = ArkheMcp::localized_tool_router(Locale::EnUs);
        for name in TOOLS {
            let pt_desc = pt_router
                .get(name)
                .and_then(|t| t.description.as_deref())
                .unwrap_or_default();
            let en_desc = en_router
                .get(name)
                .and_then(|t| t.description.as_deref())
                .unwrap_or_default();
            assert!(!pt_desc.is_empty());
            assert!(!en_desc.is_empty());
            assert_ne!(
                pt_desc, en_desc,
                "expected distinct pt-BR and en-US descriptions for {name}"
            );
        }
    }
}
