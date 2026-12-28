//! Avaliação fail-closed de requisições de política JSON no verificador WASM canônico.
//!
//! Migrado de `arkhe-chain/verification/crates/arkhe-policy-verify-wasm` sob a feature opcional
//! `policy`, operando sempre em modo fail-closed sem lançar exceções JavaScript.

use serde::{Deserialize, Serialize};

/// Limite máximo de bytes de uma requisição de política (1 MiB).
pub const MAX_POLICY_REQUEST_BYTES: usize = 1_048_576;

/// Limite máximo de bytes de um contexto confiável de política (64 KiB).
pub const MAX_POLICY_CONTEXT_BYTES: usize = 65_536;

/// Requisição estruturada de ação submetida para verificação de política.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRequest {
    /// Ação solicitada (ex.: `"read"`, `"write"`, `"transfer"`).
    pub action: String,
    /// Recurso alvo.
    pub resource: String,
    /// Valor ou orçamento associado à ação (opcional, padrão `0`).
    #[serde(default)]
    pub amount: u64,
}

/// Contexto confiável fornecido pelo host para avaliação de política.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedPolicyContext {
    /// Lista de ações permitidas pelo host.
    pub allowed_actions: Vec<String>,
    /// Prefixos de recursos autorizados.
    pub allowed_resource_prefixes: Vec<String>,
    /// Limite máximo de valor permitido por operação.
    pub max_amount: u64,
    /// Se `true`, o kill-switch está acionado e toda ação deve ser bloqueada.
    #[serde(default)]
    pub kill_switch_engaged: bool,
}

/// Avalia uma requisição de política contra o contexto confiável do host.
///
/// Retorna `1` se autorizada, `0` se negada pela política e `-1` se a entrada for malformada
/// ou exceder os limites de tamanho.
pub fn evaluate_policy_bytes(request_bytes: &[u8], context_bytes: &[u8]) -> i32 {
    if request_bytes.len() > MAX_POLICY_REQUEST_BYTES
        || context_bytes.len() > MAX_POLICY_CONTEXT_BYTES
    {
        return -1;
    }
    let Ok(request) = serde_json::from_slice::<PolicyRequest>(request_bytes) else {
        return -1;
    };
    let Ok(context) = serde_json::from_slice::<TrustedPolicyContext>(context_bytes) else {
        return -1;
    };
    if context.kill_switch_engaged {
        return 0;
    }
    if request.action.is_empty() || request.resource.is_empty() {
        return 0;
    }
    if !context.allowed_actions.iter().any(|a| a == &request.action) {
        return 0;
    }
    if !context
        .allowed_resource_prefixes
        .iter()
        .any(|prefix| request.resource.starts_with(prefix))
    {
        return 0;
    }
    if request.amount > context.max_amount {
        return 0;
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_policy_fail_closed() {
        let req = r#"{"action":"transfer","resource":"vault/royalty/1","amount":500}"#;
        let ctx = r#"{"allowed_actions":["transfer"],"allowed_resource_prefixes":["vault/royalty/"],"max_amount":1000,"kill_switch_engaged":false}"#;
        assert_eq!(evaluate_policy_bytes(req.as_bytes(), ctx.as_bytes()), 1);

        let over_budget = r#"{"action":"transfer","resource":"vault/royalty/1","amount":1500}"#;
        assert_eq!(
            evaluate_policy_bytes(over_budget.as_bytes(), ctx.as_bytes()),
            0
        );

        let killed = r#"{"allowed_actions":["transfer"],"allowed_resource_prefixes":["vault/royalty/"],"max_amount":1000,"kill_switch_engaged":true}"#;
        assert_eq!(evaluate_policy_bytes(req.as_bytes(), killed.as_bytes()), 0);

        assert_eq!(evaluate_policy_bytes(b"not-json", ctx.as_bytes()), -1);
    }

    #[test]
    fn rejects_unknown_fields_in_policy_request_and_context() {
        let valid_req = r#"{"action":"transfer","resource":"vault/royalty/1","amount":500}"#;
        let valid_ctx = r#"{"allowed_actions":["transfer"],"allowed_resource_prefixes":["vault/royalty/"],"max_amount":1000,"kill_switch_engaged":false}"#;
        assert_eq!(
            evaluate_policy_bytes(valid_req.as_bytes(), valid_ctx.as_bytes()),
            1
        );

        // Chave desconhecida em `PolicyRequest` deve ser rejeitada com -1 (fail-closed).
        let req_with_unknown = r#"{"action":"transfer","resource":"vault/royalty/1","amount":500,"unexpected_field":1}"#;
        assert!(serde_json::from_str::<PolicyRequest>(req_with_unknown).is_err());
        assert_eq!(
            evaluate_policy_bytes(req_with_unknown.as_bytes(), valid_ctx.as_bytes()),
            -1
        );

        // Chave desconhecida em `TrustedPolicyContext` (ex.: typo `kill_switch` em vez de
        // `kill_switch_engaged`) deve ser rejeitada com -1 em vez de liberar a ação silenciosamente.
        let ctx_with_kill_switch_typo = r#"{"allowed_actions":["transfer"],"allowed_resource_prefixes":["vault/royalty/"],"max_amount":1000,"kill_switch":true}"#;
        assert!(serde_json::from_str::<TrustedPolicyContext>(ctx_with_kill_switch_typo).is_err());
        assert_eq!(
            evaluate_policy_bytes(valid_req.as_bytes(), ctx_with_kill_switch_typo.as_bytes()),
            -1
        );

        let ctx_with_unexpected = r#"{"allowed_actions":["transfer"],"allowed_resource_prefixes":["vault/royalty/"],"max_amount":1000,"kill_switch_engaged":false,"unexpected_field":1}"#;
        assert!(serde_json::from_str::<TrustedPolicyContext>(ctx_with_unexpected).is_err());
        assert_eq!(
            evaluate_policy_bytes(valid_req.as_bytes(), ctx_with_unexpected.as_bytes()),
            -1
        );
    }
}
