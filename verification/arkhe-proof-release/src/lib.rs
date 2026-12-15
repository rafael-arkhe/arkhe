//! Pacote fino de lançamento de provas de verificação do Arkhe.
//!
//! Todos os crates compartilhados (`arkhe-policy-verify-wasm`, `arkhe-auth-md`,
//! `arkhe-agent`, `arkhe-cognition-sdk`, `arkhe-host-dispatch`) são consumidos
//! diretamente do repositório canônico `rafael-arkhe/arkhe-chain` fixados por SHA.

pub use arkhe_policy_verify_wasm;

#[cfg(not(target_arch = "wasm32"))]
pub use arkhe_agent;
#[cfg(not(target_arch = "wasm32"))]
pub use arkhe_auth_md;
#[cfg(not(target_arch = "wasm32"))]
pub use arkhe_cognition_sdk;
#[cfg(not(target_arch = "wasm32"))]
pub use arkhe_host_dispatch;

#[cfg(test)]
mod tests {
    #[test]
    fn canonical_policy_verifier_rejects_empty_inputs() {
        let code = arkhe_policy_verify_wasm::verify_policy_request("", "");
        assert_eq!(code, -1);
    }
}
