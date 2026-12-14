//! Orquestrador fino do pipeline de release WASM verificado.
//!
//! Todos os crates de política, despacho de host e cognição (`arkhe-auth-md`,
//! `arkhe-policy-verify-wasm`, `arkhe-host-dispatch`, `arkhe-cognition-sdk` e
//! `arkhe-agent`) são consumidos diretamente de `rafael-arkhe/arkhe-chain`
//! fixados por SHA de commit.

pub use arkhe_auth_md;
pub use arkhe_cognition_sdk;
pub use arkhe_policy_verify_wasm;

#[cfg(not(target_arch = "wasm32"))]
pub use arkhe_agent;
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
