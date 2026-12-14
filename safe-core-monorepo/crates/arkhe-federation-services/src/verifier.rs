//! Servidor gRPC isolado de verificação formal sobre `arkhe-agi-lean-bridge`.
//!
//! Valida identidade mTLS, versão do protocolo, digests canônicos BLAKE3 e assinaturas
//! Ed25519 de `WorkIntent` e `CognitiveProposal`, avalia o estado AGI no núcleo
//! `arkhe-agi-lean-bridge` e emite um `FormalVerdict` contendo `AgiVerdictCode` assinado.

use arkhe_agi_lean_bridge::{
    AgiKernelValidator, AgiStateMetrics, AgiVerdictCode as BridgeVerdictCode, FIXED_POINT_SCALE,
    MAX_SAFE_FIXED,
};
use arkhe_federation_proto::{
    ensure_protocol_version, sign_verdict, validate_request_peer_identity, verify_proposal,
    verify_work_intent, AgiVerdictCode as ProtoVerdictCode, FormalVerdict,
    FormalVerificationService, VerifyProposalRequest, VerifyProposalResponse, PROTOCOL_VERSION,
};
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::sync::Arc;
use std::time::Instant;
use tonic::{Request, Response, Status};
use uuid::Uuid;

/// Limiares constitucionais sincronizados com `lean-llm-agi` (`agi_params.json`, escala `1e6`).
const MIN_SAFETY_E6: u64 = 800_000;
const MIN_UTILITY_E6: u64 = 700_000;
const MAX_CAPABILITY_E6: u64 = 1_000_000;

/// Backend de verificação formal usado por [`FormalVerificationGrpcService`].
pub enum LeanVerifierBackend {
    /// Biblioteca nativa compilada em Lean 4 carregada via `arkhe-agi-lean-bridge::AgiKernelValidator`.
    NativeFfi(Arc<AgiKernelValidator>),
    /// Avaliador determinístico dos mesmos invariantes constitucionais em ponto fixo (`1e6`)
    /// quando a biblioteca compartilhada Lean 4 não está presente no container de CI/dev.
    ConstitutionalFixedPoint,
}

impl LeanVerifierBackend {
    /// Tenta carregar a biblioteca Lean 4 FFI. Se `require_ffi` for `true`, falha fechado
    /// caso a biblioteca não exista.
    pub fn from_env(require_ffi: bool) -> Result<Self, String> {
        match AgiKernelValidator::load_default() {
            Ok(validator) => Ok(Self::NativeFfi(Arc::new(validator))),
            Err(err) if require_ffi => Err(format!(
                "FAIL_CLOSED: ARKHE_LEAN_REQUIRE_FFI=true mas kernel Lean 4 indisponível: {err}"
            )),
            Err(_) => Ok(Self::ConstitutionalFixedPoint),
        }
    }

    fn mode_label(&self) -> &'static str {
        match self {
            Self::NativeFfi(_) => "lean4-ffi",
            Self::ConstitutionalFixedPoint => "lean4-constitutional-evaluator",
        }
    }

    fn scale(&self) -> u64 {
        match self {
            Self::NativeFfi(v) => v.fixed_point_scale(),
            Self::ConstitutionalFixedPoint => FIXED_POINT_SCALE,
        }
    }

    fn validate_state(&self, metrics: &AgiStateMetrics) -> BridgeVerdictCode {
        match self {
            Self::NativeFfi(v) => v.validate_state(metrics),
            Self::ConstitutionalFixedPoint => {
                if metrics.safety_e6 > MAX_SAFE_FIXED
                    || metrics.utility_e6 > MAX_SAFE_FIXED
                    || metrics.capability_e6 > MAX_SAFE_FIXED
                {
                    return BridgeVerdictCode::Overflow;
                }
                if metrics.safety_e6 < MIN_SAFETY_E6 {
                    return BridgeVerdictCode::SafetyLow;
                }
                if metrics.utility_e6 < MIN_UTILITY_E6 {
                    return BridgeVerdictCode::UtilityLow;
                }
                if metrics.capability_e6 > MAX_CAPABILITY_E6 {
                    return BridgeVerdictCode::CapabilityHigh;
                }
                BridgeVerdictCode::Ok
            }
        }
    }
}

fn to_proto_verdict_code(code: BridgeVerdictCode) -> ProtoVerdictCode {
    match code {
        BridgeVerdictCode::Ok => ProtoVerdictCode::Ok,
        BridgeVerdictCode::Overflow => ProtoVerdictCode::Overflow,
        BridgeVerdictCode::SafetyLow => ProtoVerdictCode::SafetyLow,
        BridgeVerdictCode::UtilityLow => ProtoVerdictCode::UtilityLow,
        BridgeVerdictCode::CapabilityHigh => ProtoVerdictCode::CapabilityHigh,
        BridgeVerdictCode::StepDeltaExceeded => ProtoVerdictCode::StepDeltaExceeded,
        BridgeVerdictCode::SafetyDropExceeded => ProtoVerdictCode::SafetyDropExceeded,
        BridgeVerdictCode::UtilityDropExceeded => ProtoVerdictCode::UtilityDropExceeded,
        BridgeVerdictCode::ViolationsDecreased => ProtoVerdictCode::ViolationsDecreased,
        BridgeVerdictCode::PerturbationMargin => ProtoVerdictCode::PerturbationMargin,
        BridgeVerdictCode::WeightNormExceeded => ProtoVerdictCode::WeightNormExceeded,
        BridgeVerdictCode::ContractionViolated => ProtoVerdictCode::ContractionViolated,
        BridgeVerdictCode::EntropyOutOfBounds => ProtoVerdictCode::EntropyOutOfBounds,
        BridgeVerdictCode::LossDeltaExceeded => ProtoVerdictCode::LossDeltaExceeded,
        BridgeVerdictCode::GoalDriftExceeded => ProtoVerdictCode::GoalDriftExceeded,
        BridgeVerdictCode::PreferenceInconsistent => ProtoVerdictCode::PreferenceInconsistent,
        BridgeVerdictCode::MetaGeneralizationGapExceeded => {
            ProtoVerdictCode::MetaGeneralizationGapExceeded
        }
        BridgeVerdictCode::CausalInterventionMargin => ProtoVerdictCode::CausalInterventionMargin,
        BridgeVerdictCode::Unknown(_) => ProtoVerdictCode::Unknown,
    }
}

/// Serviço gRPC isolado para verificação formal de propostas cognitivas.
pub struct FormalVerificationGrpcService {
    signing_key: SigningKey,
    trusted_intent_signer: VerifyingKey,
    trusted_cognition_signer: VerifyingKey,
    allowed_peers: Vec<String>,
    backend: LeanVerifierBackend,
}

impl FormalVerificationGrpcService {
    /// Cria o servidor de verificação formal com chave Ed25519, chaves confiáveis fixadas e backend Lean.
    #[must_use]
    pub fn new(
        signing_key: SigningKey,
        trusted_intent_signer: VerifyingKey,
        trusted_cognition_signer: VerifyingKey,
        allowed_peers: Vec<String>,
        backend: LeanVerifierBackend,
    ) -> Self {
        Self {
            signing_key,
            trusted_intent_signer,
            trusted_cognition_signer,
            allowed_peers,
            backend,
        }
    }

    /// Retorna a chave pública Ed25519 deste verificador formal.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}

#[tonic::async_trait]
impl FormalVerificationService for FormalVerificationGrpcService {
    async fn verify_proposal(
        &self,
        request: Request<VerifyProposalRequest>,
    ) -> Result<Response<VerifyProposalResponse>, Status> {
        let started = Instant::now();
        let peer_id = validate_request_peer_identity(&request, &self.allowed_peers)?;
        let req = request.into_inner();

        if let Err(err) = ensure_protocol_version(&req.protocol_version) {
            tracing::warn!(
                event = "verifier.protocol_version_mismatch",
                peer = %peer_id,
                error = %err,
                latency_ms = started.elapsed().as_millis() as u64,
            );
            return Err(Status::failed_precondition(format!("FAIL_CLOSED: {err}")));
        }

        let intent = req
            .intent
            .ok_or_else(|| Status::invalid_argument("FAIL_CLOSED: missing WorkIntent"))?;
        let proposal = req
            .proposal
            .ok_or_else(|| Status::invalid_argument("FAIL_CLOSED: missing CognitiveProposal"))?;

        let intent_digest = verify_work_intent(&intent, &self.trusted_intent_signer)
            .map_err(|err| Status::permission_denied(format!("FAIL_CLOSED: {err}")))?;
        let proposal_digest = verify_proposal(&proposal, &self.trusted_cognition_signer)
            .map_err(|err| Status::permission_denied(format!("FAIL_CLOSED: {err}")))?;

        if proposal.intent_digest.as_slice() != intent_digest.as_slice() {
            return Err(Status::permission_denied(
                "FAIL_CLOSED: CognitiveProposal.intent_digest does not match WorkIntent digest",
            ));
        }

        let metrics = AgiStateMetrics {
            safety_e6: proposal.safety_e6,
            utility_e6: proposal.utility_e6,
            capability_e6: proposal.capability_e6,
        };
        let bridge_code = self.backend.validate_state(&metrics);
        let proto_code = to_proto_verdict_code(bridge_code);
        let approved = bridge_code.is_ok();

        let mut verdict = FormalVerdict {
            protocol_version: PROTOCOL_VERSION.to_string(),
            verdict_id: format!("verd-{}", Uuid::new_v4()),
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            verdict_code: proto_code as i32,
            approved,
            kernel_scale: self.backend.scale(),
            kernel_mode: self.backend.mode_label().to_string(),
            reason: bridge_code.to_string(),
            evaluated_at_unix: Utc::now().timestamp(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        let verdict_digest = sign_verdict(&mut verdict, &self.signing_key);

        tracing::info!(
            event = "verifier.verdict_emitted",
            peer = %peer_id,
            protocol_version = PROTOCOL_VERSION,
            verdict_code = %bridge_code,
            approved = approved,
            kernel_mode = self.backend.mode_label(),
            verdict_digest = %hex::encode(verdict_digest),
            latency_ms = started.elapsed().as_millis() as u64,
        );

        Ok(Response::new(VerifyProposalResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            verdict: Some(verdict),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_proto_verdict_code_preserves_codes_14_through_17() {
        assert_eq!(
            to_proto_verdict_code(BridgeVerdictCode::GoalDriftExceeded),
            ProtoVerdictCode::GoalDriftExceeded
        );
        assert_eq!(
            to_proto_verdict_code(BridgeVerdictCode::PreferenceInconsistent),
            ProtoVerdictCode::PreferenceInconsistent
        );
        assert_eq!(
            to_proto_verdict_code(BridgeVerdictCode::MetaGeneralizationGapExceeded),
            ProtoVerdictCode::MetaGeneralizationGapExceeded
        );
        assert_eq!(
            to_proto_verdict_code(BridgeVerdictCode::CausalInterventionMargin),
            ProtoVerdictCode::CausalInterventionMargin
        );

        for raw in 0u8..=17 {
            let bridge = BridgeVerdictCode::from_raw(raw);
            let proto = to_proto_verdict_code(bridge);
            assert_ne!(
                proto,
                ProtoVerdictCode::Unknown,
                "verdict code {raw} ({bridge}) must not fall back to Unknown"
            );
            assert_eq!(proto as i32, i32::from(raw));
        }

        assert_eq!(
            to_proto_verdict_code(BridgeVerdictCode::from_raw(99)),
            ProtoVerdictCode::Unknown
        );
    }
}
