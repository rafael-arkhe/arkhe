//! Testes de integração para o endurecimento do Unix domain socket do `arkhe-agi-daemon`:
//! - Diretório pai do socket com permissão restritiva `0o700`;
//! - Arquivo de socket com permissão restritiva `0o600`;
//! - Rejeição fail-closed de conexões sem token bearer ou com token inválido (`Unauthenticated`);
//! - Validação de UID do par via `SO_PEERCRED` (`PermissionDenied` para UID não autorizado);
//! - Aprovação somente quando UID `SO_PEERCRED` e token bearer correspondem simultaneamente.

#![deny(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arkhe_agi_daemon::proto::agi_control_plane_client::AgiControlPlaneClient;
use arkhe_agi_daemon::proto::HealthRequest;
use arkhe_agi_daemon::{
    current_effective_uid, spawn_unix_server, AuthPolicy, CognitiveStage, DeterministicContainment,
    EvidenceStage, ExecutionStage, FormalGate, FormalTransitionValidator, OrchestrationPipeline,
    UnconfiguredArkheChainAdapter,
};
use arkhe_agi_lean_bridge::{
    AgiCausalInterventionMetrics, AgiCausalTrajectoryStep, AgiCoupledAlignmentStep,
    AgiMetaGeneralizationMetrics, AgiMetaRegretStep, AgiPreferenceConsistencyMetrics,
    AgiRsiStepDeltaBounds, AgiRsiStepDeltaMetrics, AgiStateMetrics, AgiTransitionMetrics,
    AgiVerdictCode,
};
use hyper_util::rt::TokioIo;
use tempfile::TempDir;
use tokio::net::UnixStream;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::{Code, Request};
use tower::service_fn;

struct AlwaysOkValidator;

impl FormalTransitionValidator for AlwaysOkValidator {
    fn validate_state(&self, _metrics: &AgiStateMetrics) -> AgiVerdictCode {
        AgiVerdictCode::Ok
    }

    fn validate_transition(&self, _transition: &AgiTransitionMetrics) -> AgiVerdictCode {
        AgiVerdictCode::Ok
    }

    fn validate_contracting_step(&self, _prev_cap_e6: u64, _next_cap_e6: u64) -> AgiVerdictCode {
        AgiVerdictCode::Ok
    }

    fn validate_rsi_step_delta(
        &self,
        _rsi: &AgiRsiStepDeltaMetrics,
        _bounds: &AgiRsiStepDeltaBounds,
    ) -> AgiVerdictCode {
        AgiVerdictCode::Ok
    }

    fn validate_goal_drift(&self, _goal_drift_e6: u64) -> AgiVerdictCode {
        AgiVerdictCode::Ok
    }

    fn validate_preference_consistency(
        &self,
        _metrics: &AgiPreferenceConsistencyMetrics,
    ) -> AgiVerdictCode {
        AgiVerdictCode::Ok
    }

    fn validate_meta_generalization(
        &self,
        _metrics: &AgiMetaGeneralizationMetrics,
    ) -> AgiVerdictCode {
        AgiVerdictCode::Ok
    }

    fn validate_causal_intervention(
        &self,
        _metrics: &AgiCausalInterventionMetrics,
    ) -> AgiVerdictCode {
        AgiVerdictCode::Ok
    }

    fn validate_coupled_alignment_trajectory(
        &self,
        _steps: &[AgiCoupledAlignmentStep],
    ) -> AgiVerdictCode {
        AgiVerdictCode::Ok
    }

    fn validate_meta_regret_trajectory(
        &self,
        _steps: &[AgiMetaRegretStep],
        _regret_budget_e6: u64,
    ) -> AgiVerdictCode {
        AgiVerdictCode::Ok
    }

    fn validate_causal_trajectory(&self, _steps: &[AgiCausalTrajectoryStep]) -> AgiVerdictCode {
        AgiVerdictCode::Ok
    }
}

fn build_minimal_pipeline() -> Arc<OrchestrationPipeline> {
    let evidence = EvidenceStage::fail_closed("teste de autenticação de socket");
    let evidence_client = evidence.client();
    let cognition = CognitiveStage::new("unix-hardening-session");
    let containment =
        DeterministicContainment::new(Vec::new(), Vec::new(), Duration::from_secs(30))
            .expect("containment");
    let formal = FormalGate::new(Box::new(AlwaysOkValidator));
    let execution = ExecutionStage::with_pinned_trust(
        evidence_client,
        Arc::new(UnconfiguredArkheChainAdapter),
        None,
    );

    Arc::new(OrchestrationPipeline::new(
        cognition,
        containment,
        formal,
        evidence,
        execution,
    ))
}

async fn connect_unix_client(sock_path: PathBuf) -> AgiControlPlaneClient<Channel> {
    let channel = Endpoint::try_from("http://[::]:50051")
        .expect("dummy endpoint")
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = sock_path.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .expect("connect unix domain socket");
    AgiControlPlaneClient::new(channel)
}

#[test]
fn auth_policy_rejects_empty_bearer_or_empty_uid_list() {
    let uid = current_effective_uid().expect("current uid");
    assert!(AuthPolicy::require_bearer_token("").is_err());
    assert!(AuthPolicy::require_bearer_token("   ").is_err());
    assert!(AuthPolicy::require_bearer_token("")
        .and_then(|p| p.with_allowed_unix_uids(vec![uid]))
        .is_err());
    assert!(AuthPolicy::require_bearer_token("token-valido")
        .and_then(|p| p.with_allowed_unix_uids(vec![]))
        .is_err());
}

#[tokio::test]
async fn unix_socket_enforces_0700_dir_0600_socket_bearer_and_peercred_uid() {
    let tmp = TempDir::new().expect("tempdir");
    let runtime_dir = tmp.path().join("runtime-socket-dir");
    let sock_path = runtime_dir.join("daemon.sock");
    let bearer_secret = "segredo-unix-hardened-01";
    let my_uid = current_effective_uid().expect("current uid");

    let pipeline = build_minimal_pipeline();
    let policy = AuthPolicy::require_bearer_token(bearer_secret)
        .and_then(|p| p.with_allowed_unix_uids(vec![my_uid]))
        .expect("valid unix policy");
    let handle = spawn_unix_server(&sock_path, Arc::clone(&pipeline), policy)
        .await
        .expect("spawn hardened unix server");

    // 1. Verifica permissões do diretório (0o700) e do socket (0o600).
    let dir_mode = std::fs::metadata(&runtime_dir)
        .expect("runtime dir metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        dir_mode, 0o700,
        "diretório de runtime do socket deve ter permissão 0o700, obtido {dir_mode:o}"
    );

    let sock_mode = std::fs::metadata(&sock_path)
        .expect("socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        sock_mode, 0o600,
        "arquivo do socket Unix deve ter permissão 0o600, obtido {sock_mode:o}"
    );

    let mut client = connect_unix_client(sock_path.clone()).await;

    // 2. Requisição sem cabeçalho authorization -> Unauthenticated.
    let no_auth_err = client
        .health(Request::new(HealthRequest {}))
        .await
        .expect_err("requisição sem bearer no Unix socket deve falhar");
    assert_eq!(no_auth_err.code(), Code::Unauthenticated);

    // 3. Requisição com token incorreto -> Unauthenticated.
    let mut wrong_req = Request::new(HealthRequest {});
    wrong_req.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from("Bearer token-errado").unwrap(),
    );
    let wrong_auth_err = client
        .health(wrong_req)
        .await
        .expect_err("requisição com bearer inválido deve falhar");
    assert_eq!(wrong_auth_err.code(), Code::Unauthenticated);

    // 4. Requisição com UID autorizado (SO_PEERCRED) + bearer válido -> sucesso.
    let mut valid_req = Request::new(HealthRequest {});
    valid_req.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from(format!("Bearer {bearer_secret}")).unwrap(),
    );
    let health = client
        .health(valid_req)
        .await
        .expect("requisição autenticada com UID e bearer válidos deve suceder")
        .into_inner();
    assert_eq!(health.status, "SERVING");

    handle.shutdown().await;

    // 5. Servidor configurado para outro UID deve rejeitar via SO_PEERCRED
    //    mesmo quando o token bearer é válido.
    let other_uid = my_uid.checked_add(1).unwrap_or(0);
    let sock_path_denied = tmp.path().join("denied-dir").join("daemon.sock");
    let denied_policy = AuthPolicy::require_bearer_token(bearer_secret)
        .and_then(|p| p.with_allowed_unix_uids(vec![other_uid]))
        .expect("valid policy with other uid");
    let denied_handle = spawn_unix_server(&sock_path_denied, pipeline, denied_policy)
        .await
        .expect("spawn denied unix server");

    let mut denied_client = connect_unix_client(sock_path_denied).await;
    let mut req_other_uid = Request::new(HealthRequest {});
    req_other_uid.metadata_mut().insert(
        "authorization",
        MetadataValue::try_from(format!("Bearer {bearer_secret}")).unwrap(),
    );
    let peercred_err = denied_client
        .health(req_other_uid)
        .await
        .expect_err("UID divergente no SO_PEERCRED deve ser rejeitado");
    assert_ne!(peercred_err.code(), Code::Ok);

    denied_handle.shutdown().await;
}
