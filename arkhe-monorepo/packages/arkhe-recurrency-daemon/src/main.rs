//! Executable entrypoint of the ARKHE Recurrency daemon.
//!
//! Binds the [`RecurrencyGrpcService`] to `RECURRENCY_GRPC_ADDR` (default
//! `127.0.0.1:50051`). `lobo-frontal` posts frames via `ProcessStimulus`;
//! `safe-core` forces the arousal regime via `SetRegime` and subscribes to
//! `WatchTickets`; `arkhe-observability` subscribes read-only to `WatchTickets`.

use arkhe_recurrency::{
    ArousalRegime, GlobalWorkspace, PerceptionLoop, RecurrencyEngine, StateDaemon,
};
use arkhe_recurrency_daemon::{RecurrencyGrpcService, ServerSecurityConfig};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let security = ServerSecurityConfig::from_env()?;

    let engine = RecurrencyEngine::new(
        PerceptionLoop::default(),
        StateDaemon::new(ArousalRegime::Alert),
        GlobalWorkspace::new(0.3),
    );

    let tls_enabled = security.tls_config.is_some();
    tracing::info!(
        addr = %security.bind_addr,
        tls = tls_enabled,
        "arkhe-recurrency-daemon listening"
    );

    let mut builder = tonic::transport::Server::builder();
    if let Some(tls_config) = security.tls_config {
        builder = builder.tls_config(tls_config)?;
    }

    builder
        .add_service(RecurrencyGrpcService::new(engine).into_server(security.auth_policy))
        .serve(security.bind_addr)
        .await?;
    Ok(())
}
