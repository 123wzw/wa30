use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::{broadcast, mpsc};
use tracing::info;
use tracing_subscriber::EnvFilter;

mod api;
mod state;
mod events;
mod ebpf_loader;
mod simulation;
mod attack_simulator;

use state::AppState;

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let bind_addr: SocketAddr = std::env::var("BIND_ADDR")
        .unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_string())
        .parse()?;

    let (event_tx, _) = broadcast::channel::<netpolicy_common::PacketEvent>(1000);
    let (attack_tx, _) = broadcast::channel::<netpolicy_common::AttackEvent>(1000);
    let (attack_cmd_tx, attack_cmd_rx) = mpsc::channel::<attack_simulator::AttackCommand>(100);

    let state = AppState::new(event_tx.clone(), attack_tx.clone());
    let app_state = Arc::new(state);

    let attack_state = app_state.clone();
    tokio::spawn(async move {
        let mut simulator = attack_simulator::AttackSimulator::new(attack_state, attack_cmd_rx);
        simulator.run().await;
    });

    #[cfg(feature = "ebpf")]
    {
        let ebpf_state = app_state.clone();
        tokio::spawn(async move {
            if let Err(e) = ebpf_loader::start_ebpf(ebpf_state).await {
                tracing::error!("eBPF loader error: {}", e);
            }
        });
    }

    #[cfg(feature = "simulation")]
    {
        let sim_state = app_state.clone();
        tokio::spawn(async move {
            simulation::start_simulation(sim_state).await;
        });
    }

    let app = api::create_router(app_state.clone(), attack_cmd_tx);

    info!("Starting network policy sandbox backend on {}", bind_addr);

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    info!("Shutting down gracefully...");
}
