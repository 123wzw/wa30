use std::sync::Arc;

use axum::{
    extract::{Query, State},
    extract::ws::WebSocketUpgrade,
    http::StatusCode,
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use serde::Deserialize;
use tokio::sync::mpsc::Sender;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use netpolicy_common::{
    ApplyPolicyRequest, ApplyPolicyResponse, AttackConfig, AttackEvent, AttackState,
    AttackType, ComplexityReport, NetworkPolicy, NetworkTopology, PacketEvent, PolicyRuleSet,
    StatsSummary, UpdateNodePositionRequest,
};

use crate::attack_simulator::{calculate_rule_complexity, AttackCommand};
use crate::state::{AppState, AuditLogEntry};

#[derive(Clone)]
pub struct AppStateWithChannel {
    pub state: Arc<AppState>,
    pub attack_cmd_tx: Sender<AttackCommand>,
}

pub fn create_router(state: Arc<AppState>, attack_cmd_tx: Sender<AttackCommand>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let app_state = AppStateWithChannel {
        state,
        attack_cmd_tx,
    };

    Router::new()
        .route("/api/health", get(health_check))
        .route("/api/topology", get(get_topology).post(set_topology))
        .route("/api/policies", get(get_policies).post(set_policies))
        .route("/api/apply", post(apply_policies))
        .route("/api/nodes/position", post(update_node_position))
        .route("/api/events", get(get_events))
        .route("/api/stats", get(get_stats).post(reset_stats))
        .route("/api/ruleset", get(export_ruleset))
        .route("/api/ws", get(ws_handler))
        .route("/api/nodes", post(add_node).delete(delete_node))
        .route("/api/edges", post(add_edge).delete(delete_edge))
        .route("/api/audit", get(get_audit_logs))
        .route("/api/ebpf/status", get(get_ebpf_status))
        .route("/api/attack/types", get(get_attack_types))
        .route("/api/attack/state", get(get_attack_state))
        .route("/api/attack/start", post(start_attack))
        .route("/api/attack/stop", post(stop_attack))
        .route("/api/attack/ws", get(attack_ws_handler))
        .route("/api/complexity", get(get_complexity_report))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(app_state)
}

async fn health_check() -> &'static str {
    "OK"
}

async fn get_topology(
    State(app): State<AppStateWithChannel>,
) -> Result<Json<Option<NetworkTopology>>, AppError> {
    Ok(Json(app.state.get_topology()))
}

async fn set_topology(
    State(app): State<AppStateWithChannel>,
    Json(topology): Json<NetworkTopology>,
) -> Result<Json<NetworkTopology>, AppError> {
    app.state.set_topology(topology.clone());
    Ok(Json(topology))
}

async fn get_policies(
    State(app): State<AppStateWithChannel>,
) -> Result<Json<Vec<NetworkPolicy>>, AppError> {
    Ok(Json(app.state.get_policies()))
}

async fn set_policies(
    State(app): State<AppStateWithChannel>,
    Json(policies): Json<Vec<NetworkPolicy>>,
) -> Result<Json<Vec<NetworkPolicy>>, AppError> {
    app.state.set_policies(policies.clone());
    Ok(Json(policies))
}

async fn apply_policies(
    State(app): State<AppStateWithChannel>,
    Json(request): Json<ApplyPolicyRequest>,
) -> Result<Json<ApplyPolicyResponse>, AppError> {
    app.state.set_topology(request.topology);
    app.state.set_policies(request.policies.clone());

    #[cfg(feature = "ebpf")]
    {
        if let Err(e) = crate::ebpf_loader::update_bpf_maps(&app.state, &request.policies).await {
            tracing::error!("Failed to update BPF maps: {}", e);
            return Ok(Json(ApplyPolicyResponse {
                success: false,
                message: format!("Failed to update eBPF maps: {}", e),
                loaded_policies: 0,
            }));
        }
    }

    Ok(Json(ApplyPolicyResponse {
        success: true,
        message: "Policies applied successfully".to_string(),
        loaded_policies: request.policies.len(),
    }))
}

async fn update_node_position(
    State(app): State<AppStateWithChannel>,
    Json(request): Json<UpdateNodePositionRequest>,
) -> Result<StatusCode, AppError> {
    if let Some(mut topology) = app.state.get_topology() {
        if let Some(node) = topology
            .nodes
            .iter_mut()
            .find(|n| n.id == request.node_id)
        {
            node.position = request.position;
            app.state.set_topology(topology);
            return Ok(StatusCode::OK);
        }
    }
    Err(AppError::NotFound("Node not found".to_string()))
}

#[derive(Deserialize)]
struct EventQuery {
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    100
}

async fn get_events(
    State(app): State<AppStateWithChannel>,
    Query(query): Query<EventQuery>,
) -> Result<Json<Vec<PacketEvent>>, AppError> {
    Ok(Json(app.state.get_events(query.limit)))
}

async fn get_stats(
    State(app): State<AppStateWithChannel>,
) -> Result<Json<StatsSummary>, AppError> {
    Ok(Json(app.state.get_stats()))
}

async fn reset_stats(
    State(app): State<AppStateWithChannel>,
) -> StatusCode {
    app.state.reset_stats();
    StatusCode::OK
}

async fn export_ruleset(
    State(app): State<AppStateWithChannel>,
) -> Result<Json<PolicyRuleSet>, AppError> {
    let ruleset = PolicyRuleSet {
        policies: app.state.get_policies(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at: chrono::Utc::now(),
    };
    Ok(Json(ruleset))
}

async fn get_audit_logs(
    State(app): State<AppStateWithChannel>,
) -> Result<Json<Vec<AuditLogEntry>>, AppError> {
    Ok(Json(app.state.get_audit_logs()))
}

async fn get_ebpf_status() -> Json<crate::ebpf_loader::EbpfStatus> {
    Json(crate::ebpf_loader::get_ebpf_status())
}

async fn ws_handler(
    State(app): State<AppStateWithChannel>,
    ws: WebSocketUpgrade,
) -> Response {
    let mut rx = app.state.event_sender().subscribe();
    ws.on_upgrade(move |socket| async move {
        crate::events::handle_websocket(socket, rx).await;
    })
}

async fn add_node(
    State(app): State<AppStateWithChannel>,
    Json(node): Json<netpolicy_common::TopologyNode>,
) -> Result<Json<netpolicy_common::TopologyNode>, AppError> {
    let mut topology = app.state.get_topology().unwrap_or_else(|| NetworkTopology {
        nodes: Vec::new(),
        edges: Vec::new(),
    });
    topology.nodes.push(node.clone());
    app.state.set_topology(topology);
    Ok(Json(node))
}

async fn delete_node(
    State(app): State<AppStateWithChannel>,
    Json(node_id): Json<Uuid>,
) -> Result<StatusCode, AppError> {
    if let Some(mut topology) = app.state.get_topology() {
        topology.nodes.retain(|n| n.id != node_id);
        topology.edges.retain(|e| e.source != node_id && e.target != node_id);
        app.state.set_topology(topology);
        return Ok(StatusCode::OK);
    }
    Err(AppError::NotFound("Topology not found".to_string()))
}

async fn add_edge(
    State(app): State<AppStateWithChannel>,
    Json(edge): Json<netpolicy_common::TopologyEdge>,
) -> Result<Json<netpolicy_common::TopologyEdge>, AppError> {
    let mut topology = app.state.get_topology().unwrap_or_else(|| NetworkTopology {
        nodes: Vec::new(),
        edges: Vec::new(),
    });
    topology.edges.push(edge.clone());
    app.state.set_topology(topology);
    Ok(Json(edge))
}

async fn delete_edge(
    State(app): State<AppStateWithChannel>,
    Json(edge_id): Json<Uuid>,
) -> Result<StatusCode, AppError> {
    if let Some(mut topology) = app.state.get_topology() {
        topology.edges.retain(|e| e.id != edge_id);
        app.state.set_topology(topology);
        return Ok(StatusCode::OK);
    }
    Err(AppError::NotFound("Topology not found".to_string()))
}

#[derive(Debug, Clone, serde::Serialize)]
struct AttackTypeInfo {
    attack_type: AttackType,
    name: &'static str,
    description: &'static str,
    default_port: Option<u16>,
}

async fn get_attack_types() -> Json<Vec<AttackTypeInfo>> {
    let types = vec![
        AttackTypeInfo {
            attack_type: AttackType::HttpDDoS,
            name: AttackType::HttpDDoS.display_name(),
            description: AttackType::HttpDDoS.description(),
            default_port: AttackType::HttpDDoS.default_port(),
        },
        AttackTypeInfo {
            attack_type: AttackType::PortScan,
            name: AttackType::PortScan.display_name(),
            description: AttackType::PortScan.description(),
            default_port: AttackType::PortScan.default_port(),
        },
        AttackTypeInfo {
            attack_type: AttackType::SynFlood,
            name: AttackType::SynFlood.display_name(),
            description: AttackType::SynFlood.description(),
            default_port: AttackType::SynFlood.default_port(),
        },
        AttackTypeInfo {
            attack_type: AttackType::UdpFlood,
            name: AttackType::UdpFlood.display_name(),
            description: AttackType::UdpFlood.description(),
            default_port: AttackType::UdpFlood.default_port(),
        },
        AttackTypeInfo {
            attack_type: AttackType::IcmpFlood,
            name: AttackType::IcmpFlood.display_name(),
            description: AttackType::IcmpFlood.description(),
            default_port: AttackType::IcmpFlood.default_port(),
        },
    ];
    Json(types)
}

async fn get_attack_state(
    State(app): State<AppStateWithChannel>,
) -> Json<AttackState> {
    Json(app.state.get_attack_state())
}

async fn start_attack(
    State(app): State<AppStateWithChannel>,
    Json(config): Json<AttackConfig>,
) -> Result<Json<AttackState>, AppError> {
    let current_state = app.state.get_attack_state();
    if matches!(current_state.status, AttackStatus::Running) {
        return Err(AppError::Internal("Another attack is already running".to_string()));
    }

    app.attack_cmd_tx
        .send(AttackCommand::Start(config))
        .await
        .map_err(|e| AppError::Internal(format!("Failed to start attack: {}", e)))?;

    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
    Ok(Json(app.state.get_attack_state()))
}

async fn stop_attack(
    State(app): State<AppStateWithChannel>,
) -> Result<Json<AttackState>, AppError> {
    app.attack_cmd_tx
        .send(AttackCommand::Stop)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to stop attack: {}", e)))?;

    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
    Ok(Json(app.state.get_attack_state()))
}

async fn attack_ws_handler(
    State(app): State<AppStateWithChannel>,
    ws: WebSocketUpgrade,
) -> Response {
    let mut rx = app.state.attack_sender().subscribe();
    ws.on_upgrade(move |socket| async move {
        crate::events::handle_attack_websocket(socket, rx).await;
    })
}

async fn get_complexity_report(
    State(app): State<AppStateWithChannel>,
) -> Json<ComplexityReport> {
    let policies = app.state.get_policies();
    Json(calculate_rule_complexity(&policies))
}

#[derive(Debug)]
pub enum AppError {
    NotFound(String),
    Internal(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            AppError::NotFound(msg) => (StatusCode::NOT_FOUND, msg),
            AppError::Internal(msg) => (StatusCode::INTERNAL_SERVER_ERROR, msg),
        };
        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        AppError::Internal(e.to_string())
    }
}
