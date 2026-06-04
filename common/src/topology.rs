use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyNode {
    pub id: Uuid,
    pub name: String,
    pub ip_address: IpAddr,
    pub node_type: NodeType,
    pub position: Position,
    pub color: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeType {
    VirtualMachine,
    Container,
    Router,
    Firewall,
    LoadBalancer,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Position {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub id: Uuid,
    pub source: Uuid,
    pub target: Uuid,
    pub policy_id: Option<Uuid>,
    pub label: Option<String>,
    pub bandwidth: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkTopology {
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateNodePositionRequest {
    pub node_id: Uuid,
    pub position: Position,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyPolicyRequest {
    pub topology: NetworkTopology,
    pub policies: Vec<NetworkPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyPolicyResponse {
    pub success: bool,
    pub message: String,
    pub loaded_policies: usize,
}
