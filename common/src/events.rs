use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PacketEvent {
    Captured(PacketInfo),
    Allowed(PacketInfo),
    Denied(PacketInfo),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketInfo {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub source_ip: IpAddr,
    pub dest_ip: IpAddr,
    pub source_port: Option<u16>,
    pub dest_port: Option<u16>,
    pub protocol: Protocol,
    pub payload_size: u32,
    pub matched_policy_id: Option<Uuid>,
    pub source_node_id: Option<Uuid>,
    pub dest_node_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsSummary {
    pub total_packets: u64,
    pub allowed_packets: u64,
    pub denied_packets: u64,
    pub bytes_total: u64,
    pub top_sources: Vec<(IpAddr, u64)>,
    pub top_destinations: Vec<(IpAddr, u64)>,
}
