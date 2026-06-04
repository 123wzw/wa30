use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use tokio::sync::broadcast::Sender;
use uuid::Uuid;

use netpolicy_common::{
    AttackEvent, AttackState, NetworkPolicy, NetworkTopology, PacketEvent, StatsSummary,
};

const MAX_AUDIT_LOGS: usize = 100;

#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditLogEntry {
    pub id: Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub action: String,
    pub source_ip: String,
    pub source_port: Option<u16>,
    pub dest_ip: String,
    pub dest_port: Option<u16>,
    pub protocol: String,
    pub payload_size: u32,
    pub matched_policy_id: Option<Uuid>,
    pub source_node_id: Option<Uuid>,
    pub dest_node_id: Option<Uuid>,
    pub source_node_name: Option<String>,
    pub dest_node_name: Option<String>,
    pub policy_name: Option<String>,
}

#[derive(Clone)]
pub struct AppState {
    inner: std::sync::Arc<InnerState>,
}

struct InnerState {
    topology: Mutex<Option<NetworkTopology>>,
    policies: Mutex<Vec<NetworkPolicy>>,
    events: Mutex<Vec<PacketEvent>>,
    audit_logs: Mutex<VecDeque<AuditLogEntry>>,
    event_sender: Sender<PacketEvent>,
    attack_sender: Sender<AttackEvent>,
    stats: Mutex<StatsSummary>,
    node_ip_map: Mutex<HashMap<std::net::IpAddr, Uuid>>,
    attack_state: Mutex<AttackState>,
}

impl AppState {
    pub fn new(event_sender: Sender<PacketEvent>, attack_sender: Sender<AttackEvent>) -> Self {
        Self {
            inner: std::sync::Arc::new(InnerState {
                topology: Mutex::new(None),
                policies: Mutex::new(Vec::new()),
                events: Mutex::new(Vec::new()),
                audit_logs: Mutex::new(VecDeque::with_capacity(MAX_AUDIT_LOGS)),
                event_sender,
                attack_sender,
                stats: Mutex::new(StatsSummary {
                    total_packets: 0,
                    allowed_packets: 0,
                    denied_packets: 0,
                    bytes_total: 0,
                    top_sources: Vec::new(),
                    top_destinations: Vec::new(),
                }),
                node_ip_map: Mutex::new(HashMap::new()),
                attack_state: Mutex::new(AttackState::default()),
            }),
        }
    }

    pub fn get_topology(&self) -> Option<NetworkTopology> {
        self.inner.topology.lock().unwrap().clone()
    }

    pub fn set_topology(&self, topology: NetworkTopology) {
        let mut ip_map = self.inner.node_ip_map.lock().unwrap();
        ip_map.clear();
        for node in &topology.nodes {
            ip_map.insert(node.ip_address, node.id);
        }
        *self.inner.topology.lock().unwrap() = Some(topology);
    }

    pub fn get_policies(&self) -> Vec<NetworkPolicy> {
        self.inner.policies.lock().unwrap().clone()
    }

    pub fn set_policies(&self, policies: Vec<NetworkPolicy>) {
        *self.inner.policies.lock().unwrap() = policies;
    }

    pub fn get_events(&self, limit: usize) -> Vec<PacketEvent> {
        let events = self.inner.events.lock().unwrap();
        events.iter().rev().take(limit).cloned().collect()
    }

    pub fn add_event(&self, mut event: PacketEvent) {
        let ip_map = self.inner.node_ip_map.lock().unwrap();

        let action_str = match &event {
            netpolicy_common::PacketEvent::Allowed(_) => "ALLOWED",
            netpolicy_common::PacketEvent::Denied(_) => "DENIED",
            netpolicy_common::PacketEvent::Captured(_) => "CAPTURED",
        };

        let audit_entry = match &mut event {
            netpolicy_common::PacketEvent::Allowed(info)
            | netpolicy_common::PacketEvent::Denied(info)
            | netpolicy_common::PacketEvent::Captured(info) => {
                info.source_node_id = ip_map.get(&info.source_ip).copied();
                info.dest_node_id = ip_map.get(&info.dest_ip).copied();

                let mut source_node_name = None;
                let mut dest_node_name = None;
                let mut policy_name = None;

                if let Some(topology) = self.inner.topology.lock().unwrap().as_ref() {
                    if let Some(node_id) = info.source_node_id {
                        source_node_name = topology
                            .nodes
                            .iter()
                            .find(|n| n.id == node_id)
                            .map(|n| n.name.clone());
                    }
                    if let Some(node_id) = info.dest_node_id {
                        dest_node_name = topology
                            .nodes
                            .iter()
                            .find(|n| n.id == node_id)
                            .map(|n| n.name.clone());
                    }
                }

                if let Some(policy_id) = info.matched_policy_id {
                    policy_name = self
                        .inner
                        .policies
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|p| p.id == policy_id)
                        .map(|p| p.name.clone());
                }

                Some(AuditLogEntry {
                    id: Uuid::new_v4(),
                    timestamp: info.timestamp,
                    action: action_str.to_string(),
                    source_ip: info.source_ip.to_string(),
                    source_port: info.source_port,
                    dest_ip: info.dest_ip.to_string(),
                    dest_port: info.dest_port,
                    protocol: format!("{:?}", info.protocol),
                    payload_size: info.payload_size,
                    matched_policy_id: info.matched_policy_id,
                    source_node_id: info.source_node_id,
                    dest_node_id: info.dest_node_id,
                    source_node_name,
                    dest_node_name,
                    policy_name,
                })
            }
        };

        self.inner.events.lock().unwrap().push(event.clone());

        if let Some(entry) = audit_entry {
            let mut logs = self.inner.audit_logs.lock().unwrap();
            if logs.len() >= MAX_AUDIT_LOGS {
                logs.pop_front();
            }
            logs.push_back(entry);
        }

        let mut stats = self.inner.stats.lock().unwrap();
        stats.total_packets += 1;
        match &event {
            netpolicy_common::PacketEvent::Allowed(info) => {
                stats.allowed_packets += 1;
                stats.bytes_total += info.payload_size as u64;
            }
            netpolicy_common::PacketEvent::Denied(info) => {
                stats.denied_packets += 1;
                stats.bytes_total += info.payload_size as u64;
            }
            netpolicy_common::PacketEvent::Captured(info) => {
                stats.bytes_total += info.payload_size as u64;
            }
        }

        let _ = self.inner.event_sender.send(event);
    }

    pub fn get_audit_logs(&self) -> Vec<AuditLogEntry> {
        let logs = self.inner.audit_logs.lock().unwrap();
        logs.iter().rev().cloned().collect()
    }

    pub fn get_stats(&self) -> StatsSummary {
        self.inner.stats.lock().unwrap().clone()
    }

    pub fn reset_stats(&self) {
        *self.inner.stats.lock().unwrap() = StatsSummary {
            total_packets: 0,
            allowed_packets: 0,
            denied_packets: 0,
            bytes_total: 0,
            top_sources: Vec::new(),
            top_destinations: Vec::new(),
        };
        self.inner.events.lock().unwrap().clear();
    }

    pub fn get_node_id_for_ip(&self, ip: &std::net::IpAddr) -> Option<Uuid> {
        self.inner.node_ip_map.lock().unwrap().get(ip).copied()
    }

    pub fn event_sender(&self) -> &Sender<PacketEvent> {
        &self.inner.event_sender
    }

    pub fn evaluate_policies(
        &self,
        src_ip: std::net::IpAddr,
        dst_ip: std::net::IpAddr,
        src_port: Option<u16>,
        dst_port: Option<u16>,
        protocol: netpolicy_common::Protocol,
    ) -> (netpolicy_common::PolicyAction, Option<Uuid>) {
        let policies = self.inner.policies.lock().unwrap();

        for policy in policies.iter().filter(|p| p.enabled) {
            let src_match = policy.source.matches_ip(src_ip);
            let dst_match = policy.destination.matches_ip(dst_ip);

            if !src_match || !dst_match {
                continue;
            }

            if policy.protocol != netpolicy_common::Protocol::Any
                && policy.protocol != protocol
            {
                continue;
            }

            if let Some(policy_port) = policy.port {
                if let Some(dp) = dst_port {
                    if policy_port != dp {
                        continue;
                    }
                }
            }

            return (policy.action, Some(policy.id));
        }

        (netpolicy_common::PolicyAction::Allow, None)
    }

    pub fn get_attack_state(&self) -> AttackState {
        self.inner.attack_state.lock().unwrap().clone()
    }

    pub fn set_attack_state(&self, state: AttackState) {
        *self.inner.attack_state.lock().unwrap() = state;
    }

    pub fn update_attack_packets(&self, sent: u64, blocked: u64, allowed: u64) {
        let mut state = self.inner.attack_state.lock().unwrap();
        state.packets_sent = sent;
        state.packets_blocked = blocked;
        state.packets_allowed = allowed;
    }

    pub fn add_attack_event(&self, event: AttackEvent) {
        let _ = self.inner.attack_sender.send(event);
    }

    pub fn attack_sender(&self) -> &Sender<AttackEvent> {
        &self.inner.attack_sender
    }
}


