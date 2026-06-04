use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use netpolicy_common::{
    PacketEvent, PacketInfo, PolicyAction, Protocol,
};
use rand::Rng;

use crate::state::AppState;

pub async fn start_simulation(state: Arc<AppState>) {
    tracing::info!("Starting packet simulation mode");

    let mut interval = tokio::time::interval(Duration::from_millis(500));

    loop {
        interval.tick().await;

        let topology = match state.get_topology() {
            Some(t) => t,
            None => continue,
        };

        if topology.nodes.len() < 2 {
            continue;
        }

        let mut rng = rand::thread_rng();

        let src_idx = rng.gen_range(0..topology.nodes.len());
        let mut dst_idx = rng.gen_range(0..topology.nodes.len());
        while dst_idx == src_idx {
            dst_idx = rng.gen_range(0..topology.nodes.len());
        }

        let src_node = &topology.nodes[src_idx];
        let dst_node = &topology.nodes[dst_idx];

        let protocol = match rng.gen_range(0..3) {
            0 => Protocol::Tcp,
            1 => Protocol::Udp,
            _ => Protocol::Icmp,
        };

        let (src_port, dst_port) = match protocol {
            Protocol::Tcp | Protocol::Udp => {
                let ports = [80, 443, 22, 8080, 3306, 53];
                let dp = ports[rng.gen_range(0..ports.len())];
                (Some(rng.gen_range(1024..65535)), Some(dp))
            }
            Protocol::Icmp => (None, None),
            Protocol::Any => (None, None),
        };

        let (action, policy_id) = state.evaluate_policies(
            src_node.ip_address,
            dst_node.ip_address,
            src_port,
            dst_port,
            protocol,
        );

        let info = PacketInfo {
            timestamp: Utc::now(),
            source_ip: src_node.ip_address,
            dest_ip: dst_node.ip_address,
            source_port: src_port,
            dest_port: dst_port,
            protocol,
            payload_size: rng.gen_range(64..1500),
            matched_policy_id: policy_id,
            source_node_id: Some(src_node.id),
            dest_node_id: Some(dst_node.id),
        };

        let event = match action {
            PolicyAction::Allow => PacketEvent::Allowed(info),
            PolicyAction::Deny => PacketEvent::Denied(info),
        };

        state.add_event(event);
    }
}
