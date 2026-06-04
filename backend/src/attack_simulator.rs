use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use netpolicy_common::{
    AttackConfig, AttackEvent, AttackState, AttackStatus, AttackType, PacketEvent, PacketInfo,
    Protocol,
};
use tokio::sync::mpsc;
use tokio::time::{self, Instant};
use uuid::Uuid;

use crate::state::AppState;

#[derive(Debug, Clone)]
pub enum AttackCommand {
    Start(AttackConfig),
    Stop,
}

pub struct AttackSimulator {
    state: Arc<AppState>,
    command_rx: mpsc::Receiver<AttackCommand>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
}

impl AttackSimulator {
    pub fn new(state: Arc<AppState>, command_rx: mpsc::Receiver<AttackCommand>) -> Self {
        Self {
            state,
            command_rx,
            stop_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub async fn run(&mut self) {
        loop {
            tokio::select! {
                Some(cmd) = self.command_rx.recv() => {
                    match cmd {
                        AttackCommand::Start(config) => {
                            self.stop_flag.store(false, std::sync::atomic::Ordering::SeqCst);
                            self.execute_attack(config).await;
                        }
                        AttackCommand::Stop => {
                            self.stop_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                            self.update_attack_status(AttackStatus::Stopped, None);
                        }
                    }
                }
            }
        }
    }

    async fn execute_attack(&mut self, config: AttackConfig) {
        let attack_type = config.attack_type;
        let source_ip = self.get_node_ip(config.source_node_id);
        let target_ip = config.target_ip;

        if source_ip.is_none() {
            self.update_attack_status(AttackStatus::Error, Some("源节点未找到".to_string()));
            return;
        }
        let source_ip = source_ip.unwrap();

        self.update_attack_status(AttackStatus::Running, None);
        let mut attack_state = self.state.get_attack_state();
        attack_state.current_attack = Some(config.clone());
        attack_state.start_time = Some(Utc::now());
        attack_state.end_time = None;
        attack_state.packets_sent = 0;
        attack_state.packets_blocked = 0;
        attack_state.packets_allowed = 0;
        self.state.set_attack_state(attack_state);

        let interval = Duration::from_micros(1_000_000 / config.packets_per_second as u64);
        let mut ticker = time::interval_at(Instant::now(), interval);
        let start_time = Instant::now();
        let duration = Duration::from_secs(config.duration_seconds as u64);

        let mut packets_sent: u64 = 0;
        let mut packets_blocked: u64 = 0;
        let mut packets_allowed: u64 = 0;
        let mut current_port = config.port_range.map(|(start, _)| start).unwrap_or(
            config.target_port.unwrap_or(attack_type.default_port().unwrap_or(80)),
        );

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if self.stop_flag.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }

                    if start_time.elapsed() >= duration {
                        break;
                    }

                    let (dest_port, protocol) = self.generate_packet_params(
                        attack_type,
                        &config,
                        current_port,
                    );

                    let source_port = rand::random::<u16>();

                    let (action, policy_id) = self.state.evaluate_policies(
                        source_ip,
                        target_ip,
                        Some(source_port),
                        dest_port,
                        protocol,
                    );

                    let blocked = matches!(action, netpolicy_common::PolicyAction::Deny);

                    let packet_info = PacketInfo {
                        timestamp: Utc::now(),
                        source_ip,
                        dest_ip: target_ip,
                        source_port: Some(source_port),
                        dest_port,
                        protocol,
                        payload_size: match attack_type {
                            AttackType::IcmpFlood => 64,
                            AttackType::SynFlood => 40,
                            _ => rand::random::<u32>() % 1024 + 64,
                        },
                        matched_policy_id: policy_id,
                        source_node_id: Some(config.source_node_id),
                        dest_node_id: Some(config.target_node_id),
                    };

                    let packet_event = if blocked {
                        PacketEvent::Denied(packet_info.clone())
                    } else {
                        PacketEvent::Allowed(packet_info.clone())
                    };

                    self.state.add_event(packet_event);

                    let attack_event = AttackEvent {
                        id: Uuid::new_v4(),
                        timestamp: packet_info.timestamp,
                        attack_type,
                        source_ip,
                        dest_ip: target_ip,
                        source_port: Some(source_port),
                        dest_port,
                        blocked,
                        matched_policy_id: policy_id,
                        source_node_id: Some(config.source_node_id),
                        dest_node_id: Some(config.target_node_id),
                    };

                    self.state.add_attack_event(attack_event);

                    packets_sent += 1;
                    if blocked {
                        packets_blocked += 1;
                    } else {
                        packets_allowed += 1;
                    }

                    self.state.update_attack_packets(packets_sent, packets_blocked, packets_allowed);

                    if attack_type == AttackType::PortScan {
                        if let Some((start, end)) = config.port_range {
                            current_port += 1;
                            if current_port > end {
                                current_port = start;
                            }
                        }
                    }
                }
            }
        }

        let final_status = if self.stop_flag.load(std::sync::atomic::Ordering::SeqCst) {
            AttackStatus::Stopped
        } else {
            AttackStatus::Completed
        };

        let mut final_state = self.state.get_attack_state();
        final_state.status = final_status;
        final_state.end_time = Some(Utc::now());
        self.state.set_attack_state(final_state);
    }

    fn generate_packet_params(
        &self,
        attack_type: AttackType,
        config: &AttackConfig,
        current_port: u16,
    ) -> (Option<u16>, Protocol) {
        match attack_type {
            AttackType::HttpDDoS => (Some(config.target_port.unwrap_or(80)), Protocol::Tcp),
            AttackType::PortScan => (Some(current_port), Protocol::Tcp),
            AttackType::SynFlood => (Some(config.target_port.unwrap_or(rand::random())), Protocol::Tcp),
            AttackType::UdpFlood => (Some(config.target_port.unwrap_or(53)), Protocol::Udp),
            AttackType::IcmpFlood => (None, Protocol::Icmp),
        }
    }

    fn get_node_ip(&self, node_id: Uuid) -> Option<IpAddr> {
        let topology = self.state.get_topology()?;
        topology
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .map(|n| n.ip_address)
    }

    fn update_attack_status(&self, status: AttackStatus, error: Option<String>) {
        let mut state = self.state.get_attack_state();
        state.status = status;
        state.error_message = error;
        if matches!(status, AttackStatus::Stopped | AttackStatus::Completed | AttackStatus::Error) {
            state.end_time = Some(Utc::now());
        }
        self.state.set_attack_state(state);
    }
}

pub fn calculate_rule_complexity(policies: &[netpolicy_common::NetworkPolicy]) -> netpolicy_common::ComplexityReport {
    let total_rules = policies.len();
    let enabled_rules = policies.iter().filter(|p| p.enabled).count();
    let disabled_rules = total_rules - enabled_rules;
    let allow_rules = policies.iter().filter(|p| p.action == netpolicy_common::PolicyAction::Allow).count();
    let deny_rules = policies.iter().filter(|p| p.action == netpolicy_common::PolicyAction::Deny).count();

    let mut rule_complexities = Vec::new();
    let mut total_complexity: u64 = 0;
    let mut worst_case: u64 = 0;

    for policy in policies {
        let (score, factors, cycles) = analyze_single_rule(policy);
        total_complexity += score;
        if score > worst_case {
            worst_case = score;
        }

        let category = if score < 50 {
            netpolicy_common::PerformanceCategory::Low
        } else if score < 150 {
            netpolicy_common::PerformanceCategory::Medium
        } else if score < 300 {
            netpolicy_common::PerformanceCategory::High
        } else {
            netpolicy_common::PerformanceCategory::Critical
        };

        rule_complexities.push(netpolicy_common::RuleComplexity {
            rule_id: policy.id,
            rule_name: policy.name.clone(),
            complexity_score: score,
            factors,
            estimated_cycles: cycles,
            performance_category: category,
        });
    }

    let average_complexity = if total_rules > 0 {
        total_complexity as f64 / total_rules as f64
    } else {
        0.0
    };

    let estimated_cycles_per_packet = if enabled_rules > 0 {
        (total_complexity as f64 * 0.7) as u64
    } else {
        0
    };

    let mut recommendations = Vec::new();

    if disabled_rules > 0 {
        recommendations.push(format!(
            "存在 {} 条禁用规则，建议清理以降低规则表大小",
            disabled_rules
        ));
    }

    if worst_case > 200 {
        recommendations.push("存在极高开销的规则，建议拆分或优化匹配条件".to_string());
    }

    let cidr_rules = policies.iter().filter(|p| {
        p.source.cidr.is_some() || p.destination.cidr.is_some()
    }).count();
    if cidr_rules > 5 {
        recommendations.push(format!(
            "存在 {} 条 CIDR 匹配规则，建议使用 IP 集合优化",
            cidr_rules
        ));
    }

    if allow_rules > deny_rules * 2 {
        recommendations.push("Allow 规则数量远大于 Deny 规则，考虑调整默认策略为 Deny".to_string());
    }

    if enabled_rules > 50 {
        recommendations.push(format!(
            "启用规则数量达到 {} 条，建议合并相似规则以降低匹配开销",
            enabled_rules
        ));
    }

    netpolicy_common::ComplexityReport {
        total_rules,
        enabled_rules,
        disabled_rules,
        allow_rules,
        deny_rules,
        total_complexity_score: total_complexity,
        average_complexity,
        worst_case_lookups: worst_case,
        estimated_cycles_per_packet,
        rule_complexities,
        recommendations,
    }
}

fn analyze_single_rule(policy: &netpolicy_common::NetworkPolicy) -> (u64, Vec<String>, u64) {
    let mut score: u64 = 10;
    let mut factors = Vec::new();

    if policy.source.ip_address.is_some() {
        score += 10;
        factors.push("源IP精确匹配".to_string());
    }
    if policy.source.cidr.is_some() {
        score += 30;
        factors.push("源CIDR匹配".to_string());
    }
    if policy.source.node_id.is_some() {
        score += 15;
        factors.push("源节点匹配".to_string());
    }

    if policy.destination.ip_address.is_some() {
        score += 10;
        factors.push("目的IP精确匹配".to_string());
    }
    if policy.destination.cidr.is_some() {
        score += 30;
        factors.push("目的CIDR匹配".to_string());
    }
    if policy.destination.node_id.is_some() {
        score += 15;
        factors.push("目的节点匹配".to_string());
    }

    if policy.protocol != netpolicy_common::Protocol::Any {
        score += 5;
        factors.push("协议匹配".to_string());
    }

    if policy.port.is_some() {
        score += 5;
        factors.push("端口匹配".to_string());
    }

    if !policy.enabled {
        score = 5;
        factors.clear();
        factors.push("已禁用".to_string());
    }

    let estimated_cycles = score * 15;

    (score, factors, estimated_cycles)
}
