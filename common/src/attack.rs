use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttackType {
    HttpDDoS,
    PortScan,
    SynFlood,
    UdpFlood,
    IcmpFlood,
}

impl AttackType {
    pub fn display_name(&self) -> &'static str {
        match self {
            AttackType::HttpDDoS => "HTTP DDoS",
            AttackType::PortScan => "端口扫描",
            AttackType::SynFlood => "SYN Flood",
            AttackType::UdpFlood => "UDP Flood",
            AttackType::IcmpFlood => "ICMP Flood",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            AttackType::HttpDDoS => "大量 HTTP 请求淹没目标服务器",
            AttackType::PortScan => "扫描目标主机的开放端口",
            AttackType::SynFlood => "TCP SYN 包洪水攻击",
            AttackType::UdpFlood => "UDP 包洪水攻击",
            AttackType::IcmpFlood => "ICMP (ping) 洪水攻击",
        }
    }

    pub fn default_port(&self) -> Option<u16> {
        match self {
            AttackType::HttpDDoS => Some(80),
            AttackType::PortScan => None,
            AttackType::SynFlood => None,
            AttackType::UdpFlood => Some(53),
            AttackType::IcmpFlood => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackConfig {
    pub attack_type: AttackType,
    pub source_node_id: Uuid,
    pub target_node_id: Uuid,
    pub target_ip: IpAddr,
    pub packets_per_second: u32,
    pub duration_seconds: u32,
    pub target_port: Option<u16>,
    pub port_range: Option<(u16, u16)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttackStatus {
    Idle,
    Running,
    Stopped,
    Completed,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackState {
    pub status: AttackStatus,
    pub current_attack: Option<AttackConfig>,
    pub packets_sent: u64,
    pub packets_blocked: u64,
    pub packets_allowed: u64,
    pub start_time: Option<chrono::DateTime<chrono::Utc>>,
    pub end_time: Option<chrono::DateTime<chrono::Utc>>,
    pub error_message: Option<String>,
}

impl Default for AttackState {
    fn default() -> Self {
        Self {
            status: AttackStatus::Idle,
            current_attack: None,
            packets_sent: 0,
            packets_blocked: 0,
            packets_allowed: 0,
            start_time: None,
            end_time: None,
            error_message: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackEvent {
    pub id: Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub attack_type: AttackType,
    pub source_ip: IpAddr,
    pub dest_ip: IpAddr,
    pub source_port: Option<u16>,
    pub dest_port: Option<u16>,
    pub blocked: bool,
    pub matched_policy_id: Option<Uuid>,
    pub source_node_id: Option<Uuid>,
    pub dest_node_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplexityReport {
    pub total_rules: usize,
    pub enabled_rules: usize,
    pub disabled_rules: usize,
    pub allow_rules: usize,
    pub deny_rules: usize,
    pub total_complexity_score: u64,
    pub average_complexity: f64,
    pub worst_case_lookups: u64,
    pub estimated_cycles_per_packet: u64,
    pub rule_complexities: Vec<RuleComplexity>,
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleComplexity {
    pub rule_id: Uuid,
    pub rule_name: String,
    pub complexity_score: u64,
    pub factors: Vec<String>,
    pub estimated_cycles: u64,
    pub performance_category: PerformanceCategory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PerformanceCategory {
    Low,
    Medium,
    High,
    Critical,
}

impl PerformanceCategory {
    pub fn display_name(&self) -> &'static str {
        match self {
            PerformanceCategory::Low => "低开销",
            PerformanceCategory::Medium => "中等开销",
            PerformanceCategory::High => "高开销",
            PerformanceCategory::Critical => "极高开销",
        }
    }

    pub fn color(&self) -> &'static str {
        match self {
            PerformanceCategory::Low => "#10b981",
            PerformanceCategory::Medium => "#f59e0b",
            PerformanceCategory::High => "#ef4444",
            PerformanceCategory::Critical => "#dc2626",
        }
    }
}
