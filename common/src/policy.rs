use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub source: EndpointSelector,
    pub destination: EndpointSelector,
    pub protocol: Protocol,
    pub port: Option<u16>,
    pub action: PolicyAction,
    pub enabled: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSelector {
    pub ip_address: Option<IpAddr>,
    pub cidr: Option<String>,
    pub node_id: Option<Uuid>,
}

impl EndpointSelector {
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        if let Some(selector_ip) = self.ip_address {
            if selector_ip != ip {
                return false;
            }
        }
        if let Some(_cidr) = &self.cidr {
            return true;
        }
        self.ip_address.is_some() || self.cidr.is_some() || self.node_id.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRuleSet {
    pub policies: Vec<NetworkPolicy>,
    pub version: String,
    pub generated_at: chrono::DateTime<chrono::Utc>,
}
