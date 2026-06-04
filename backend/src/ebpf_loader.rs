use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use chrono::Utc;
use netpolicy_common::{NetworkPolicy, PacketEvent, PacketInfo, PolicyAction, Protocol};
use uuid::Uuid;

use crate::state::AppState;

#[derive(Debug, thiserror::Error)]
pub enum EbpfError {
    #[error("Insufficient permissions: must run as root (UID 0)")]
    InsufficientPermissions,

    #[error("Kernel version {0} is too old, requires 5.8 or later")]
    KernelVersionTooOld(String),

    #[error("BPF object file not found or invalid: {0}")]
    InvalidBpfObject(String),

    #[error("Failed to load BPF program: {0}")]
    ProgramLoadError(String),

    #[error("Failed to attach kprobe to {0}: {1}")]
    KprobeAttachError(String, String),

    #[error("Invalid policy parameter: {0}")]
    InvalidPolicyParameter(String),

    #[error("eBPF feature not compiled in")]
    FeatureNotEnabled,

    #[error("BPF map operation failed: {0}")]
    MapOperationFailed(String),

    #[error("Initialization error: {0}")]
    InitializationError(String),
}

fn check_permissions() -> Result<(), EbpfError> {
    #[cfg(target_os = "linux")]
    {
        let uid = unsafe { libc::getuid() };
        if uid != 0 {
            return Err(EbpfError::InsufficientPermissions);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        return Err(EbpfError::InitializationError(
            "eBPF is only supported on Linux".to_string(),
        ));
    }
    Ok(())
}

fn check_kernel_version() -> Result<(), EbpfError> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(uts) = nix::sys::utsname::uname() {
            let release = uts.release().to_string_lossy();
            let parts: Vec<&str> = release.split('.').collect();
            if parts.len() >= 2 {
                if let (Ok(major), Ok(minor)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
                    if major < 5 || (major == 5 && minor < 8) {
                        return Err(EbpfError::KernelVersionTooOld(release.to_string()));
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_policy(policy: &NetworkPolicy) -> Result<(), EbpfError> {
    if policy.source.ip_address.is_none() {
        return Err(EbpfError::InvalidPolicyParameter(
            "Source IP address is required for eBPF enforcement".to_string(),
        ));
    }
    if policy.destination.ip_address.is_none() {
        return Err(EbpfError::InvalidPolicyParameter(
            "Destination IP address is required for eBPF enforcement".to_string(),
        ));
    }

    let src_ip = policy.source.ip_address.unwrap();
    let dst_ip = policy.destination.ip_address.unwrap();

    if !matches!(src_ip, IpAddr::V4(_)) {
        return Err(EbpfError::InvalidPolicyParameter(
            "Only IPv4 addresses are currently supported for source".to_string(),
        ));
    }
    if !matches!(dst_ip, IpAddr::V4(_)) {
        return Err(EbpfError::InvalidPolicyParameter(
            "Only IPv4 addresses are currently supported for destination".to_string(),
        ));
    }

    if let Some(port) = policy.port {
        if port == 0 {
            return Err(EbpfError::InvalidPolicyParameter(
                "Port 0 is not a valid port number".to_string(),
            ));
        }
    }

    Ok(())
}

#[cfg(feature = "ebpf")]
pub async fn start_ebpf(state: Arc<AppState>) -> Result<(), EbpfError> {
    use aya::{
        include_bytes_aligned,
        maps::{perf::AsyncPerfEventArray, HashMap},
        programs::KProbe,
        Bpf,
    };
    use bytes::BytesMut;
    use std::sync::Mutex;

    tracing::info!("Starting eBPF initialization...");

    if let Err(e) = check_permissions() {
        tracing::error!("Permission check failed: {}", e);
        return Err(e);
    }

    if let Err(e) = check_kernel_version() {
        tracing::warn!("Kernel version check warning: {}", e);
    }

    let bpf_bytes = match include_bytes_aligned!("../../target/ebpf/netfilter.bpf.o") {
        bytes => bytes,
    };

    let mut bpf = match Bpf::load(bpf_bytes) {
        Ok(bpf) => bpf,
        Err(e) => {
            tracing::error!("Failed to load BPF object: {}", e);
            return Err(EbpfError::InvalidBpfObject(e.to_string()));
        }
    };

    match aya_log::BpfLogger::init(&mut bpf) {
        Ok(_) => tracing::info!("BPF logger initialized successfully"),
        Err(e) => tracing::warn!("Failed to initialize BPF logger (continuing anyway): {}", e),
    }

    let tcp_program = match bpf.program_mut("tcp_v4_rcv_hook") {
        Some(prog) => prog,
        None => {
            let err = EbpfError::ProgramLoadError(
                "Program 'tcp_v4_rcv_hook' not found in BPF object".to_string(),
            );
            tracing::error!("{}", err);
            return Err(err);
        }
    };

    let tcp_kprobe: &mut KProbe = match tcp_program.try_into() {
        Ok(prog) => prog,
        Err(e) => {
            let err = EbpfError::ProgramLoadError(format!(
                "Failed to cast tcp_v4_rcv_hook to KProbe: {}",
                e
            ));
            tracing::error!("{}", err);
            return Err(err);
        }
    };

    if let Err(e) = tcp_kprobe.load() {
        let err = EbpfError::ProgramLoadError(format!("Failed to load tcp_v4_rcv_hook: {}", e));
        tracing::error!("{}", err);
        return Err(err);
    }

    if let Err(e) = tcp_kprobe.attach("tcp_v4_rcv", 0) {
        let err = EbpfError::KprobeAttachError("tcp_v4_rcv".to_string(), e.to_string());
        tracing::error!("{}", err);
        return Err(err);
    }
    tracing::info!("Successfully attached kprobe to tcp_v4_rcv");

    let ip_program = match bpf.program_mut("ip_forward_hook") {
        Some(prog) => prog,
        None => {
            tracing::warn!("Program 'ip_forward_hook' not found, skipping");
            return Ok(());
        }
    };

    let ip_kprobe: &mut KProbe = match ip_program.try_into() {
        Ok(prog) => prog,
        Err(e) => {
            tracing::warn!("Failed to cast ip_forward_hook to KProbe: {}", e);
            return Ok(());
        }
    };

    if let Err(e) = ip_kprobe.load() {
        tracing::warn!("Failed to load ip_forward_hook: {}", e);
        return Ok(());
    }

    if let Err(e) = ip_kprobe.attach("ip_forward", 0) {
        tracing::warn!("Failed to attach kprobe to ip_forward: {}", e);
    } else {
        tracing::info!("Successfully attached kprobe to ip_forward");
    }

    let perf_array = match bpf.map_mut("events") {
        Some(map) => match AsyncPerfEventArray::try_from(map) {
            Ok(arr) => arr,
            Err(e) => {
                let err = EbpfError::MapOperationFailed(format!(
                    "Failed to create perf event array: {}",
                    e
                ));
                tracing::error!("{}", err);
                return Err(err);
            }
        },
        None => {
            let err = EbpfError::MapOperationFailed("Events map not found".to_string());
            tracing::error!("{}", err);
            return Err(err);
        }
    };

    lazy_static::lazy_static! {
        static ref BPF_HANDLE: Mutex<Option<Bpf>> = Mutex::new(None);
    }

    *BPF_HANDLE.lock().unwrap() = Some(bpf);

    let cpus = aya::util::online_cpus().map(|v| v.len()).unwrap_or(1);
    tracing::info!("Setting up perf event buffers for {} CPUs", cpus);

    for cpu_id in 0..cpus {
        let state = state.clone();
        let mut buf = match perf_array.open(cpu_id as u32, None) {
            Ok(buf) => buf,
            Err(e) => {
                tracing::warn!("Failed to open perf buffer for CPU {}: {}", cpu_id, e);
                continue;
            }
        };

        tokio::spawn(async move {
            let mut buffers = (0..10)
                .map(|_| BytesMut::with_capacity(4096))
                .collect::<Vec<_>>();

            loop {
                match buf.read_events(&mut buffers).await {
                    Ok(events) => {
                        for i in 0..events.read {
                            let buf = &buffers[i].as_ref();
                            if buf.len() >= std::mem::size_of::<BpfPacketEvent>() {
                                let event = unsafe {
                                    std::ptr::read_unaligned(
                                        buf.as_ptr() as *const BpfPacketEvent,
                                    )
                                };

                                let packet_event = convert_bpf_event(&event);
                                state.add_event(packet_event);
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!("Perf buffer read error on CPU {}: {}", cpu_id, e);
                        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
                    }
                }
            }
        });
    }

    tracing::info!("eBPF initialization completed successfully");
    Ok(())
}

#[cfg(feature = "ebpf")]
pub async fn update_bpf_maps(
    _state: &Arc<AppState>,
    policies: &[NetworkPolicy],
) -> Result<(), EbpfError> {
    use aya::maps::HashMap;
    use aya::Bpf;
    use std::sync::Mutex;

    lazy_static::lazy_static! {
        static ref BPF_HANDLE: Mutex<Option<Bpf>> = Mutex::new(None);
    }

    let mut bpf_guard = BPF_HANDLE.lock().unwrap();
    let bpf = match bpf_guard.as_mut() {
        Some(bpf) => bpf,
        None => {
            tracing::warn!("BPF not loaded, skipping map update");
            return Ok(());
        }
    };

    let policy_map = match bpf.map_mut("policy_map") {
        Some(map) => match HashMap::<_, PolicyKey, PolicyEntry>::try_from(map) {
            Ok(m) => m,
            Err(e) => {
                return Err(EbpfError::MapOperationFailed(format!(
                    "Failed to access policy_map: {}",
                    e
                )))
            }
        },
        None => {
            return Err(EbpfError::MapOperationFailed(
                "policy_map not found".to_string(),
            ))
        }
    };

    if let Err(e) = policy_map.clear() {
        tracing::warn!("Failed to clear policy map: {}", e);
    }

    let mut applied_count = 0;
    let mut skipped_count = 0;

    for policy in policies.iter().filter(|p| p.enabled) {
        if let Err(e) = validate_policy(policy) {
            tracing::warn!("Skipping invalid policy {}: {}", policy.id, e);
            skipped_count += 1;
            continue;
        }

        if let (Some(IpAddr::V4(src_v4)), Some(IpAddr::V4(dst_v4))) =
            (policy.source.ip_address, policy.destination.ip_address)
        {
            let key = PolicyKey {
                source_ip: u32::from(src_v4),
                dest_ip: u32::from(dst_v4),
                source_port: 0,
                dest_port: policy.port.unwrap_or(0),
                protocol: match policy.protocol {
                    Protocol::Tcp => 6,
                    Protocol::Udp => 17,
                    Protocol::Icmp => 1,
                    Protocol::Any => 0,
                },
            };

            let (high, low) = uuid_to_u64_pair(policy.id);

            let entry = PolicyEntry {
                action: match policy.action {
                    PolicyAction::Allow => 0,
                    PolicyAction::Deny => 1,
                },
                enabled: 1,
                policy_id_high: high,
                policy_id_low: low,
            };

            match policy_map.insert(key, entry, 0) {
                Ok(_) => applied_count += 1,
                Err(e) => {
                    tracing::warn!("Failed to insert policy {}: {}", policy.id, e);
                    skipped_count += 1;
                }
            }
        }
    }

    tracing::info!(
        "Policy map update complete: {} applied, {} skipped",
        applied_count,
        skipped_count
    );
    Ok(())
}

#[cfg(feature = "ebpf")]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct BpfPacketEvent {
    timestamp: u64,
    source_ip: u32,
    dest_ip: u32,
    source_port: u16,
    dest_port: u16,
    protocol: u8,
    action: u8,
    payload_size: u32,
    policy_id_high: u32,
    policy_id_low: u32,
}

#[cfg(feature = "ebpf")]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PolicyKey {
    source_ip: u32,
    dest_ip: u32,
    source_port: u16,
    dest_port: u16,
    protocol: u8,
}

#[cfg(feature = "ebpf")]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct PolicyEntry {
    action: u8,
    enabled: u8,
    policy_id_high: u32,
    policy_id_low: u32,
}

#[cfg(feature = "ebpf")]
fn convert_bpf_event(event: &BpfPacketEvent) -> PacketEvent {
    let src_ip = Ipv4Addr::from(event.source_ip);
    let dst_ip = Ipv4Addr::from(event.dest_ip);

    let protocol = match event.protocol {
        6 => Protocol::Tcp,
        17 => Protocol::Udp,
        1 => Protocol::Icmp,
        _ => Protocol::Any,
    };

    let policy_id = u64_pair_to_uuid(event.policy_id_high, event.policy_id_low);

    let info = PacketInfo {
        timestamp: Utc::now(),
        source_ip: IpAddr::V4(src_ip),
        dest_ip: IpAddr::V4(dst_ip),
        source_port: if event.source_port > 0 {
            Some(event.source_port)
        } else {
            None
        },
        dest_port: if event.dest_port > 0 {
            Some(event.dest_port)
        } else {
            None
        },
        protocol,
        payload_size: event.payload_size,
        matched_policy_id: if policy_id != Uuid::nil() {
            Some(policy_id)
        } else {
            None
        },
        source_node_id: None,
        dest_node_id: None,
    };

    match event.action {
        0 => PacketEvent::Allowed(info),
        1 => PacketEvent::Denied(info),
        _ => PacketEvent::Captured(info),
    }
}

#[cfg(not(feature = "ebpf"))]
pub async fn start_ebpf(_state: Arc<AppState>) -> Result<(), EbpfError> {
    tracing::info!("eBPF feature disabled at compile time, skipping BPF initialization");
    Ok(())
}

#[cfg(not(feature = "ebpf"))]
pub async fn update_bpf_maps(
    _state: &Arc<AppState>,
    _policies: &[NetworkPolicy],
) -> Result<(), EbpfError> {
    Ok(())
}

fn uuid_to_u64_pair(uuid: Uuid) -> (u32, u32) {
    let bytes = uuid.as_bytes();
    let high = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let low = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    (high, low)
}

fn u64_pair_to_uuid(high: u32, low: u32) -> Uuid {
    let high_bytes = high.to_be_bytes();
    let low_bytes = low.to_be_bytes();
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&high_bytes);
    bytes[4..8].copy_from_slice(&low_bytes);
    Uuid::from_bytes(bytes)
}

pub fn get_ebpf_status() -> EbpfStatus {
    EbpfStatus {
        enabled: cfg!(feature = "ebpf"),
        supported: cfg!(target_os = "linux"),
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct EbpfStatus {
    pub enabled: bool,
    pub supported: bool,
}
