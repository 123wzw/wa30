// SPDX-License-Identifier: MIT
// eBPF kprobe program for network packet filtering

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

#define ETH_P_IP    0x0800
#define ETH_P_IPV6  0x86DD
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_ICMP 1

#define ACTION_ALLOW 0
#define ACTION_DENY  1
#define MAX_POLICIES 1024
#define EVENT_BUFFER_SIZE 4096

struct policy_key {
    __u32 source_ip;
    __u32 dest_ip;
    __u16 source_port;
    __u16 dest_port;
    __u8 protocol;
};

struct policy_entry {
    __u8 action;
    __u8 enabled;
    __u32 policy_id_high;
    __u32 policy_id_low;
};

struct packet_event {
    __u64 timestamp;
    __u32 source_ip;
    __u32 dest_ip;
    __u16 source_port;
    __u16 dest_port;
    __u8 protocol;
    __u8 action;
    __u32 payload_size;
    __u32 policy_id_high;
    __u32 policy_id_low;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_POLICIES);
    __type(key, struct policy_key);
    __type(value, struct policy_entry);
} policy_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
    __uint(max_entries, 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static inline __u8 extract_protocol(struct sk_buff *skb) {
    struct ethhdr *eth;
    struct iphdr *ip;
    __u16 h_proto;
    void *data, *data_end;

    data = (void *)(long)skb->data;
    data_end = (void *)(long)skb->data_end;

    if (data + sizeof(struct ethhdr) > data_end)
        return 0;

    eth = data;
    h_proto = bpf_ntohs(eth->h_proto);

    if (h_proto != ETH_P_IP)
        return 0;

    if (data + sizeof(struct ethhdr) + sizeof(struct iphdr) > data_end)
        return 0;

    ip = data + sizeof(struct ethhdr);
    return ip->protocol;
}

static inline void extract_ports(struct sk_buff *skb, __u8 protocol,
                                  __u16 *sport, __u16 *dport) {
    struct tcphdr *tcp;
    struct udphdr *udp;
    void *data, *data_end;
    __u32 ip_hdr_len;

    data = (void *)(long)skb->data;
    data_end = (void *)(long)skb->data_end;
    ip_hdr_len = sizeof(struct ethhdr) + sizeof(struct iphdr);

    if (data + ip_hdr_len > data_end)
        return;

    if (protocol == IPPROTO_TCP) {
        if (data + ip_hdr_len + sizeof(struct tcphdr) > data_end)
            return;
        tcp = data + ip_hdr_len;
        *sport = bpf_ntohs(tcp->source);
        *dport = bpf_ntohs(tcp->dest);
    } else if (protocol == IPPROTO_UDP) {
        if (data + ip_hdr_len + sizeof(struct udphdr) > data_end)
            return;
        udp = data + ip_hdr_len;
        *sport = bpf_ntohs(udp->source);
        *dport = bpf_ntohs(udp->dest);
    }
}

static inline __u32 hash_policy_key(__u32 src_ip, __u32 dst_ip,
                                     __u16 sport, __u16 dport, __u8 proto) {
    __u32 hash = src_ip ^ dst_ip;
    hash ^= (sport << 16) | dport;
    hash ^= proto;
    return hash;
}

SEC("kprobe/tcp_v4_rcv")
int BPF_KPROBE(tcp_v4_rcv_hook, struct sk_buff *skb) {
    struct iphdr *ip;
    struct ethhdr *eth;
    __u16 sport = 0, dport = 0;
    __u32 saddr, daddr;
    __u8 protocol;
    struct policy_key key = {};
    struct policy_entry *policy;
    struct packet_event event = {};
    __u32 cpu = bpf_get_smp_processor_id();

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    if (data + sizeof(struct ethhdr) + sizeof(struct iphdr) > data_end)
        return 0;

    eth = data;
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return 0;

    ip = data + sizeof(struct ethhdr);
    saddr = ip->saddr;
    daddr = ip->daddr;
    protocol = ip->protocol;

    extract_ports(skb, protocol, &sport, &dport);

    key.source_ip = saddr;
    key.dest_ip = daddr;
    key.source_port = sport;
    key.dest_port = dport;
    key.protocol = protocol;

    policy = bpf_map_lookup_elem(&policy_map, &key);

    event.timestamp = bpf_ktime_get_ns();
    event.source_ip = saddr;
    event.dest_ip = daddr;
 event.source_port = sport;
    event.dest_port = dport;
    event.protocol = protocol;
    event.payload_size = skb->len;

    if (policy && policy->enabled) {
        event.action = policy->action;
        event.policy_id_high = policy->policy_id_high;
        event.policy_id_low = policy->policy_id_low;
    } else {
        event.action = ACTION_ALLOW;
    }

    bpf_perf_event_output(skb, &events, cpu, &event, sizeof(event));

    __u32 stat_key = 0;
    __u64 *count = bpf_map_lookup_elem(&stats, &stat_key);
    if (count) {
        __sync_fetch_and_add(count, 1);
    }

    return 0;
}

SEC("kprobe/ip_forward")
int BPF_KPROBE(ip_forward_hook, struct sk_buff *skb) {
    struct iphdr *ip;
    struct ethhdr *eth;
    __u16 sport = 0, dport = 0;
    __u32 saddr, daddr;
    __u8 protocol;
    struct policy_key key = {};
    struct policy_entry *policy;
    struct packet_event event = {};
    __u32 cpu = bpf_get_smp_processor_id();

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    if (data + sizeof(struct ethhdr) + sizeof(struct iphdr) > data_end)
        return 0;

    eth = data;
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return 0;

    ip = data + sizeof(struct ethhdr);
    saddr = ip->saddr;
    daddr = ip->daddr;
    protocol = ip->protocol;

    extract_ports(skb, protocol, &sport, &dport);

    key.source_ip = saddr;
    key.dest_ip = daddr;
    key.source_port = sport;
    key.dest_port = dport;
    key.protocol = protocol;

    policy = bpf_map_lookup_elem(&policy_map, &key);

    event.timestamp = bpf_ktime_get_ns();
    event.source_ip = saddr;
    event.dest_ip = daddr;
    event.source_port = sport;
    event.dest_port = dport;
    event.protocol = protocol;
    event.payload_size = skb->len;

    if (policy && policy->enabled) {
        event.action = policy->action;
        event.policy_id_high = policy->policy_id_high;
        event.policy_id_low = policy->policy_id_low;
    } else {
        event.action = ACTION_ALLOW;
    }

    bpf_perf_event_output(skb, &events, cpu, &event, sizeof(event));

    return 0;
}

char _license[] SEC("license") = "GPL";
