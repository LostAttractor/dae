// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>

// +build ignore

// Disable implicit CO-RE from vmlinux.h to bypass bad relocation.
// Note: Previously misattributed to GCC 15 DTE. The actual root cause is that
// pahole fails to parse DWARF5 debug info correctly, which strips UAPI structs
// from the generated BTF.
// Workaround for implicit CO-RE: compile kernel with CONFIG_DEBUG_INFO_DWARF4=y.
// However, it is highly recommended to keep this macro defined, as it still
// significantly improves overall compatibility across different environments.
#define BPF_NO_PRESERVE_ACCESS_INDEX 1

#include "headers/errno-base.h"
#include "headers/if_ether_defs.h"
#include "headers/pkt_cls_defs.h"
#include "headers/socket_defs.h"
#include "headers/upai_in6_defs.h"
#include "vmlinux_include.h"

#include "headers/bpf_core_read.h"
#include "headers/bpf_endian.h"
#include "headers/bpf_helpers.h"

extern void *bpf_cast_to_kern_ctx(void *ctx) __ksym;

#include "bridge.h"
#include "routing_abi.h"

// #define __DEBUG_ROUTING
// #define __PRINT_ROUTING_RESULT
// #define __DEBUG
// #define __UNROLL_ROUTE_LOOP

#ifndef __DEBUG
#undef bpf_printk
#define bpf_printk(...) ((void)0)
#endif

#define IPV6_BYTE_LENGTH 16
#define TASK_COMM_LEN 16

#define PACKET_HOST 0
#define PACKET_OTHERHOST 3

#define NOWHERE_IFINDEX 0
#define BPF_F_CURRENT_NETNS (-1L)
#define CLOCK_MONOTONIC 1

/* Internal layout and metadata limits are not workload tuning parameters. */
#define MAX_LPM_SIZE 2048000
#define MAX_API_CLIENT_NUM 1024

#define MAX_LPM_NUM (MAX_MATCH_SET_LEN + 8)

/* Build-time capacities and their defaults are supplied by Make. */
#if MAX_DST_MAPPING_NUM < 1 || MAX_DST_MAPPING_NUM_UDP < 1 || \
    MAX_UDP_ROUTING_CACHE_NUM < 1 || MAX_DOMAIN_ROUTING_NUM < 1
#error "BPF map capacities must be positive"
#endif
#define MAX_ARG_LEN 128

#define IPV6_MAX_EXTENSIONS 8

#define ipv6_optlen(p) (((p)+1) << 3)

#define UDP_CONN_STATE_TIMEOUT_S 300
/* Unanswered inbound flows live within an answer's latency; this only bounds
 * how fast a flood can cycle them. */
#define UDP_INBOUND_PENDING_NUM 16384
#define INBOUND_TCP_HANDSHAKE_TIMEOUT_S 60
#define NSEC_PER_SEC 1000000000ULL
#define UDP_ROUTING_CACHE_TTL_NS (60ULL * 1000 * 1000 * 1000)

#define NDP_REDIRECT 137

/* cb[0] of a reply dae relays back from the dae0 pair, until the reply path. */
#define DAE_REPLY_MARK 0xdae0dae0

// Param keys:
static const __u32 zero_key;

// Outbound Connectivity Map:

struct outbound_connectivity_query {
	__u8 outbound;
	__u8 l4proto;
	__u8 ipversion;
};

struct outbound_connectivity {
	__u32 state; // enum outbound_connectivity_state
	/* Token stamped on the group's direct fallback flows; zero when no
	 * connection policy can end the fallback generation. */
	__u32 fallback;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct outbound_connectivity_query);
	__type(value, struct outbound_connectivity);
	__uint(max_entries, 256 * 2 * 2); // outbound * l4proto * ipversion
} outbound_connectivity_map SEC(".maps");

/* Runtime-private live leases are shared by its configuration generations.
 * Userspace deletes a token when its generation ends; degraded flows stamped
 * with it are then interrupted like flows of a changed device route. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, __u8);
	__uint(max_entries, 256 * 2 * 2 * 2); // both generations during a reload
} fallback_lease_map SEC(".maps");

/* Persist issuance, not liveness: a restarted runtime cannot revive old grants. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} fallback_sequence_map SEC(".maps");

// Sockmap:
struct {
	__uint(type, BPF_MAP_TYPE_SOCKMAP);
	__type(key, __u32); // 0 is tcp, 1 is udp.
	__type(value, __u64); // fd of socket.
	__uint(max_entries, 2);
} listen_socket_map SEC(".maps");

union ip6 {
	__u8 u6_addr8[16];
	__be16 u6_addr16[8];
	__be32 u6_addr32[4];
	__be64 u6_addr64[2];
};

struct redirect_tuple {
	union ip6 sip;
	union ip6 dip;
};

/* Explicit padding: entries are compared as whole words. */
struct redirect_entry {
	__u32 ifindex;
	__u8 smac[6];
	__u8 dmac[6];
	__u8 from_wan;
	__u8 padding[3];
};

_Static_assert(sizeof(struct redirect_entry) == 20, "redirect entry has no implicit padding");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct redirect_tuple);
	__type(value, struct redirect_entry);
	__uint(max_entries, 65536);
} redirect_track SEC(".maps");
// 7.86 MB

struct tuples_key {
	union ip6 sip;
	union ip6 dip;
	__u16 sport;
	__u16 dport;
	__u8 l4proto;
};

struct tuples {
	struct tuples_key five;
	__u8 dscp;
};

/* The destination is deliberately absent: one source owns one decision. */
struct udp_routing_cache_key {
	union ip6 sip;
	__u16 sport;
	__u16 padding[3];
};

enum source_origin {
	SOURCE_UNKNOWN = 0,
	SOURCE_LOCAL = 1,
	SOURCE_LAN = 2,
};

struct udp_binding {
	__u64 route_epoch;
	__u8 mac[6];
	__u8 source_origin;
	__u8 padding;
};

_Static_assert(sizeof(struct udp_binding) == 16, "UDP binding ABI size");

#define FLOW_EXPLICIT_DIRECT 0x80
/* Cached UDP must distinguish a selected route from offline bypass. */
#define FLOW_OBSERVABLE_DIRECT 0x40
_Static_assert(!(L4ProtoType_X & (FLOW_EXPLICIT_DIRECT | FLOW_OBSERVABLE_DIRECT)),
	       "flow flags overlap L4 protocol bits");

/* Shared by TCP tuples and UDP source decisions, with no alignment holes.
 * Process-name predicates use the socket owner storage, not this result.
 * Preserve first-packet metadata: interfaces, DSCP and policies can change
 * mid-lifetime. generation identifies the published rules; route_epoch is
 * the independent per-device connection policy epoch.
 */
struct routing_result {
	__u64 route_epoch;
	__u32 mark;
	__u32 ifindex;
	__u32 profile_id;
	__u8 mac[6];
	__u8 outbound;
	__u8 must;
	__u8 capture_flags;
	__u8 flow_flags; /* L4ProtoType bits and explicit-direct provenance. */
	__u8 dscp;
	__u8 source_origin;
	__u32 physinif;
	__u32 generation;
	__u32 owner_pid;
	__u16 rule_id;
	__u16 padding;
};

struct dns_reply {
	struct tuples_key tuple;
	struct redirect_entry path;
	__u32 padding;
};

struct dns_handoff {
	struct dns_reply reply;
	struct routing_result result;
	__u8 pname[TASK_COMM_LEN];
};

struct cookie_sequence {
	struct bpf_spin_lock lock;
	__u32 padding;
	__u64 value;
};

_Static_assert(sizeof(struct dns_reply) == 64, "DNS reply ABI size");
_Static_assert(sizeof(struct dns_handoff) == 128, "DNS handoff ABI size");

/* Runtime retains these maps across generations; evicted cookies are never reused. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct cookie_sequence);
	__uint(max_entries, 1);
} dns_cookie_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, __u64);
	__type(value, struct dns_handoff);
	__uint(max_entries, 65536);
} dns_handoff_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, __u64);
	__type(value, struct dns_reply);
	__uint(max_entries, 65536);
} dns_reply_map SEC(".maps");

static __always_inline __u64 next_cookie(void *map, __u64 limit)
{
	struct cookie_sequence *counter = bpf_map_lookup_elem(map, &zero_key);
	__u64 cookie = 0;

	if (!counter)
		return 0;
	bpf_spin_lock(&counter->lock);
	if (counter->value < limit)
		cookie = ++counter->value;
	bpf_spin_unlock(&counter->lock);
	return cookie;
}

/* Properties of a kernel-forwarded TCP flow, fixed by its SYN's decision. SYN
 * identity keeps a retransmission's decision apart from tuple reuse. */
struct tcp_flow_state {
	__u64 route_epoch;
	__u32 mark;
	__u32 fallback;
	__be32 syn_seq;
	__u32 explicit_direct;
	/* A distinct map value size rejects pins with the old layout. */
	__u8 traffic_origin;
	__u8 flags;
	__u16 rule_id;
	__u32 sni_pending; /* 1: admitted, 2: a partial ClientHello is buffered */
	__u64 flow_id;
	__u64 start_ns;
	__u64 upload_bytes;
	__u64 download_bytes;
};

struct direct_traffic {
	__u64 upload_bytes;
	__u64 download_bytes;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct direct_traffic);
	__uint(max_entries, 4); /* tcp4, tcp6, udp4, udp6 */
} direct_traffic_map SEC(".maps");

/* Bounded setup mailbox. TCP consumes its entry at accept; UDP snapshots it.
 * Unconsumed entries expire logically and are reclaimed by the LRU. pname is
 * the sending local process, so userspace re-evaluates pname() rules alike. */
struct routing_handoff {
	struct routing_result result;
	__u32 expires;
	__be32 syn_seq;
	__u8 pname[TASK_COMM_LEN];
};

_Static_assert(sizeof(struct tcp_flow_state) == 64, "TCP flow ABI size");
_Static_assert(sizeof(struct outbound_connectivity) == 8, "outbound connectivity ABI size");
_Static_assert(sizeof(struct routing_handoff) == 72, "routing handoff ABI size");

/* cached_until == 0 marks a closing lifetime; fallback contains only a lease. */
struct udp_routing_cache_value {
	struct routing_result result;
	__u64 cached_until;
	struct bpf_timer timer;
	struct bpf_spin_lock lock;
	__u32 fallback;
};

/* Zeroed timer/lock bytes for insertion, without a timer in a per-CPU map. */
struct udp_routing_scratch {
	struct routing_result result;
	__u64 cached_until;
	__u8 zero[sizeof(struct bpf_timer) + sizeof(struct bpf_spin_lock)];
	__u32 fallback;
};

_Static_assert(sizeof(struct routing_result) == 48, "routing result ABI size");
_Static_assert(__builtin_offsetof(struct routing_result, generation) == 36,
	       "routing generation ABI offset");
_Static_assert(sizeof(struct udp_routing_cache_key) == 24, "UDP source key ABI size");
_Static_assert(sizeof(struct udp_routing_cache_value) == 80, "UDP cache value ABI size");
_Static_assert(__builtin_offsetof(struct udp_routing_cache_value, cached_until) == 48,
	       "UDP cache expiry ABI offset");
_Static_assert(sizeof(struct udp_routing_scratch) == sizeof(struct udp_routing_cache_value) &&
	       __builtin_offsetof(struct udp_routing_scratch, fallback) ==
	       __builtin_offsetof(struct udp_routing_cache_value, fallback),
	       "UDP insertion layout mismatch");

struct device_route_state {
	__u64 epoch;
	__u32 updating;
	__u32 padding;
};

struct device_route_table {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(key_size, ETH_ALEN);
	__type(value, struct device_route_state);
	__uint(max_entries, 65536);
};

/* Userspace replaces the table to publish device states together. The slot
 * stays empty until a device has a state, so packets skip the table. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(key_size, sizeof(__u32));
	__uint(max_entries, 1);
	__array(values, struct device_route_table);
} device_routes_map SEC(".maps");

static __always_inline struct device_route_state *device_route(const __u8 *mac)
{
	void *table = bpf_map_lookup_elem(&device_routes_map, &zero_key);

	return table ? bpf_map_lookup_elem(table, mac) : NULL;
}

struct l4_hdr {
	union {
		struct tcphdr tcph;
		struct udphdr udph;
		struct icmp6hdr icmp6h;
	};
};

struct l3_hdr {
	union {
		struct iphdr iph;
		struct ipv6hdr ipv6h;
	};
};

struct dae_param {
	__u32 control_plane_pid;
	__u32 dae0_ifindex;
	__u32 dae0peer_ifindex;
	__u8 dae0peer_mac[6];
	__u8 has_bpf_get_current_task;
	__u8 padding;
};

volatile const struct dae_param PARAM = {};
volatile const __s32 proxy_netns_id = BPF_F_CURRENT_NETNS;

/* Updated only when publishing a control plane; zero disables observation. */
volatile __be16 api_port;
/* Shared by API routing and device exemptions. An unset ingress slot is unrestricted. */
volatile __u32 api_ingress_slot = (__u32)-1;
volatile __u32 api_lpm_slot = (__u32)-1;
volatile __u32 default_routing_profile;
/* Fixed before this generation's programs are attached. */
volatile __u32 routing_generation;
/* Runtime-mutable telemetry controls; zero keeps fast path branch-not-taken. */
volatile __u32 observe_flags;
volatile __u64 observe_flow_since_ns;
volatile __u32 observe_rate_limit;
/* Published per generation; only terminal unexpected exit uses this policy. */
volatile __u32 unexpected_exit_behavior = OUTBOUND_DIRECT;

struct api_client {
	__u64 observed_at;
	__u8 mac[6];
	__u8 link_type; /* enum api_client_link_type */
	__u32 ifindex;
	__u32 physinif;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct tuples_key);
	__type(value, struct api_client);
	__uint(max_entries, MAX_API_CLIENT_NUM);
} api_client_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct tuples_key);
	__type(value, struct routing_handoff);
	__uint(max_entries, 16384);
} routing_tuples_map SEC(".maps");

/* Socket references, not cached ownership: close removes them in the kernel.
 * A full index only costs a namespace lookup; it never rejects a connection. */
struct {
	__uint(type, BPF_MAP_TYPE_SOCKHASH);
	__type(key, struct tuples_key);
	__type(value, __u64);
	__uint(max_entries, 65536);
} tcp_proxy_socket_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct tuples_key);
	__type(value, struct tcp_flow_state);
	__uint(max_entries, MAX_DST_MAPPING_NUM);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} tcp_flow_map SEC(".maps");

/* Share gates across pinned program generations during link replacement. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 1024);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} tcp_handshake_gate_map SEC(".maps");

/* Kernel owns direct and pending decisions. Timers reclaim idle entries;
 * LRU eviction must never silently change the route of an active source. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct udp_routing_cache_key);
	__type(value, struct udp_routing_cache_value);
	__uint(max_entries, MAX_UDP_ROUTING_CACHE_NUM);
} udp_routing_cache_map SEC(".maps");

/* Userspace owns established/pending relay lifetimes. These entries survive
 * kernel decision expiry and are removed only with their endpoint. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct udp_routing_cache_key);
	__type(value, struct udp_binding);
	__uint(max_entries, MAX_UDP_ROUTING_CACHE_NUM);
} udp_bindings_map SEC(".maps");

#include "routing_maps.h"

/* LLVM 15 emits only forward declarations for these inner-map key/value pointers. */
struct {
	struct device_route_state device_value;
	struct http_client_key client_key;
	struct http_client_decision client_value;
	struct inspect_key inspect_key;
	struct inspect_config inspect_value;
} inner_map_layouts SEC(".discard");

/* Keep the LPM lookup key out of the ingress classifier stack frame. */
static __noinline bool is_api_destination_lpm(const struct tuples_key *five)
{
	__u32 slot = api_lpm_slot;
	struct map_lpm_type *table = bpf_map_lookup_elem(&lpm_array_map, &slot);
	struct lpm_key key = { .trie_key.prefixlen = IPV6_BYTE_LENGTH * 8 };

	__builtin_memcpy(key.data, five->dip.u6_addr8, IPV6_BYTE_LENGTH);
	return table && bpf_map_lookup_elem(table, &key);
}

/* One immutable address set feeds API observation and routing. */
static __always_inline bool is_api_destination(const struct tuples_key *five)
{
	__be16 port = api_port;

	if (five->l4proto != IPPROTO_TCP || !port || five->dport != port)
		return false;
	return is_api_destination_lpm(five);
}

struct pid_pname {
	__u32 pid;
	char pname[TASK_COMM_LEN];
};

/* Owner of a local socket, living and dying with the socket itself, kernel
 * sockets such as MPTCP subflows included. The pin keeps other processes'
 * owners across a restart. */
struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct pid_pname);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} socket_owner_map SEC(".maps");

struct udp_conn_state {
	/* Coarse monotonic second of the latest packet in either direction. The
	 * timer reclaims the state once it has been idle for the timeout. */
	__u32 last_seen;
	/* Low bits of the routing generation whose program runs the timer. */
	__u16 generation;
	// For each flow (echo symmetric path), note the original flow direction.
	// Mark as true if traffic go through wan ingress.
	// For traffic from lan that go through wan ingress, dae parse them in lan egress
	bool is_wan_ingress_direction;
	__u8 traffic_origin;

	struct bpf_timer timer;
	__u64 flow_id;
	__u64 start_ns;
	__u64 upload_bytes;
	__u64 download_bytes;
	__u32 mark;
	__u16 rule_id;
	__u8 flags;
	__u8 padding;
	struct bpf_spin_lock lock;
	__u32 reserved;
};

_Static_assert(sizeof(struct udp_conn_state) == 72, "UDP conn state size");

/* Zeroed timer bytes for insertion, without a timer in a per-CPU map. */
struct udp_conn_state_scratch {
	__u32 last_seen;
	__u16 generation;
	bool is_wan_ingress_direction;
	__u8 traffic_origin;
	__u8 timer_zero[sizeof(struct bpf_timer)];
	__u64 flow_id;
	__u64 start_ns;
	__u64 upload_bytes;
	__u64 download_bytes;
	__u32 mark;
	__u16 rule_id;
	__u8 flags;
	__u8 padding;
	__u32 lock_zero;
	__u32 reserved;
};

_Static_assert(sizeof(struct udp_conn_state_scratch) == sizeof(struct udp_conn_state) &&
	       __builtin_offsetof(struct udp_conn_state_scratch, flow_id) ==
	       __builtin_offsetof(struct udp_conn_state, flow_id) &&
	       __builtin_offsetof(struct udp_conn_state_scratch, rule_id) ==
	       __builtin_offsetof(struct udp_conn_state, rule_id),
	       "UDP conn state insertion layout mismatch");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_DST_MAPPING_NUM_UDP);
	__type(key, struct tuples_key);
	__type(value, struct udp_conn_state);
} udp_conn_state_map SEC(".maps");
// 16.78 MB

/* Inbound flows that nobody has answered yet, keyed by reply 5-tuple
 * (local/LAN -> remote). Any remote can send unsolicited packets with a
 * spoofed source, so they wait in bounded LRUs and never enter active flow
 * tables or emit flow_events until the local/LAN endpoint actually answers. */
struct inbound_pending_meta {
	__u32 seen_sec;
	__u32 wan_ifindex;
	__u32 lan_ifindex;
	__u32 flags;
	__u8 nat_daddr[16];
	__be16 nat_dport;
	__u8 mac[6];
};

_Static_assert(sizeof(struct inbound_pending_meta) == 40, "inbound pending ABI size");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, UDP_INBOUND_PENDING_NUM);
	__type(key, struct tuples_key);
	__type(value, struct inbound_pending_meta);
} udp_inbound_pending_map SEC(".maps");

/* Unanswered payload has no routing authority. Keep it separate from the
 * CT-proven direction cache, including the first WAN packet before netfilter. */
struct udp_pending_bytes_key {
	struct tuples_key reply;
	__u32 origin;
	__u32 padding;
};

struct udp_pending_bytes {
	__u64 session;
	__u64 bytes;
	__u32 seen_sec;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, UDP_INBOUND_PENDING_NUM);
	__type(key, struct udp_pending_bytes_key);
	__type(value, struct udp_pending_bytes);
} udp_pending_bytes_map SEC(".maps");

/* LRU values cannot embed a BPF spin lock. Only unanswered datagrams use these. */
struct udp_pending_guard {
	struct bpf_spin_lock lock;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, struct udp_pending_guard);
} udp_pending_guards SEC(".maps");

enum inbound_tcp_phase {
	INBOUND_TCP_WAIT_SYNACK,
	INBOUND_TCP_RECORD_SYNACK,
	INBOUND_TCP_WAIT_ACK,
	INBOUND_TCP_CONFIRMED,
};

struct inbound_tcp_pending {
	struct inbound_pending_meta meta;
	__u64 phase;
	__u32 syn_seq;
	__u32 syn_end_seq;
	__u32 client_next_seq;
	__u32 server_next_seq;
	__u32 physinif;
	__u32 pid;
	__u8 pname[TASK_COMM_LEN];
};

_Static_assert(sizeof(struct inbound_tcp_pending) == 88, "inbound TCP pending ABI size");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, UDP_INBOUND_PENDING_NUM);
	__type(key, struct tuples_key);
	__type(value, struct inbound_tcp_pending);
} inbound_tcp_pending_map SEC(".maps");

/* Established inbound TCP flows, isolated from outbound tcp_flow_map so
 * inbound bursts never evict outbound routing decisions or route_epoch state. */
struct inbound_tcp_flow_state {
	__u64 flow_id;
	__u64 start_ns;
	__u64 upload_bytes;
	__u64 download_bytes;
	__u32 ingress_ifindex;
	__u32 egress_ifindex;
	__u8 traffic_origin;
	__u8 flags;
	__be16 nat_dport;
	__u32 syn_seq;
	__u8 nat_daddr[16];
};

_Static_assert(sizeof(struct inbound_tcp_flow_state) == 64, "inbound TCP flow ABI size");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 32768);
	__type(key, struct tuples_key);
	__type(value, struct inbound_tcp_flow_state);
} inbound_tcp_flow_map SEC(".maps");

/* Configured WAN interfaces, synced by Go alongside WAN TCX links, so
 * lan_egress distinguishes WAN->LAN inbound traffic from LAN<->LAN routing. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, __u8);
	__uint(max_entries, MAX_INTERFACE_NUM);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} wan_ifindex_map SEC(".maps");

struct inbound_probe_key {
	__u32 ifindex;
	__u8 l4proto;
	__u8 reason;
	__u16 padding;
};

struct inbound_probe_value {
	__u64 packets;
	__u64 bytes;
};

_Static_assert(sizeof(struct inbound_probe_key) == 8, "inbound probe key ABI size");
_Static_assert(sizeof(struct inbound_probe_value) == 16, "inbound probe value ABI size");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__type(key, struct inbound_probe_key);
	__type(value, struct inbound_probe_value);
	__uint(max_entries, 1024);
} inbound_probe_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} exited_map SEC(".maps");

/* Registration outlives individual program generations, never the daemon. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} daemon_identity_map SEC(".maps");

/* The preflight child is not the registered daemon. Its kernel TGID is
 * published separately and cleared before the generation becomes active. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} replacement_pid_map SEC(".maps");

static __always_inline bool daemon_pid_registered(__u32 pid)
{
	__u64 *registered = bpf_map_lookup_elem(&daemon_identity_map, &zero_key);

	return pid && registered && *(volatile __u64 *)registered == pid;
}

static __always_inline void unregister_daemon(__u32 pid)
{
	__u64 *registered = bpf_map_lookup_elem(&daemon_identity_map, &zero_key);

	if (pid && registered)
		__sync_val_compare_and_swap(registered, pid, 0);
}

static __always_inline __u8 daemon_status(void)
{
	__u8 *exited = bpf_map_lookup_elem(&exited_map, &zero_key);

	return exited ? *exited : DAEMON_STARTING;
}

static __always_inline bool stopping(void)
{
	return daemon_status() == DAEMON_STOPPING;
}

static __always_inline bool daemon_offline(void)
{
	return daemon_status() != DAEMON_ONLINE;
}

static __always_inline bool route_connectivity_offline(void)
{
	__u8 status = daemon_status();

	return status != DAEMON_ONLINE && status != DAEMON_STOPPING;
}

// Functions:

static __always_inline __u8 ipv4_get_dscp(const struct iphdr *iph)
{
	return (iph->tos & 0xfc) >> 2;
}

static __always_inline __u8 ipv6_get_dscp(const struct ipv6hdr *ipv6h)
{
	return (ipv6h->priority << 2) | (ipv6h->flow_lbl[0] >> 6);
}

static __always_inline void
get_tuples(const struct __sk_buff *skb, struct tuples *tuples,
	   const struct l3_hdr *l3h, const struct l4_hdr *l4h, __u8 l4proto)
{
	__builtin_memset(tuples, 0, sizeof(*tuples));
	tuples->five.l4proto = l4proto;

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		tuples->five.sip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		tuples->five.sip.u6_addr32[3] = l3h->iph.saddr;

		tuples->five.dip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		tuples->five.dip.u6_addr32[3] = l3h->iph.daddr;

		tuples->dscp = ipv4_get_dscp(&l3h->iph);

	} else {
		__builtin_memcpy(&tuples->five.dip, &l3h->ipv6h.daddr,
				 IPV6_BYTE_LENGTH);
		__builtin_memcpy(&tuples->five.sip, &l3h->ipv6h.saddr,
				 IPV6_BYTE_LENGTH);

		tuples->dscp = ipv6_get_dscp(&l3h->ipv6h);
	}
	if (l4proto == IPPROTO_TCP) {
		tuples->five.sport = l4h->tcph.source;
		tuples->five.dport = l4h->tcph.dest;
	} else {
		tuples->five.sport = l4h->udph.source;
		tuples->five.dport = l4h->udph.dest;
	}
}

static __always_inline bool is_extension_header(__u8 nexthdr)
{
	switch (nexthdr) {
	case IPPROTO_HOPOPTS:
	case IPPROTO_ROUTING:
	case IPPROTO_FRAGMENT:
	case IPPROTO_DSTOPTS:
	case IPPROTO_AH:
		return true;
	default:
		return false;
	}
}

enum fragment_state {
	FRAGMENT_NONE,
	FRAGMENT_FIRST,
	FRAGMENT_NONFIRST,
};

struct ipv6_ext_ctx {
	const struct __sk_buff *skb;
	__u32 *offset;
	__u32 packet_end;
	__u8 *nexthdr;
	int result;
	bool seen_ah;
	bool seen_fragment;
	enum fragment_state fragment_state;
};

static int ipv6_ext_step(struct ipv6_ext_ctx *ctx)
{
	__u8 current_nexthdr = *ctx->nexthdr;

	if (*ctx->nexthdr == IPPROTO_NONE)
		return 1;

	if (!is_extension_header(*ctx->nexthdr))
		return 1;

	if (*ctx->offset >= ctx->packet_end) {
		ctx->result = -EFAULT;
		return 1;
	}

	int ret = bpf_skb_load_bytes(ctx->skb, *ctx->offset, ctx->nexthdr,
					 sizeof(*ctx->nexthdr));
	if (ret) {
		bpf_printk("not a valid IPv6 packet");
		ctx->result = -EFAULT;
		return 1;
	}
	if (current_nexthdr == IPPROTO_FRAGMENT) {
		__be16 be_frag_off;

		if (ctx->seen_fragment) {
			ctx->result = -EINVAL;
			return 1;
		}
		ctx->seen_fragment = true;
		if (*ctx->offset + sizeof(struct frag_hdr) > ctx->packet_end) {
			ctx->result = -EINVAL;
			return 1;
		}
		ret = bpf_skb_load_bytes(ctx->skb, *ctx->offset + 2, &be_frag_off,
					 sizeof(be_frag_off));
		if (ret) {
			ctx->result = -EFAULT;
			return 1;
		}
		__u16 frag_off = bpf_ntohs(be_frag_off);

		if (frag_off & 0xfff8)
			ctx->fragment_state = FRAGMENT_NONFIRST;
		else if (frag_off & 0x0001)
			ctx->fragment_state = FRAGMENT_FIRST;
		if (frag_off & 0x0006) {
			ctx->result = -EINVAL;
			return 1;
		}
		if ((frag_off & 0x0001) &&
		    ((ctx->packet_end - *ctx->offset - sizeof(struct frag_hdr)) & 7)) {
			ctx->result = -EINVAL;
			return 1;
		}
		/* Non-first fragments do not contain a usable transport header. */
		if (frag_off & 0xfff8) {
			ctx->result = 1;
			return 1;
		}
		*ctx->offset += 8;
		return 0;
	}

	__u8 hdr_ext_len = 0;

	if (*ctx->offset + 2 > ctx->packet_end) {
		ctx->result = -EFAULT;
		return 1;
	}
	ret = bpf_skb_load_bytes(ctx->skb, *ctx->offset + 1, &hdr_ext_len,
				 sizeof(hdr_ext_len));
	if (ret) {
		bpf_printk("not a valid IPv6 packet");
		ctx->result = -EFAULT;
		return 1;
	}

	__u32 extension_len = current_nexthdr == IPPROTO_AH ?
		(hdr_ext_len + 2) * 4 : ipv6_optlen(hdr_ext_len);
	if (current_nexthdr == IPPROTO_AH) {
		if (hdr_ext_len < 1) {
			ctx->result = -EINVAL;
			return 1;
		}
		ctx->seen_ah = true;
	}

	if (*ctx->offset + extension_len > ctx->packet_end) {
		ctx->result = -EFAULT;
		return 1;
	}
	*ctx->offset += extension_len;
	return 0;
}

struct parsed_pkt {
	struct ethhdr ethh;
	__u16 padding;
	struct l3_hdr l3h;
	struct l4_hdr l4h;
	__u32 offset;
	__u32 packet_end;
	__u8 l4proto;
	__u8 fragment_state; /* enum fragment_state */
	__u16 padding2;
};

/* Linear-head fast load for constant offsets; falls back to bpf_skb_load_bytes
 * on nonlinear skbs. Cuts helper calls on the hot L2/L3/L4 parsing path.
 */
static __always_inline int skb_load_const(const struct __sk_buff *skb,
					  const __u32 offset, void *dst,
					  const __u32 len)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + offset + len <= data_end) {
		__builtin_memcpy(dst, data + offset, len);
		return 0;
	}
	return bpf_skb_load_bytes(skb, offset, dst, len);
}

static __noinline int
parse_transport_pkt(const struct __sk_buff *skb, __u32 link_h_len,
		    struct parsed_pkt *pkt)
{
	struct ethhdr *ethh = &pkt->ethh;
	struct l3_hdr *l3h = &pkt->l3h;
	struct l4_hdr *l4h = &pkt->l4h;
	__u32 offset = 0;
	__u32 packet_end = skb->len;
	__u8 l4proto = 0;
	enum fragment_state fragment_state = FRAGMENT_NONE;
	int ret = 0;

	__builtin_memset(l3h, 0, sizeof(*l3h));
	__builtin_memset(l4h, 0, sizeof(*l4h));
	pkt->offset = 0;
	pkt->packet_end = packet_end;
	pkt->l4proto = 0;
	pkt->fragment_state = FRAGMENT_NONE;
	if (link_h_len == ETH_HLEN) {
		if (bpf_skb_load_bytes(skb, offset, ethh, sizeof(struct ethhdr))) {
			bpf_printk("not ethernet packet");
			return 1;
		}
		// Skip ethhdr for next hdr.
		offset += sizeof(struct ethhdr);
	} else {
		__builtin_memset(ethh, 0, sizeof(struct ethhdr));
		ethh->h_proto = skb->protocol;
	}

	if (ethh->h_proto == bpf_htons(ETH_P_IP)) {
		__u32 l3_offset = offset;

		if (bpf_skb_load_bytes(skb, offset, l3h, sizeof(struct iphdr)))
			return -EFAULT;
		__u32 ip_header_len = l3h->iph.ihl * 4;
		__u32 packet_len = bpf_ntohs(l3h->iph.tot_len);
		__u16 frag_off = bpf_ntohs(l3h->iph.frag_off);

		/* BIG TCP uses tot_len=0 before GSO segmentation. Only kernel GSO
		 * metadata permits this encoding; an on-wire zero length is invalid.
		 */
		if (!packet_len && skb->gso_size &&
		    skb->len > l3_offset + 0xffff &&
		    l3h->iph.protocol == IPPROTO_TCP && !(frag_off & 0x3fff))
			packet_len = skb->len - l3_offset;

		if (l3h->iph.version != 4 || l3h->iph.ihl < 5 ||
		    packet_len < ip_header_len || l3_offset + packet_len > skb->len)
			return -EINVAL;
		packet_end = l3_offset + packet_len;

		l4proto = l3h->iph.protocol;
		if (frag_off & 0x1fff)
			fragment_state = FRAGMENT_NONFIRST;
		else if (frag_off & 0x2000)
			fragment_state = FRAGMENT_FIRST;
		if ((frag_off & 0x8000) ||
		    ((frag_off & 0x4000) && (frag_off & 0x3fff)))
			return -EINVAL;
		if ((frag_off & 0x2000) && ((packet_len - ip_header_len) & 7))
			return -EINVAL;
		if (frag_off & 0x1fff) {
			ret = 1;
			goto out;
		}
		// Skip ipv4hdr and options for next hdr.
		offset += ip_header_len;
	} else if (ethh->h_proto == bpf_htons(ETH_P_IPV6)) {
		__u32 l3_offset = offset;

		if (bpf_skb_load_bytes(skb, offset, l3h, sizeof(struct ipv6hdr))) {
			bpf_printk("not a valid IPv6 packet");
			return -EFAULT;
		}
		__u32 payload_offset = l3_offset + sizeof(struct ipv6hdr);
		__u32 payload_len = bpf_ntohs(l3h->ipv6h.payload_len);
		__u32 ip_packet_end = payload_offset + payload_len;
		bool big_tcp = !payload_len && skb->gso_size &&
			skb->len > payload_offset + 0xffff;

		if (big_tcp) {
			ip_packet_end = skb->len;
			/* BIG TCP may carry the kernel's eight-byte Jumbo Payload HBH
			 * header, or have it removed before reaching this hook.
			 */
			if (l3h->ipv6h.nexthdr == IPPROTO_HOPOPTS) {
				struct hop_jumbo_hdr jumbo;

				if (bpf_skb_load_bytes(skb, payload_offset, &jumbo,
						       sizeof(jumbo)) ||
				    jumbo.nexthdr != IPPROTO_TCP || jumbo.hdrlen != 0 ||
				    jumbo.tlv_type != 0xc2 || jumbo.tlv_len != 4 ||
				    bpf_ntohl(jumbo.jumbo_payload_len) != skb->len - payload_offset)
					return -EINVAL;
			}
		}

		if (l3h->ipv6h.version != 6 || ip_packet_end > skb->len)
			return -EINVAL;
		packet_end = ip_packet_end;

		offset = payload_offset;
		__u8 nexthdr = l3h->ipv6h.nexthdr;

		// Skip all extension headers.
		struct ipv6_ext_ctx ext_ctx = {
			.skb = skb,
			.offset = &offset,
			.packet_end = ip_packet_end,
			.nexthdr = &nexthdr,
			.result = 0,
			.seen_ah = false,
			.seen_fragment = false,
			.fragment_state = FRAGMENT_NONE,
		};

		bpf_repeat(IPV6_MAX_EXTENSIONS) {
			if (ipv6_ext_step(&ext_ctx))
				break;
		}
		fragment_state = ext_ctx.fragment_state;
		if (big_tcp && (nexthdr != IPPROTO_TCP ||
				ext_ctx.seen_fragment || ext_ctx.seen_ah))
			return -EINVAL;
		if (ext_ctx.result) {
			ret = ext_ctx.result;
			goto out;
		}
		if (ext_ctx.seen_ah && ext_ctx.fragment_state == FRAGMENT_NONE) {
			ret = 1;
			goto out;
		}

		if (is_extension_header(nexthdr)) {
			bpf_printk("Unexpected hdr or exceeds IPV6_MAX_EXTENSIONS limit");
			return -E2BIG;
		}

		l4proto = nexthdr;
	} else if (ethh->h_proto == bpf_htons(ETH_P_ARP)) {
		struct arphdr arp;

		if (bpf_skb_load_bytes(skb, offset, &arp, sizeof(arp)) ||
		    arp.ar_hln != ETH_ALEN || arp.ar_pln != 4 ||
		    arp.ar_pro != bpf_htons(ETH_P_IP) ||
		    offset + sizeof(arp) + 2 * (ETH_ALEN + 4) > skb->len)
			return -EINVAL;
		ret = 2; /* Valid control protocol, independent of capture policy. */
		goto out;
	} else {
		ret = 1;
		goto out;
	}

	switch (l4proto) {
	case IPPROTO_TCP:
		if (offset + sizeof(struct tcphdr) > packet_end) {
			ret = -EFAULT;
			goto out;
		}
		if (bpf_skb_load_bytes(skb, offset, l4h, sizeof(struct tcphdr))) {
			// Not a complete tcphdr.
			ret = -EFAULT;
			goto out;
		}
		if (l4h->tcph.doff < 5 ||
		    offset + l4h->tcph.doff * 4 > packet_end) {
			ret = -EINVAL;
			goto out;
		}
		offset += l4h->tcph.doff * 4;
		break;
	case IPPROTO_UDP:
		if (offset + sizeof(struct udphdr) > packet_end) {
			ret = -EFAULT;
			goto out;
		}
		if (bpf_skb_load_bytes(skb, offset, l4h, sizeof(struct udphdr))) {
			// Not a complete udphdr.
			ret = -EFAULT;
			goto out;
		}
		if (bpf_ntohs(l4h->udph.len) < sizeof(struct udphdr)) {
			ret = -EINVAL;
			goto out;
		}
		offset += sizeof(struct udphdr);
		break;
	case IPPROTO_ICMP:
		if (ethh->h_proto != bpf_htons(ETH_P_IP) ||
		    offset + sizeof(struct icmphdr) > packet_end) {
			ret = -EINVAL;
			goto out;
		}
		ret = 2;
		goto out;
	case IPPROTO_ICMPV6:
		if (ethh->h_proto != bpf_htons(ETH_P_IPV6)) {
			ret = 1;
			goto out;
		}
		if (offset + sizeof(struct icmp6hdr) > packet_end) {
			ret = -EFAULT;
			goto out;
		}
		if (bpf_skb_load_bytes(skb, offset, l4h, sizeof(struct icmp6hdr))) {
			// Not a complete icmp6hdr.
			ret = -EFAULT;
			goto out;
		}
		break;
	default:
		ret = 1;
		goto out;
	}
out:
	pkt->offset = offset;
	pkt->packet_end = packet_end;
	pkt->l4proto = l4proto;
	pkt->fragment_state = fragment_state;
	return ret;
}

#include "utp.h"

static __always_inline bool
read_quic_varint(const struct __sk_buff *skb, __u32 skb_off, __u32 avail,
		 __u64 *out_val, __u32 *out_len)
{
	__u8 raw[8];

	if (avail < 1 || bpf_skb_load_bytes(skb, skb_off, raw, 1))
		return false;
	switch (raw[0] >> 6) {
	case 0:
		*out_val = raw[0] & 0x3f;
		*out_len = 1;
		return true;
	case 1:
		if (avail < 2 || bpf_skb_load_bytes(skb, skb_off, raw, 2))
			return false;
		*out_val = ((__u64)(raw[0] & 0x3f) << 8) | raw[1];
		*out_len = 2;
		return true;
	case 2:
		if (avail < 4 || bpf_skb_load_bytes(skb, skb_off, raw, 4))
			return false;
		*out_val = ((__u64)(raw[0] & 0x3f) << 24) |
			   ((__u64)raw[1] << 16) |
			   ((__u64)raw[2] << 8) | raw[3];
		*out_len = 4;
		return true;
	default:
		if (avail < 8 || bpf_skb_load_bytes(skb, skb_off, raw, 8))
			return false;
		*out_val = ((__u64)(raw[0] & 0x3f) << 56) |
			   ((__u64)raw[1] << 48) |
			   ((__u64)raw[2] << 40) |
			   ((__u64)raw[3] << 32) |
			   ((__u64)raw[4] << 24) |
			   ((__u64)raw[5] << 16) |
			   ((__u64)raw[6] << 8) | raw[7];
		*out_len = 8;
		return true;
	}
}

/* RFC 9287 §3.1: allow a greased Fixed Bit (0) only for a QUIC v1/v2 Initial
 * carrying a non-zero NEW_TOKEN and valid header/payload length bounds.
 */
static __noinline bool
is_greased_quic_initial(const struct __sk_buff *skb, __u32 offset,
			__u32 payload_len, __u8 dcid_len)
{
	__u32 pos = 6 + dcid_len;

	if (pos >= payload_len)
		return false;
	__u8 scid_len;

	if (bpf_skb_load_bytes(skb, offset + pos, &scid_len, sizeof(scid_len)))
		return false;
	if (scid_len > 20)
		return false;
	pos += 1 + scid_len;
	if (pos >= payload_len)
		return false;

	__u64 token_len = 0;
	__u32 n = 0;

	if (!read_quic_varint(skb, offset + pos, payload_len - pos, &token_len, &n))
		return false;
	pos += n;
	if (token_len == 0 || token_len > payload_len - pos)
		return false;
	pos += (__u32)token_len;
	if (pos >= payload_len)
		return false;

	__u64 pkt_len = 0;

	if (!read_quic_varint(skb, offset + pos, payload_len - pos, &pkt_len, &n))
		return false;
	pos += n;
	/* Minimum Initial payload: 4-byte PN window + 16-byte AEAD tag / HP sample. */
	return pkt_len >= 20 && pkt_len <= payload_len - pos;
}

/* Pre-filter QUIC Long Header Initial/0-RTT packets (RFC 9000 / RFC 9369 / RFC 9287)
 * so UDP HTTP/3 inspection keeps non-QUIC UDP in the eBPF fast path.
 */
static __noinline bool
is_quic_long_header(const struct __sk_buff *skb, const struct parsed_pkt *pkt)
{
	__u32 offset = pkt->offset;
	__u32 udp_len = bpf_ntohs(pkt->l4h.udph.len);

	if (udp_len < sizeof(struct udphdr) + 24)
		return false;
	__u32 datagram_end = offset + udp_len - sizeof(struct udphdr);
	__u32 packet_end = datagram_end < pkt->packet_end ? datagram_end : pkt->packet_end;

	if (offset > packet_end || packet_end - offset < 24)
		return false;
	__u32 payload_len = packet_end - offset;
	__u8 hdr[6];

	if (bpf_skb_load_bytes(skb, offset, hdr, sizeof(hdr)))
		return false;
	/* RFC 9000 §17.2: Long Header requires Header Form (bit 7) = 1. */
	if (!(hdr[0] & 0x80))
		return false;
	bool fixed_bit = (hdr[0] & 0x40) != 0;
	__u32 ver = ((__u32)hdr[1] << 24) | ((__u32)hdr[2] << 16) |
		    ((__u32)hdr[3] << 8) | hdr[4];
	__u8 pkt_type = (hdr[0] >> 4) & 0x03;
	__u8 dcid_len = hdr[5];

	if (!fixed_bit) {
		bool initial_v1 = ver == 0x00000001 && pkt_type == 0;
		bool initial_v2 = ver == 0x6b3343cf && pkt_type == 1;

		if ((!initial_v1 && !initial_v2) || dcid_len > 20)
			return false;
		return is_greased_quic_initial(skb, offset, payload_len, dcid_len);
	}

	if (ver == 0x00000001)
		return dcid_len <= 20 && (pkt_type == 0 || pkt_type == 1);
	if (ver == 0x6b3343cf)
		return dcid_len <= 20 && (pkt_type == 1 || pkt_type == 2);
	if ((ver & 0xff000000) == 0xff000000)
		return pkt_type == 0 || pkt_type == 1;
	return false;
}

#include "routing.h"
#include "kernel_events.h"
static __always_inline void discard_direct_sni(struct tcp_flow_state *flow);
#include "route_debug.h"
#include "direct_sni.h"

/* Mutually exclusive leaf-helper staging buffers; never live across subcalls. */
union ingress_tmp {
	struct tcp_flow_state tcp_flow;
	struct routing_handoff handoff;
	struct udp_conn_state_scratch udp_conn;
	struct {
		struct redirect_tuple tuple;
		struct redirect_entry entry;
	} redirect;
};

/* Reuse per-CPU ingress storage for pointer-free routing input and state,
 * leaving stack space for predicate lookups and independently verified actions.
 * Keep parsed packet headers in an opaque aligned buffer so bpf2go does not
 * have to emit Go bindings for kernel vmlinux union headers.
 */
struct ingress_scratch {
	__u64 pkt_buf[(sizeof(struct parsed_pkt) + 7) / 8];
	struct tuples tuples;
	struct udp_routing_cache_key udp_key;
	struct udp_routing_scratch route;
	struct dns_handoff dns;
	struct route_params params;
	struct route_state state;
	union ingress_tmp tmp;
};

static __always_inline struct parsed_pkt *scratch_pkt(struct ingress_scratch *scratch)
{
	return (struct parsed_pkt *)scratch->pkt_buf;
}

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct ingress_scratch);
	__uint(max_entries, 1);
} ingress_scratch_map SEC(".maps");

static __always_inline void fill_udp_routing_cache_key(
	struct udp_routing_cache_key *key, const struct tuples *tuples)
{
	__builtin_memset(key, 0, sizeof(*key));
	key->sip = tuples->five.sip;
	key->sport = tuples->five.sport;
}

static int expire_udp_route(void *map, struct udp_routing_cache_key *key,
			    struct udp_routing_cache_value *value)
{
	__u64 now = bpf_ktime_get_coarse_ns();
	__u64 remaining = 0;

	bpf_spin_lock(&value->lock);
	/* A closing element is deleted too. Its closer deletes by its own key,
	 * which misses the element once it is reused for another source. */
	if (value->cached_until > now)
		remaining = value->cached_until - now;
	else
		value->cached_until = 0;
	bpf_spin_unlock(&value->lock);
	if (remaining)
		bpf_timer_start(&value->timer, remaining, 0);
	else
		bpf_map_delete_elem(&udp_routing_cache_map, key);
	return 0;
}

/* A degraded direct decision lives until its fallback generation ends. */
static __always_inline bool fallback_live(__u32 fallback)
{
	if (!fallback)
		return true;
	if (fallback == FALLBACK_TOKEN_RESERVED)
		return false;
	__u8 *lease = bpf_map_lookup_elem(&fallback_lease_map, &fallback);

	return lease && *lease == FALLBACK_LEASE_LIVE;
}

/* Apply an unavailable user-defined group's no-connectivity behavior in the
 * kernel. Returns nonzero to drop. A direct fallback stores the token of the
 * group's fallback generation in *fallback, for the flow state, so the group's
 * connection policy can interrupt it without a userspace relay. An ended
 * generation awaits its replacement's publication, e.g. while a reload hands
 * over; userspace degrades the flow meanwhile. */
static __noinline int degrade_unavailable(struct routing_result *result,
					  __u16 protocol, __u8 l4proto, __u32 *fallback)
{
	if (result->outbound < OUTBOUND_USER_DEFINED_MIN ||
	    result->outbound > OUTBOUND_USER_DEFINED_MAX)
		return 0;
	struct outbound_connectivity_query q = {
		.outbound = result->outbound,
		.ipversion = protocol == bpf_htons(ETH_P_IP) ? 4 : 6,
		.l4proto = l4proto,
	};
	struct outbound_connectivity *connectivity =
		bpf_map_lookup_elem(&outbound_connectivity_map, &q);

	if (!connectivity || daemon_offline())
		return -1;
	if (connectivity->state == OUTBOUND_CONNECTIVITY_NOALIVE_BLOCK)
		return -1;
	if (connectivity->state == OUTBOUND_CONNECTIVITY_NOALIVE_DIRECT &&
	    fallback_live(connectivity->fallback)) {
		result->outbound = OUTBOUND_DIRECT;
		*fallback = connectivity->fallback;
	}
	return 0;
}

static __always_inline bool udp_source_matches(__u8 origin, const __u8 *mac,
					       const struct udp_binding *source)
{
	return origin == source->source_origin &&
		(origin == SOURCE_LOCAL ||
		 (origin == SOURCE_LAN && !__builtin_memcmp(mac, source->mac, ETH_ALEN)));
}

/* 1 = hit, 0 = new lifetime, -1 = source mismatch or lifetime already ending. */
static __noinline int read_udp_route(struct udp_routing_cache_key *key,
				     struct routing_result *result,
				     const struct udp_binding *source)
{
	struct udp_routing_cache_value *value =
		bpf_map_lookup_elem(&udp_routing_cache_map, key);
	bool expired;

	if (!value)
		return 0;
	if (stopping() && !(value->result.flow_flags & FLOW_EXPLICIT_DIRECT))
		return -1;
	struct device_route_state *device = device_route(value->result.mac);

	if (device && device->updating)
		return -1;
	/* Read once outside the lock: an ending lifetime is not a stale one to
	 * close, because its element may already hold another source's route. */
	__u32 fallback = *(volatile __u32 *)&value->fallback;
	__u64 cached_until = *(volatile __u64 *)&value->cached_until;

	if (!cached_until)
		return -1;
	bool stale = (device && device->epoch != value->result.route_epoch) ||
		value->result.generation != routing_generation ||
		!fallback_live(fallback);
	__u64 now = bpf_ktime_get_coarse_ns();

	/* Reply-path TTL renewals skip spinlock & cacheline dirtying when refreshed within 1s. */
	if (!result && !source && !stale &&
	    cached_until > now + (UDP_ROUTING_CACHE_TTL_NS - NSEC_PER_SEC))
		return 1;

	bpf_spin_lock(&value->lock);
	if (!value->cached_until) {
		bpf_spin_unlock(&value->lock);
		return -1;
	}
	expired = stale || value->cached_until <= now;
	if (expired) {
		value->cached_until = 0;
	} else {
		if (source &&
		    !udp_source_matches(value->result.source_origin, value->result.mac, source)) {
			bpf_spin_unlock(&value->lock);
			return -1;
		}
		value->cached_until = now + UDP_ROUTING_CACHE_TTL_NS;
		if (result)
			*result = value->result;
	}
	bpf_spin_unlock(&value->lock);
	if (expired) {
		bpf_map_delete_elem(&udp_routing_cache_map, key);
		return 0;
	}
	return 1;
}

/* 0 = new decision, 1 = adopted a concurrent decision, -1 = failure. */
static __noinline int save_udp_route(struct udp_routing_cache_key *key,
				     struct routing_result *result, __u32 fallback)
{
	struct ingress_scratch *scratch =
		bpf_map_lookup_elem(&ingress_scratch_map, &zero_key);

	if (!scratch)
		return -1;
	struct udp_routing_scratch *value = &scratch->route;

	/* result can be value->result; only the timer/lock bytes need clearing. */
	__builtin_memset(value->zero, 0, sizeof(value->zero));
	value->result = *result;
	value->cached_until = bpf_ktime_get_coarse_ns() + UDP_ROUTING_CACHE_TTL_NS;
	value->fallback = fallback;
	int ret = bpf_map_update_elem(&udp_routing_cache_map, key, value, BPF_NOEXIST);

	if (ret && ret != -EEXIST)
		return -1;
	if (!ret) {
		struct udp_routing_cache_value *stored =
			bpf_map_lookup_elem(&udp_routing_cache_map, key);

		if (!stored)
			return -1;
		if (bpf_timer_init(&stored->timer, &udp_routing_cache_map, CLOCK_MONOTONIC) ||
		    bpf_timer_set_callback(&stored->timer, expire_udp_route) ||
		    bpf_timer_start(&stored->timer, UDP_ROUTING_CACHE_TTL_NS, 0)) {
			bpf_map_delete_elem(&udp_routing_cache_map, key);
			return -1;
		}
	}
	struct udp_binding source = { .source_origin = result->source_origin };

	__builtin_memcpy(source.mac, result->mac, sizeof(source.mac));
	/* Concurrent first packets can only adopt a decision from the same trusted source. */
	return read_udp_route(key, result, &source) == 1 ? (ret == -EEXIST) : -1;
}

static __always_inline bool redirect_entry_changed(const struct redirect_entry *stored,
						   const struct redirect_entry *entry)
{
	const __u32 *a = (const void *)stored, *b = (const void *)entry;

	if (!stored)
		return true;
	for (int i = 0; i < sizeof(*entry) / sizeof(__u32); i++)
		if (a[i] != b[i])
			return true;
	return false;
}

static __always_inline int prep_redirect_to_control_plane_core(
	struct __sk_buff *skb, bool from_wan, __u32 link_h_len,
	struct ingress_scratch *scratch, const struct tuples *tuples,
	const struct ethhdr *ethh, struct dns_handoff *dns)
{
	if (daemon_offline())
		return -1;
	/* Restore the saved Ethernet header, or synthesize it for an L3 device. */
	if (!link_h_len) {
		if (bpf_skb_change_head(skb, sizeof(struct ethhdr), 0) ||
		    bpf_skb_store_bytes(skb, 0, ethh, sizeof(*ethh), 0))
			return -1;
	}

	if (bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_dest),
				(void *)&PARAM.dae0peer_mac,
				sizeof(ethh->h_dest), 0))
		return -1;

	struct redirect_tuple *redirect_tuple = &scratch->tmp.redirect.tuple;
	struct redirect_entry *redirect_entry = &scratch->tmp.redirect.entry;

	__builtin_memset(redirect_tuple, 0, sizeof(*redirect_tuple));
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		redirect_tuple->sip.u6_addr32[3] = tuples->five.sip.u6_addr32[3];
		redirect_tuple->dip.u6_addr32[3] = tuples->five.dip.u6_addr32[3];
	} else {
		__builtin_memcpy(&redirect_tuple->sip, &tuples->five.sip,
				 IPV6_BYTE_LENGTH);
		__builtin_memcpy(&redirect_tuple->dip, &tuples->five.dip,
				 IPV6_BYTE_LENGTH);
	}
	__builtin_memset(redirect_entry, 0, sizeof(*redirect_entry));
	redirect_entry->ifindex = skb->ifindex;
	redirect_entry->from_wan = from_wan;
	__builtin_memcpy(redirect_entry->smac, ethh->h_source,
			 sizeof(ethh->h_source));
	__builtin_memcpy(redirect_entry->dmac, ethh->h_dest,
			 sizeof(ethh->h_dest));
	__u64 cookie = 0;

	if (dns) {
		dns->reply.path = *redirect_entry;
		cookie = next_cookie(&dns_cookie_map, 0x7fffffffffffffffULL);
		if (!cookie || bpf_map_update_elem(&dns_handoff_map, &cookie, dns, BPF_NOEXIST))
			return -1;
	}
	/* Plain DNS must not change a concurrent association's return path. */
	if (!dns || dns->result.must) {
		/* Avoid replacing the LRU node on every packet when the return path is unchanged. */
		if (redirect_entry_changed(bpf_map_lookup_elem(&redirect_track, redirect_tuple),
					   redirect_entry) &&
		    bpf_map_update_elem(&redirect_track, redirect_tuple,
					redirect_entry, BPF_ANY))
			return -1;
	}

	skb->cb[0] = dns ? DNS_METADATA_MARK : TPROXY_MARK;
	skb->cb[1] = cookie;
	skb->cb[2] = cookie >> 32;
	return 0;
}

static __noinline int prep_redirect_to_control_plane_scratch_impl(
	struct __sk_buff *skb, __u32 flags, struct ingress_scratch *scratch,
	struct dns_handoff *dns)
{
	return prep_redirect_to_control_plane_core(skb, flags & 1, flags >> 1,
						   scratch, &scratch->tuples,
						   &scratch_pkt(scratch)->ethh, dns);
}

static __always_inline int prep_redirect_to_control_plane_scratch(
	struct __sk_buff *skb, bool from_wan, __u32 link_h_len,
	struct ingress_scratch *scratch, struct dns_handoff *dns)
{
	return prep_redirect_to_control_plane_scratch_impl(skb, (link_h_len << 1) | from_wan,
							   scratch, dns);
}

static __always_inline __attribute__((unused)) int prep_redirect_to_control_plane(
	struct __sk_buff *skb, bool from_wan, __u32 link_h_len,
	struct tuples *tuples, struct ethhdr *ethh, struct dns_handoff *dns)
{
	struct ingress_scratch *scratch =
		bpf_map_lookup_elem(&ingress_scratch_map, &zero_key);

	if (!scratch)
		return -1;
	return prep_redirect_to_control_plane_core(skb, from_wan, link_h_len,
						   scratch, tuples, ethh, dns);
}

static __always_inline __u32 udp_conn_now(void)
{
	return bpf_ktime_get_coarse_ns() / NSEC_PER_SEC;
}

/* last_seen truncates to whole seconds, so only an idle count above the
 * timeout guarantees a full timeout without packets. */
static __always_inline __u64 udp_conn_state_wait(__s32 idle)
{
	return (UDP_CONN_STATE_TIMEOUT_S + 1 - (idle > 0 ? idle : 0)) * NSEC_PER_SEC;
}

static int expire_udp_conn_state(void *map, struct tuples_key *key,
				 struct udp_conn_state *state)
{
	/* Signed: a packet on another CPU may store a later second than now. */
	__s32 idle = udp_conn_now() - *(volatile __u32 *)&state->last_seen;

	if (idle > UDP_CONN_STATE_TIMEOUT_S) {
		close_udp_flow(key, state);
		bpf_map_delete_elem(&udp_conn_state_map, key);
	} else {
		bpf_timer_start(&state->timer, udp_conn_state_wait(idle), 0);
	}
	return 0;
}

static __always_inline void copy_reversed_tuples(struct tuples_key *key,
						 struct tuples_key *dst)
{
	__builtin_memset(dst, 0, sizeof(*dst));
	dst->dip = key->sip;
	dst->sip = key->dip;
	dst->sport = key->dport;
	dst->dport = key->sport;
	dst->l4proto = key->l4proto;
}

/* Packets only note the second they were seen in; the timer itself checks
 * idleness when it expires. */
static __always_inline struct udp_conn_state *touch_udp_conn_state(struct tuples_key *key)
{
	struct udp_conn_state *state = bpf_map_lookup_elem(&udp_conn_state_map, key);
	__u32 now;

	if (!state)
		return NULL;
	now = udp_conn_now();
	if (*(volatile __u32 *)&state->last_seen != now)
		*(volatile __u32 *)&state->last_seen = now;
	/* The timer holds the program that set its callback. Hand it to the
	 * current generation, so long-lived flows do not keep retired ones. The
	 * creator may not have initialized the timer yet: retry on later packets. */
	if (state->generation != (__u16)routing_generation &&
	    !bpf_timer_set_callback(&state->timer, expire_udp_conn_state))
		state->generation = routing_generation;
	return state;
}

static __noinline struct udp_conn_state *
new_udp_conn_state(struct tuples_key *key, bool is_wan_ingress_direction)
{
	struct ingress_scratch *scratch =
		bpf_map_lookup_elem(&ingress_scratch_map, &zero_key);

	if (!scratch)
		return NULL;
	struct udp_conn_state_scratch *new_state = &scratch->tmp.udp_conn;

	__builtin_memset(new_state, 0, sizeof(*new_state));
	new_state->last_seen = udp_conn_now();
	new_state->generation = routing_generation;
	new_state->is_wan_ingress_direction = is_wan_ingress_direction;
	new_state->rule_id = ROUTE_RULE_NONE;
	struct udp_conn_state *state;
	int ret = bpf_map_update_elem(&udp_conn_state_map, key, new_state, BPF_NOEXIST);

	/* A concurrent first packet won and owns the direction. Its element can be
	 * reused for another key meanwhile, like that of any lookup. */
	if (ret == -EEXIST)
		return touch_udp_conn_state(key);
	if (unlikely(ret))
		return NULL;

	state = bpf_map_lookup_elem(&udp_conn_state_map, key);
	if (unlikely(!state))
		return NULL;
	/* A state without a running timer would never be reclaimed. */
	if (bpf_timer_init(&state->timer, &udp_conn_state_map, CLOCK_MONOTONIC) ||
	    bpf_timer_set_callback(&state->timer, expire_udp_conn_state) ||
	    bpf_timer_start(&state->timer, udp_conn_state_wait(0), 0)) {
		bpf_map_delete_elem(&udp_conn_state_map, key);
		return NULL;
	}
	return state;
}

static __always_inline struct udp_conn_state *
track_udp_conn_state(struct tuples_key *key, bool is_wan_ingress_direction)
{
	struct udp_conn_state *state = touch_udp_conn_state(key);

	return state ? state : new_udp_conn_state(key, is_wan_ingress_direction);
}

static __always_inline __u32 fill_socket_tuple(struct bpf_sock_tuple *tuple,
					       const struct tuples_key *five, __be16 protocol)
{
	if (protocol == bpf_htons(ETH_P_IP)) {
		tuple->ipv4.saddr = five->sip.u6_addr32[3];
		tuple->ipv4.daddr = five->dip.u6_addr32[3];
		tuple->ipv4.sport = five->sport;
		tuple->ipv4.dport = five->dport;
		return sizeof(tuple->ipv4);
	}
	__builtin_memcpy(tuple->ipv6.saddr, &five->sip, IPV6_BYTE_LENGTH);
	__builtin_memcpy(tuple->ipv6.daddr, &five->dip, IPV6_BYTE_LENGTH);
	tuple->ipv6.sport = five->sport;
	tuple->ipv6.dport = five->dport;
	return sizeof(tuple->ipv6);
}

/* Whether an inbound packet reaches a local socket other than dae's. dae's
 * own flows never consult their state, since WAN egress passes dae's packets
 * first. */
static __noinline bool
udp_to_local_socket(struct __sk_buff *skb, const struct tuples_key *five)
{
	struct bpf_sock_tuple tuple = {};
	__u32 size = fill_socket_tuple(&tuple, five, skb->protocol);
	struct bpf_sock *sk = bpf_sk_lookup_udp(skb, &tuple, size, BPF_F_CURRENT_NETNS, 0);
	struct pid_pname *owner;
	bool local;

	if (!sk)
		return false;
	owner = bpf_sk_storage_get(&socket_owner_map, sk, 0, 0);
	local = !owner || !daemon_pid_registered(owner->pid);
	bpf_sk_release(sk);
	return local;
}

static __noinline bool
tcp_to_local_listener(struct __sk_buff *skb, const struct tuples_key *five)
{
	struct bpf_sock_tuple tuple = {};
	__u32 size = fill_socket_tuple(&tuple, five, skb->protocol);
	struct bpf_sock *sk = bpf_skc_lookup_tcp(skb, &tuple, size, BPF_F_CURRENT_NETNS, 0);
	struct pid_pname *owner;
	bool local;

	if (!sk)
		return false;
	local = sk->state == BPF_TCP_LISTEN;
	if (local) {
		owner = bpf_sk_storage_get(&socket_owner_map, sk, 0, 0);
		local = !owner || !daemon_pid_registered(owner->pid);
	}
	bpf_sk_release(sk);
	return local;
}

static __always_inline bool is_wan_ifindex(__u32 ifindex)
{
	return ifindex && bpf_map_lookup_elem(&wan_ifindex_map, &ifindex);
}

static __noinline void
record_inbound_probe(__u32 ifindex, __u8 l4proto, __u8 reason, __u32 bytes)
{
	struct inbound_probe_key key = {
		.ifindex = ifindex,
		.l4proto = l4proto,
		.reason = reason,
	};
	struct inbound_probe_value *val = bpf_map_lookup_elem(&inbound_probe_stats, &key);

	if (val) {
		val->packets++;
		val->bytes += bytes;
		return;
	}
	struct inbound_probe_value init = {
		.packets = 1,
		.bytes = bytes,
	};

	bpf_map_update_elem(&inbound_probe_stats, &key, &init, BPF_ANY);
}

/* The 12-byte options ABI is supported by the minimum kernel (6.13).
 * Lookups use the current host namespace and its default conntrack zone. */
struct bpf_ct_opts {
	__s32 netns_id;
	__s32 error;
	__u8 l4proto;
	__u8 dir;
	__u16 reserved;
};

struct nf_conn {};
struct nf_conn *bpf_skb_ct_lookup(struct __sk_buff *ctx,
				  struct bpf_sock_tuple *tuple, __u32 tuple_size,
				  struct bpf_ct_opts *opts, __u32 opts_size) __ksym;
void bpf_ct_release(struct nf_conn *ct) __ksym;

enum ct_direction {
	CT_UNKNOWN,
	CT_ORIGINAL,
	CT_REPLY,
};

struct sk_buff___dae_ct {
	unsigned long _nfct;
} __attribute__((preserve_access_index));

#define NFCT_INFO_MASK 7UL
#define NFCT_ESTABLISHED_REPLY 3
#define NFCT_RELATED_REPLY 4
#define IPS_DST_NAT_VAL 32UL

union nf_inet_addr___dae_ct {
	__be32 ip;
	__be32 ip6[4];
} __attribute__((preserve_access_index));

struct nf_conntrack_tuple___dae_ct {
	struct {
		union nf_inet_addr___dae_ct u3;
		union {
			__be16 all;
		} u;
	} dst;
} __attribute__((preserve_access_index));

struct nf_conntrack_tuple_hash___dae_ct {
	struct nf_conntrack_tuple___dae_ct tuple;
} __attribute__((preserve_access_index));

struct nf_conn___dae_ct {
	struct nf_conntrack_tuple_hash___dae_ct tuplehash[2];
	unsigned long status;
} __attribute__((preserve_access_index));

static __always_inline int attached_ct_direction(struct __sk_buff *ctx)
{
	if (!bpf_core_field_exists(struct sk_buff___dae_ct, _nfct))
		return CT_UNKNOWN;
	struct sk_buff___dae_ct *skb = bpf_cast_to_kern_ctx(ctx);
	unsigned long nfct = skb->_nfct;
	__u32 info = nfct & NFCT_INFO_MASK;

	if (!(nfct & ~NFCT_INFO_MASK))
		return CT_UNKNOWN;
	if (info < NFCT_ESTABLISHED_REPLY)
		return CT_ORIGINAL;
	if (info <= NFCT_RELATED_REPLY)
		return CT_REPLY;
	return CT_UNKNOWN;
}

/* Read pre-DNAT destination (WAN VIP:port) from the attached nf_conn on
 * post-DNAT lan_egress packets via CO-RE. */
static __noinline bool
extract_ct_dnat_orig(struct __sk_buff *ctx, struct inbound_pending_meta *meta)
{
	if (!bpf_core_field_exists(struct sk_buff___dae_ct, _nfct) ||
	    !bpf_core_field_exists(struct nf_conn___dae_ct, status) ||
	    !bpf_core_field_exists(struct nf_conn___dae_ct, tuplehash))
		return false;
	struct sk_buff___dae_ct *skb = bpf_cast_to_kern_ctx(ctx);
	unsigned long nfct = skb->_nfct & ~NFCT_INFO_MASK;

	if (!nfct)
		return false;
	const struct nf_conn___dae_ct *ct = (const void *)nfct;
	unsigned long status = 0;

	if (bpf_core_read(&status, sizeof(status), &ct->status) ||
	    !(status & IPS_DST_NAT_VAL))
		return false;
	__be16 orig_dport = 0;

	if (bpf_core_read(&orig_dport, sizeof(orig_dport),
			  &ct->tuplehash[0].tuple.dst.u.all))
		return false;
	if (ctx->protocol == bpf_htons(ETH_P_IP)) {
		__be32 orig_ip = 0;

		if (bpf_core_read(&orig_ip, sizeof(orig_ip),
				  &ct->tuplehash[0].tuple.dst.u3.ip))
			return false;
		__builtin_memset(meta->nat_daddr, 0, 10);
		meta->nat_daddr[10] = 0xff;
		meta->nat_daddr[11] = 0xff;
		__builtin_memcpy(meta->nat_daddr + 12, &orig_ip, sizeof(orig_ip));
	} else if (ctx->protocol == bpf_htons(ETH_P_IPV6)) {
		if (bpf_core_read(meta->nat_daddr, sizeof(meta->nat_daddr),
				  &ct->tuplehash[0].tuple.dst.u3.ip6))
			return false;
	} else {
		return false;
	}
	meta->nat_dport = orig_dport;
	meta->flags |= FLOW_EVENT_FLAG_DNAT;
	return true;
}

static __noinline int lookup_ct_direction_proto(struct __sk_buff *skb,
						const struct tuples_key *five,
						__u8 l4proto)
{
	struct bpf_sock_tuple tuple = {};
	struct bpf_ct_opts opts = {.netns_id = BPF_F_CURRENT_NETNS,
				   .l4proto = l4proto};
	__u32 size = fill_socket_tuple(&tuple, five, skb->protocol);
	struct nf_conn *ct;

	ct = bpf_skb_ct_lookup(skb, &tuple, size, &opts, sizeof(opts));
	if (!ct)
		return opts.error == -ENOENT ? CT_UNKNOWN : opts.error;
	bpf_ct_release(ct);
	return opts.dir == 0 ? CT_ORIGINAL : CT_REPLY;
}

static __always_inline int lookup_ct_direction(struct __sk_buff *skb,
					       const struct tuples_key *five)
{
	return lookup_ct_direction_proto(skb, five, IPPROTO_UDP);
}

/* A datagram without state on the reply path may start an inbound flow. It
 * waits for its answer, refreshed by further datagrams. */
static __noinline void
note_inbound_udp(struct __sk_buff *skb, const struct tuples_key *key,
		 const struct ethhdr *ethh, bool wan)
{
	__u32 now = udp_conn_now();
	struct inbound_pending_meta *seen = bpf_map_lookup_elem(&udp_inbound_pending_map, key);

	if (seen) {
		__s32 idle = now - *(volatile __u32 *)&seen->seen_sec;

		if (idle <= UDP_CONN_STATE_TIMEOUT_S) {
			if (idle > 0)
				*(volatile __u32 *)&seen->seen_sec = now;
			return;
		}
	}
	struct inbound_pending_meta meta = {
		.seen_sec = now,
		.flags = skb->protocol == bpf_htons(ETH_P_IPV6) ? FLOW_EVENT_FLAG_IPV6 : 0,
	};

	if (wan) {
		meta.wan_ifindex = skb->ifindex;
		meta.flags |= FLOW_EVENT_FLAG_WAN;
	} else if (skb->ingress_ifindex != NOWHERE_IFINDEX &&
		   is_wan_ifindex(skb->ingress_ifindex)) {
		meta.wan_ifindex = skb->ingress_ifindex;
		meta.lan_ifindex = skb->ifindex;
		__builtin_memcpy(meta.mac, ethh->h_dest, sizeof(meta.mac));
		extract_ct_dnat_orig(skb, &meta);
	}
	bpf_map_update_elem(&udp_inbound_pending_map, key, &meta, BPF_ANY);
}

static __always_inline bool answers_inbound_udp(struct __sk_buff *skb, bool is_wan,
						const struct tuples_key *key)
{
	struct inbound_pending_meta *seen = bpf_map_lookup_elem(&udp_inbound_pending_map, key);

	/* Pending entries are recorded only for proven original-direction packets. */
	if (seen &&
	    (__s32)(udp_conn_now() - *(volatile __u32 *)&seen->seen_sec) <=
	    UDP_CONN_STATE_TIMEOUT_S)
		return true;
	/* WAN egress is after NAT; LAN ingress must query before netfilter. */
	return (is_wan ? attached_ct_direction(skb) : lookup_ct_direction(skb, key)) == CT_REPLY;
}

/* Resolve the WAN egress interface once at LAN->WAN direct flow open using
 * kernel FIB rules (respecting fwmark PBR, PPPoE, and L3 tunnels). */
static __noinline __u32
lookup_wan_egress_ifindex(struct __sk_buff *skb, const struct route_params *params,
			  __u32 mark)
{
	struct bpf_fib_lookup fib = {};
	__u32 flags = BPF_FIB_LOOKUP_SKIP_NEIGH | (mark ? BPF_FIB_LOOKUP_MARK : 0);

	fib.ifindex = params->ifindex;
	fib.l4_protocol = (params->l4proto_type & L4ProtoType_TCP) ?
		IPPROTO_TCP : IPPROTO_UDP;
	fib.sport = params->sport;
	fib.dport = params->dport;
	fib.mark = mark;
	if (params->ipversion_type == IpVersionType_6) {
		fib.family = AF_INET6;
		__builtin_memcpy(fib.ipv6_src, params->saddr, sizeof(fib.ipv6_src));
		__builtin_memcpy(fib.ipv6_dst, params->daddr, sizeof(fib.ipv6_dst));
	} else {
		fib.family = AF_INET;
		fib.ipv4_src = params->saddr[3];
		fib.ipv4_dst = params->daddr[3];
	}
	long rc = bpf_fib_lookup(skb, &fib, sizeof(fib), flags);

	if (rc == BPF_FIB_LKUP_RET_FWD_DISABLED) {
		fib.ifindex = params->ifindex;
		rc = bpf_fib_lookup(skb, &fib, sizeof(fib), flags | BPF_FIB_LOOKUP_OUTPUT);
	}
	if (rc == BPF_FIB_LKUP_RET_SUCCESS || rc == BPF_FIB_LKUP_RET_NO_NEIGH)
		return fib.ifindex;
	return 0;
}

struct inbound_open_info {
	__u64 flow_id;
	__u32 ingress_ifindex;
	__u32 egress_ifindex;
	__u32 physinif;
	__u32 pid;
	__be16 nat_dport;
	__u8 l4proto_type;
	__u8 dscp;
	__u8 flags;
	__u8 mac[6];
	__u8 padding;
	__u8 pname[TASK_COMM_LEN];
	__u8 nat_daddr[16];
};

static __noinline void
submit_inbound_flow_open(struct kernel_flow_event *event, const struct tuples_key *reply_key,
			 const struct inbound_open_info *info)
{
	event->flow_id = info->flow_id;
	event->generation = routing_generation;
	event->ifindex = info->ingress_ifindex;
	event->physinif = info->physinif;
	event->egress_ifindex = info->egress_ifindex;
	event->pid = info->pid;
	/* Inbound initiator (remote WAN peer) is saddr:sport; local/LAN target is daddr:dport. */
	__builtin_memcpy(event->saddr, reply_key->dip.u6_addr8, sizeof(event->saddr));
	__builtin_memcpy(event->daddr, reply_key->sip.u6_addr8, sizeof(event->daddr));
	__builtin_memcpy(event->nat_daddr, info->nat_daddr, sizeof(event->nat_daddr));
	event->sport = reply_key->dport;
	event->dport = reply_key->sport;
	event->nat_dport = info->nat_dport;
	event->rule_id = ROUTE_RULE_NONE;
	__builtin_memcpy(event->mac, info->mac, sizeof(event->mac));
	__builtin_memcpy(event->pname, info->pname, sizeof(event->pname));
	event->event_type = FLOW_EVENT_OPEN;
	event->l4proto_type = info->l4proto_type;
	event->dscp = info->dscp;
	event->flags = info->flags;
	event->outbound = OUTBOUND_DIRECT;
	event->original_outbound = OUTBOUND_DIRECT;
	event->reason = ROUTE_DEBUG_POLICY;
	event->close_reason = FLOW_CLOSE_NONE;
	bpf_ringbuf_submit(event, 0);
}

/* Unattached startup probe queries records created by real host UDP sockets. */
SEC("tc/conntrack_probe")
int conntrack_probe(struct __sk_buff *skb)
{
	struct parsed_pkt pkt;
	struct tuples tuples;
	int ret = parse_transport_pkt(skb, ETH_HLEN, &pkt);

	if (ret || pkt.l4proto != IPPROTO_UDP || pkt.fragment_state != FRAGMENT_NONE ||
	    !bpf_core_field_exists(struct sk_buff___dae_ct, _nfct))
		return -EINVAL;
	get_tuples(skb, &tuples, &pkt.l3h, &pkt.l4h, pkt.l4proto);
	return lookup_ct_direction(skb, &tuples.five);
}

static __always_inline struct pid_pname *socket_owner(struct __sk_buff *skb)
{
	struct bpf_sock *sk = skb->sk;

	if (sk)
		sk = bpf_sk_fullsock(sk);
	return sk ? bpf_sk_storage_get(&socket_owner_map, sk, 0, 0) : NULL;
}

/* LAN packets and forwarded packets carry no local socket, hence no owner. */
static __always_inline bool pid_is_control_plane(struct __sk_buff *skb,
						 struct pid_pname **pid_pname)
{
	*pid_pname = socket_owner(skb);
	if (!*pid_pname)
		return false;
	if (daemon_pid_registered((*pid_pname)->pid))
		return true;
	__u32 *candidate = bpf_map_lookup_elem(&replacement_pid_map, &zero_key);

	return candidate && *candidate && (*pid_pname)->pid == *candidate;
}

static __noinline void
record_direct_traffic(__be16 protocol, __u8 l4proto, bool download, __u32 bytes)
{
	if (!bytes)
		return;
	__u32 key = (l4proto == IPPROTO_UDP ? 2 : 0) +
		    (protocol == bpf_htons(ETH_P_IPV6));
	struct direct_traffic *traffic = bpf_map_lookup_elem(&direct_traffic_map, &key);

	if (!traffic)
		return;
	if (download)
		traffic->download_bytes += bytes;
	else
		traffic->upload_bytes += bytes;
}

static __always_inline __u32 direct_payload_size(const struct __sk_buff *skb,
						 const struct l4_hdr *l4h, __u8 l4proto,
						 __u32 offset, __u32 packet_end)
{
	if (offset >= packet_end)
		return 0;
	__u32 bytes = packet_end - offset;

	if (l4proto != IPPROTO_UDP || skb->gso_size)
		return bytes;
	__u32 udp_bytes = bpf_ntohs(l4h->udph.len) - sizeof(struct udphdr);

	return udp_bytes <= bytes ? udp_bytes : 0;
}

static __noinline void
note_inbound_tcp_syn(struct __sk_buff *skb, const struct parsed_pkt *pkt,
		     const struct tuples_key *five, const struct tuples_key *reversed,
		     bool wan)
{
	const struct tcphdr *tcp = &pkt->l4h.tcph;
	__u32 now = udp_conn_now();
	__u32 seq = bpf_ntohl(tcp->seq);
	struct inbound_tcp_pending *pending =
		bpf_map_lookup_elem(&inbound_tcp_pending_map, reversed);

	/* A repeated SYN must not discard the expected final ACK. */
	if (pending && pending->syn_seq == seq &&
	    (__s32)(now - pending->meta.seen_sec) <= INBOUND_TCP_HANDSHAKE_TIMEOUT_S &&
	    pending->phase != INBOUND_TCP_CONFIRMED) {
		*(volatile __u32 *)&pending->meta.seen_sec = now;
		return;
	}
	if (!wan && (skb->ingress_ifindex == NOWHERE_IFINDEX ||
		     !is_wan_ifindex(skb->ingress_ifindex)))
		return;

	int ct_dir = attached_ct_direction(skb);

	if (ct_dir == CT_UNKNOWN)
		ct_dir = lookup_ct_direction_proto(skb, five, IPPROTO_TCP);
	if (ct_dir == CT_REPLY)
		return;
	if (wan && !tcp_to_local_listener(skb, five)) {
		record_inbound_probe(skb->ifindex, IPPROTO_TCP,
				     INBOUND_PROBE_NO_LOCAL_LISTENER, skb->len);
		return;
	}

	struct inbound_tcp_pending next = {
		.meta = {
			.seen_sec = now,
			.wan_ifindex = wan ? skb->ifindex : skb->ingress_ifindex,
			.lan_ifindex = wan ? 0 : skb->ifindex,
			.flags = (wan ? FLOW_EVENT_FLAG_WAN : 0) |
				(skb->protocol == bpf_htons(ETH_P_IPV6) ? FLOW_EVENT_FLAG_IPV6 : 0),
		},
		.syn_seq = seq,
		.syn_end_seq = seq + 1 + pkt->packet_end - pkt->offset,
	};

	if (!wan) {
		__builtin_memcpy(next.meta.mac, pkt->ethh.h_dest, sizeof(next.meta.mac));
		extract_ct_dnat_orig(skb, &next.meta);
	}
	bpf_map_update_elem(&inbound_tcp_pending_map, reversed, &next, BPF_ANY);
}

static __noinline void
confirm_inbound_tcp(struct __sk_buff *skb, const struct parsed_pkt *pkt,
		    const struct tuples_key *reply_key, struct inbound_tcp_pending *pending,
		    __u32 payload_bytes)
{
	const struct tcphdr *tcp = &pkt->l4h.tcph;

	if (__sync_val_compare_and_swap(&pending->phase, INBOUND_TCP_WAIT_ACK,
					INBOUND_TCP_WAIT_ACK) != INBOUND_TCP_WAIT_ACK ||
	    (__s32)(udp_conn_now() - pending->meta.seen_sec) > INBOUND_TCP_HANDSHAKE_TIMEOUT_S ||
	    bpf_ntohl(tcp->seq) != pending->client_next_seq ||
	    bpf_ntohl(tcp->ack_seq) != pending->server_next_seq ||
	    __sync_val_compare_and_swap(&pending->phase, INBOUND_TCP_WAIT_ACK,
					INBOUND_TCP_CONFIRMED) != INBOUND_TCP_WAIT_ACK)
		return;

	__u64 now = bpf_ktime_get_ns();

	if (!flow_event_admit_slot(now, FLOW_BUDGET_INBOUND)) {
		record_inbound_probe(pending->meta.wan_ifindex, IPPROTO_TCP,
				     INBOUND_PROBE_RATE_LIMITED, skb->len);
		return;
	}
	struct kernel_flow_event *event = reserve_flow_open(now);

	if (!event)
		return;
	__u64 id = next_flow_id();

	if (!id) {
		bpf_ringbuf_discard(event, 0);
		return;
	}

	__u8 flow_flags = FLOW_EVENT_FLAG_INBOUND | (__u8)pending->meta.flags;
	union {
		struct inbound_tcp_flow_state state;
		struct inbound_open_info info;
	} output = { .state = {
		.flow_id = id,
		.start_ns = (now & TCP_FLOW_START_NS_MASK) |
			(tcp->fin ? TCP_FLOW_FIN_RX : 0),
		.download_bytes = payload_bytes,
		.ingress_ifindex = pending->meta.wan_ifindex,
		.egress_ifindex = pending->meta.lan_ifindex,
		.traffic_origin = flow_flags & FLOW_EVENT_FLAG_WAN ? SOURCE_LOCAL : SOURCE_LAN,
		.flags = flow_flags,
		.nat_dport = pending->meta.nat_dport,
		.syn_seq = pending->syn_seq,
	} };

	__builtin_memcpy(output.state.nat_daddr, pending->meta.nat_daddr,
			 sizeof(output.state.nat_daddr));
	if (bpf_map_update_elem(&inbound_tcp_flow_map, reply_key, &output.state, BPF_ANY)) {
		bpf_ringbuf_discard(event, 0);
		return;
	}

	output.info = (struct inbound_open_info) {
		.flow_id = id,
		.ingress_ifindex = pending->meta.wan_ifindex,
		.egress_ifindex = pending->meta.lan_ifindex,
		.physinif = pending->physinif,
		.pid = pending->pid,
		.nat_dport = pending->meta.nat_dport,
		.l4proto_type = L4ProtoType_TCP,
		.dscp = skb->protocol == bpf_htons(ETH_P_IP) ?
			ipv4_get_dscp(&pkt->l3h.iph) : ipv6_get_dscp(&pkt->l3h.ipv6h),
		.flags = flow_flags,
	};

	__builtin_memcpy(output.info.nat_daddr, pending->meta.nat_daddr,
			 sizeof(output.info.nat_daddr));
	__builtin_memcpy(output.info.mac, pending->meta.mac, sizeof(output.info.mac));
	__builtin_memcpy(output.info.pname, pending->pname, sizeof(output.info.pname));
	submit_inbound_flow_open(event, reply_key, &output.info);
}

static __noinline void
observe_inbound_tcp_ingress(struct __sk_buff *skb, const struct parsed_pkt *pkt,
			    const struct tuples_key *five,
			    const struct tuples_key *reversed, bool wan)
{
	const struct tcphdr *tcp = &pkt->l4h.tcph;
	__u32 payload_bytes = pkt->packet_end - pkt->offset;
	struct inbound_tcp_flow_state *inb = bpf_map_lookup_elem(&inbound_tcp_flow_map, reversed);
	bool collect = observe_flags & OBSERVE_FLOW_EVENTS;
	bool matching = inb && inb->traffic_origin == (wan ? SOURCE_LOCAL : SOURCE_LAN);
	bool live = matching && !(inb->start_ns & TCP_FLOW_CLOSE_EMITTED);

	if (tcp->syn && !tcp->ack) {
		if (collect && (!live || inb->syn_seq != bpf_ntohl(tcp->seq)))
			note_inbound_tcp_syn(skb, pkt, five, reversed, wan);
		return;
	}
	if (matching && tcp->rst) {
		maybe_emit_inbound_tcp_close(reversed, inb, TCP_CLOSE_FLAG_RST);
		bpf_map_delete_elem(&inbound_tcp_flow_map, reversed);
		return;
	}
	if (!live) {
		if (collect && tcp->ack && !tcp->syn && !tcp->rst) {
			struct inbound_tcp_pending *pending =
				bpf_map_lookup_elem(&inbound_tcp_pending_map, reversed);

			if (pending && !!(pending->meta.flags & FLOW_EVENT_FLAG_WAN) == wan)
				confirm_inbound_tcp(skb, pkt, reversed, pending, payload_bytes);
		}
		return;
	}
	if (payload_bytes && flow_accounting_active(inb->flow_id, inb->start_ns))
		__sync_fetch_and_add(&inb->download_bytes, payload_bytes);
	if (tcp->fin)
		maybe_emit_inbound_tcp_close(reversed, inb, TCP_CLOSE_FLAG_FIN);
}

static __noinline void
observe_inbound_tcp_egress(struct __sk_buff *skb, const struct parsed_pkt *pkt,
			   const struct tuples_key *five,
			   const struct pid_pname *pid_pname, bool is_wan)
{
	const struct tcphdr *tcp = &pkt->l4h.tcph;
	__u8 origin = is_wan ? SOURCE_LOCAL : SOURCE_LAN;
	struct inbound_tcp_flow_state *inb = bpf_map_lookup_elem(&inbound_tcp_flow_map, five);
	bool matching = inb && inb->traffic_origin == origin;
	bool live = matching && !(inb->start_ns & TCP_FLOW_CLOSE_EMITTED);
	__u32 payload_bytes = pkt->packet_end - pkt->offset;

	if (tcp->syn && tcp->ack) {
		if (!(observe_flags & OBSERVE_FLOW_EVENTS))
			return;
		struct inbound_tcp_pending *pending =
			bpf_map_lookup_elem(&inbound_tcp_pending_map, five);
		__u32 client_next = bpf_ntohl(tcp->ack_seq);
		__u32 server_next = bpf_ntohl(tcp->seq) + 1 + payload_bytes;
		__u32 now = udp_conn_now();
		__u8 ip_flag = skb->protocol == bpf_htons(ETH_P_IPV6) ?
			FLOW_EVENT_FLAG_IPV6 : 0;

		if (pending &&
		    (__s32)(now - pending->meta.seen_sec) <= INBOUND_TCP_HANDSHAKE_TIMEOUT_S) {
			/* A SYN with Fast Open data can be acknowledged with or without it. */
			if (!!(pending->meta.flags & FLOW_EVENT_FLAG_WAN) != is_wan ||
			    client_next - (pending->syn_seq + 1) >
				pending->syn_end_seq - (pending->syn_seq + 1))
				return;
			__u64 phase = __sync_val_compare_and_swap(&pending->phase,
				INBOUND_TCP_WAIT_SYNACK, INBOUND_TCP_RECORD_SYNACK);

			if (phase != INBOUND_TCP_WAIT_SYNACK) {
				if (phase == INBOUND_TCP_WAIT_ACK &&
				    pending->client_next_seq == client_next &&
				    pending->server_next_seq == server_next)
					*(volatile __u32 *)&pending->meta.seen_sec = now;
				return;
			}
			pending->client_next_seq = client_next;
			pending->server_next_seq = server_next;
			pending->meta.seen_sec = now;
			if (pid_pname && is_wan) {
				pending->pid = pid_pname->pid;
				__builtin_memcpy(pending->pname, pid_pname->pname,
						 sizeof(pending->pname));
			} else if (!is_wan) {
				pending->physinif = skb_bridge_physinif(skb);
			}
			/* The listener has answered a fresh SYN for the same tuple. */
			if (live && inb->syn_seq != pending->syn_seq)
				atomic_or_u64(&inb->start_ns, TCP_FLOW_CLOSE_EMITTED);
			__sync_val_compare_and_swap(&pending->phase, INBOUND_TCP_RECORD_SYNACK,
						    INBOUND_TCP_WAIT_ACK);
		} else if (!live && is_wan && attached_ct_direction(skb) == CT_REPLY) {
			/* Local services reached through DNAT may have no pre-NAT SYN match. */
			struct inbound_tcp_pending next = {
				.meta = {
					.seen_sec = now,
					.wan_ifindex = skb->ifindex,
					.flags = FLOW_EVENT_FLAG_WAN | ip_flag,
				},
				.phase = INBOUND_TCP_WAIT_ACK,
				.syn_seq = client_next - 1,
				.syn_end_seq = client_next,
				.client_next_seq = client_next,
				.server_next_seq = server_next,
			};

			if (pid_pname) {
				next.pid = pid_pname->pid;
				__builtin_memcpy(next.pname, pid_pname->pname, sizeof(next.pname));
			}
			bpf_map_update_elem(&inbound_tcp_pending_map, five, &next, BPF_ANY);
		}
		return;
	}

	if (matching && tcp->rst) {
		maybe_emit_inbound_tcp_close(five, inb, TCP_CLOSE_FLAG_RST | TCP_CLOSE_FLAG_TX);
		bpf_map_delete_elem(&inbound_tcp_flow_map, five);
		return;
	}
	if (!live)
		return;
	if (payload_bytes && flow_accounting_active(inb->flow_id, inb->start_ns))
		__sync_fetch_and_add(&inb->upload_bytes, payload_bytes);
	if (tcp->fin)
		maybe_emit_inbound_tcp_close(five, inb, TCP_CLOSE_FLAG_FIN | TCP_CLOSE_FLAG_TX);
}

/* The first reply and a request overlapping it can both drain the pending
 * counter. Under the guard each byte goes to the admitted flow exactly once. */
static __noinline void account_inbound_udp_request(const struct tuples_key *reply,
						   __u32 origin, __u32 bytes)
{
	__u64 session = observe_flow_since_ns;
	struct udp_pending_bytes_key key = { .reply = *reply, .origin = origin };
	struct udp_pending_bytes *p = bpf_map_lookup_elem(&udp_pending_bytes_map, &key);

	if (!p && bytes) {
		struct udp_pending_bytes zero = {};

		bpf_map_update_elem(&udp_pending_bytes_map, &key, &zero, BPF_NOEXIST);
		p = bpf_map_lookup_elem(&udp_pending_bytes_map, &key);
	}
	if (!p)
		return;
	__u32 shard = (bpf_ntohs(reply->dport) ^ bpf_ntohs(reply->sport)) & 255;
	struct udp_pending_guard *guard = bpf_map_lookup_elem(&udp_pending_guards, &shard);

	if (!guard)
		return;
	__u32 now = udp_conn_now();

	bpf_spin_lock(&guard->lock);
	if (session != observe_flow_since_ns || session < p->session) {
		bpf_spin_unlock(&guard->lock);
		return;
	}
	if (p->session != session || (__s32)(now - p->seen_sec) > UDP_CONN_STATE_TIMEOUT_S) {
		p->bytes = 0;
		p->session = session;
	}
	if (bytes) {
		p->bytes += bytes;
		p->seen_sec = now;
	}
	bpf_spin_unlock(&guard->lock);
	struct udp_conn_state *udp = bpf_map_lookup_elem(&udp_conn_state_map, reply);

	if (!udp || !udp->is_wan_ingress_direction || udp->traffic_origin != origin ||
	    !flow_accounting_active(udp->flow_id, udp->start_ns))
		return;
	bpf_spin_lock(&guard->lock);
	__u64 accumulated = 0;

	if (p->session == session && session == observe_flow_since_ns) {
		accumulated = p->bytes;
		p->bytes = 0;
	}
	bpf_spin_unlock(&guard->lock);
	if (accumulated) {
		bpf_spin_lock(&udp->lock);
		if (udp->traffic_origin == origin && session == observe_flow_since_ns &&
		    flow_accounting_active(udp->flow_id, udp->start_ns))
			udp->download_bytes += accumulated;
		bpf_spin_unlock(&udp->lock);
	}
}

/* OPEN already owns its position in the ring before the tuple publishes its ID. */
static __always_inline __u64 start_udp_flow(struct udp_conn_state *udp, __u64 now,
					    __u8 flags, __u8 origin, __u32 mark, __u16 rule_id)
{
	__u64 id = next_flow_id();

	if (!id)
		return 0;
	bpf_spin_lock(&udp->lock);
	if (!udp->flow_id) {
		udp->start_ns = now;
		udp->upload_bytes = 0;
		udp->download_bytes = 0;
		udp->mark = mark;
		udp->rule_id = rule_id;
		udp->flags = flags;
		udp->traffic_origin = origin;
		udp->flow_id = id;
	} else {
		id = 0;
	}
	bpf_spin_unlock(&udp->lock);
	return id;
}

static __noinline void
admit_inbound_udp_flow(struct __sk_buff *skb, const struct parsed_pkt *pkt,
		       const struct tuples_key *five,
		       struct udp_conn_state *udp, __u32 is_wan_u32)
{
	bool is_wan = is_wan_u32 != 0;
	__u8 origin = is_wan ? SOURCE_LOCAL : SOURCE_LAN;
	struct inbound_pending_meta *pending =
		bpf_map_lookup_elem(&udp_inbound_pending_map, five);
	struct inbound_pending_meta meta = {};

	if (pending &&
	    (__s32)(udp_conn_now() - *(volatile __u32 *)&pending->seen_sec) <=
	    UDP_CONN_STATE_TIMEOUT_S) {
		meta = *pending;
	} else if (is_wan) {
		meta.wan_ifindex = skb->ifindex;
		meta.flags = FLOW_EVENT_FLAG_WAN |
			     (skb->protocol == bpf_htons(ETH_P_IPV6) ?
			      FLOW_EVENT_FLAG_IPV6 : 0);
	}
	if (!meta.wan_ifindex)
		return;
	__u64 now = bpf_ktime_get_ns();

	if (!flow_event_admit_slot(now, FLOW_BUDGET_INBOUND)) {
		record_inbound_probe(meta.wan_ifindex, IPPROTO_UDP,
				     INBOUND_PROBE_RATE_LIMITED, skb->len);
		return;
	}
	struct kernel_flow_event *event = reserve_flow_open(now);

	if (!event)
		return;
	__u8 flow_flags = FLOW_EVENT_FLAG_INBOUND | (__u8)meta.flags;
	__u64 id = start_udp_flow(udp, now, flow_flags, origin, 0, ROUTE_RULE_NONE);

	if (!id) {
		bpf_ringbuf_discard(event, 0);
		return;
	}

	struct inbound_open_info info = {
		.flow_id = id,
		.ingress_ifindex = meta.wan_ifindex,
		.egress_ifindex = is_wan ? 0 : skb->ifindex,
		.physinif = is_wan ? 0 : skb_bridge_physinif(skb),
		.nat_dport = meta.nat_dport,
		.l4proto_type = L4ProtoType_UDP,
		.dscp = skb->protocol == bpf_htons(ETH_P_IP) ?
			ipv4_get_dscp(&pkt->l3h.iph) : ipv6_get_dscp(&pkt->l3h.ipv6h),
		.flags = flow_flags,
	};

	__builtin_memcpy(info.nat_daddr, meta.nat_daddr, sizeof(info.nat_daddr));
	if (is_wan) {
		struct pid_pname *owner = socket_owner(skb);

		if (owner) {
			info.pid = owner->pid;
			__builtin_memcpy(info.pname, owner->pname, sizeof(info.pname));
		}
	} else {
		__builtin_memcpy(info.mac, pkt->ethh.h_source, sizeof(info.mac));
	}
	submit_inbound_flow_open(event, five, &info);
}

static __noinline void
observe_inbound_udp_egress(struct __sk_buff *skb, const struct parsed_pkt *pkt,
			   const struct tuples_key *five,
			   struct udp_conn_state *udp, __u32 is_wan_u32)
{
	__u8 origin = is_wan_u32 ? SOURCE_LOCAL : SOURCE_LAN;

	if ((observe_flags & OBSERVE_FLOW_EVENTS) && !udp->flow_id) {
		admit_inbound_udp_flow(skb, pkt, five, udp, is_wan_u32);
		if (udp->flow_id)
			account_inbound_udp_request(five, origin, 0);
	}

	__u32 payload_bytes = direct_payload_size(skb, &pkt->l4h, IPPROTO_UDP,
						  pkt->offset, pkt->packet_end);

	account_udp_payload(udp, origin, payload_bytes, false);
}

static __always_inline int save_tcp_flow_with_scratch(
	struct ingress_scratch *scratch, struct tuples_key *key,
	const struct routing_result *result, __u32 fallback,
	const struct tcphdr *tcp, __u8 traffic_origin,
	__u64 flow_id, __u64 start_ns, __u8 flow_flags,
	__u32 initial_upload)
{
	if (result->outbound != OUTBOUND_DIRECT || result->capture_flags)
		return -1;
	struct tcp_flow_state *flow = &scratch->tmp.tcp_flow;

	__builtin_memset(flow, 0, sizeof(*flow));
	flow->route_epoch = result->route_epoch;
	flow->mark = result->mark;
	flow->fallback = fallback;
	flow->syn_seq = tcp->seq;
	flow->explicit_direct = !!(result->flow_flags & FLOW_EXPLICIT_DIRECT);
	flow->traffic_origin = traffic_origin;
	flow->flags = flow_flags;
	flow->rule_id = result->rule_id;
	flow->flow_id = flow_id;
	flow->start_ns = start_ns;
	flow->upload_bytes = initial_upload;
	return bpf_map_update_elem(&tcp_flow_map, key, flow, BPF_ANY);
}

static __always_inline __attribute__((unused)) int save_tcp_flow(
	struct tuples_key *key,
	const struct routing_result *result, __u32 fallback,
	const struct tcphdr *tcp, __u8 traffic_origin,
	__u64 flow_id, __u64 start_ns, __u8 flow_flags,
	__u32 initial_upload)
{
	struct ingress_scratch *scratch =
		bpf_map_lookup_elem(&ingress_scratch_map, &zero_key);

	if (!scratch)
		return -1;
	return save_tcp_flow_with_scratch(scratch, key, result, fallback, tcp,
					  traffic_origin, flow_id, start_ns,
					  flow_flags, initial_upload);
}

static __always_inline bool tcp_socket_live(struct bpf_sock *sk)
{
	bool live = sk->state != BPF_TCP_LISTEN && sk->state != BPF_TCP_TIME_WAIT &&
		sk->state != BPF_TCP_CLOSE;

	bpf_sk_release(sk);
	return live;
}

/* Separate subprograms keep the verifier's full-socket and sock-common types
 * from sharing a state load after the compiler merges their branches. */
static __noinline bool
tcp_proxy_socket_lookup(struct __sk_buff *skb, const struct tuples_key *key)
{
	struct bpf_sock_tuple tuple = {};
	__u32 size = fill_socket_tuple(&tuple, key, skb->protocol);
	struct bpf_sock *sk = bpf_skc_lookup_tcp(skb, &tuple, size, proxy_netns_id, 0);

	return sk ? tcp_socket_live(sk) : false;
}

/* The accepted socket, not the consumed handoff, owns the active proxy lifetime. */
static __noinline bool
tcp_proxy_socket_live(struct __sk_buff *skb, const struct tuples_key *key)
{
	struct bpf_sock *sk = bpf_map_lookup_elem(&tcp_proxy_socket_map, key);

	if (sk && tcp_socket_live(sk))
		return true;
	return tcp_proxy_socket_lookup(skb, key);
}

/* A nonblocking gate allows map helpers while serializing tuple replacement.
 * Colliding handshakes retry through TCP; established packets never take it. */
static __always_inline __u64 *tcp_handshake_gate(struct tuples_key *key)
{
	const __u32 *words = (const void *)key;
	__u32 hash = 2166136261U;

#pragma unroll
	for (int i = 0; i < sizeof(*key) / sizeof(*words); i++)
		hash = (hash ^ words[i]) * 16777619U;
	hash &= 1023;
	__u64 *gate = bpf_map_lookup_elem(&tcp_handshake_gate_map, &hash);

	return gate && __sync_val_compare_and_swap(gate, 0, 1) == 0 ? gate : NULL;
}

static __always_inline void tcp_handshake_release(__u64 *gate)
{
	__sync_val_compare_and_swap(gate, 1, 0);
}

static __always_inline bool tcp_handoff_live(struct tuples_key *key, __be32 syn_seq,
					     __u64 route_epoch, bool syn)
{
	struct routing_handoff *pending = bpf_map_lookup_elem(&routing_tuples_map, key);

	if (!pending)
		return false;
	__u32 now = bpf_ktime_get_ns() / NSEC_PER_SEC;

	return (__s32)(pending->expires - now) > 0 &&
	       (!syn || (pending->syn_seq == syn_seq &&
			 pending->result.route_epoch == route_epoch));
}

enum tcp_packet_action {
	TCP_PACKET_ROUTE,
	TCP_PACKET_NATIVE,
	TCP_PACKET_PROXY,
	TCP_PACKET_NATIVE_SELECTED,
};

/* tcp_flow_map holds only the properties of kernel-forwarded flows: a SYN
 * that dae routes creates or replaces them, the sender's RST removes them.
 * Proxy ownership is the setup handoff and then dae's socket, which live and
 * end with dae; a packet that neither owns is native and keeps its own mark.
 * LRU eviction thus drops a flow's mark and revocation, never its connection.
 * All SYN, SYN-ACK and RST callers hold the tuple gate. */
static __noinline int
tcp_packet_action(struct __sk_buff *skb, struct tuples_key *key,
		  const struct tcphdr *tcp, __u64 route_epoch, __u64 payload_range)
{
	__u32 payload_bytes = payload_range;
	struct tcp_flow_state *saved = bpf_map_lookup_elem(&tcp_flow_map, key);
	bool valid = false;
	bool selected = false;

	if (saved) {
		__u32 fallback = saved->fallback;
		__u32 explicit_direct = saved->explicit_direct;

		selected = explicit_direct || fallback;
		valid = saved->route_epoch == route_epoch && fallback_live(fallback);
		/* Keep the old admission available for TCP reset, but retire its observed flow. */
		if (!valid && flow_accounting_active(saved->flow_id, saved->start_ns))
			atomic_or_u64(&saved->start_ns, TCP_FLOW_CLOSE_EMITTED);
		if (stopping() && !explicit_direct)
			valid = false;
	}
	if (tcp->syn && !tcp->ack) {
		if (saved && saved->syn_seq == tcp->seq) {
			if (!valid)
				return TCP_PACKET_PROXY;
			skb->mark = saved->mark;
			if (payload_bytes && saved->traffic_origin) {
				record_direct_traffic(skb->protocol, IPPROTO_TCP, false,
						      payload_bytes);
				if (flow_accounting_active(saved->flow_id, saved->start_ns))
					__sync_fetch_and_add(&saved->upload_bytes, payload_bytes);
			}
			return selected ? TCP_PACKET_NATIVE_SELECTED : TCP_PACKET_NATIVE;
		}
		if (saved)
			discard_direct_sni(saved);
		int ret = bpf_map_delete_elem(&tcp_flow_map, key);

		if (ret && ret != -ENOENT)
			return -1;
		if (tcp_handoff_live(key, tcp->seq, route_epoch, true))
			return TCP_PACKET_PROXY;
		if (daemon_status() == DAEMON_OFFLINE) {
			if (unexpected_exit_behavior != OUTBOUND_DIRECT)
				return -1;
			struct ingress_scratch *scratch =
				bpf_map_lookup_elem(&ingress_scratch_map, &zero_key);

			if (!scratch)
				return -1;
			struct tcp_flow_state *flow = &scratch->tmp.tcp_flow;

			__builtin_memset(flow, 0, sizeof(*flow));
			flow->route_epoch = route_epoch;
			flow->mark = skb->mark;
			flow->syn_seq = tcp->seq;
			flow->rule_id = ROUTE_RULE_NONE;
			if (bpf_map_update_elem(&tcp_flow_map, key, flow, BPF_ANY))
				return -1;
			bpf_map_delete_elem(&routing_tuples_map, key);
			return TCP_PACKET_NATIVE;
		}
		return TCP_PACKET_ROUTE;
	}
	if (saved) {
		/* Revoked properties end the flow: the listener resets it. */
		if (!valid)
			return TCP_PACKET_PROXY;
		skb->mark = saved->mark;
		if (tcp->rst) {
			maybe_emit_tcp_close(key, saved,
					     TCP_CLOSE_FLAG_RST | TCP_CLOSE_FLAG_TX);
			bpf_map_delete_elem(&tcp_flow_map, key);
		} else {
			if (payload_bytes && saved->traffic_origin) {
				record_direct_traffic(skb->protocol, IPPROTO_TCP, false,
						      payload_bytes);
				if (flow_accounting_active(saved->flow_id, saved->start_ns))
					__sync_fetch_and_add(&saved->upload_bytes, payload_bytes);
			}
			if (saved->sni_pending && payload_bytes && !tcp->syn)
				sample_direct_sni(skb, key, saved, bpf_ntohl(tcp->seq),
						  payload_range);
			if (tcp->fin)
				maybe_emit_tcp_close(key, saved,
						     TCP_CLOSE_FLAG_FIN | TCP_CLOSE_FLAG_TX);
		}
		return selected ? TCP_PACKET_NATIVE_SELECTED : TCP_PACKET_NATIVE;
	}
	if (tcp_handoff_live(key, 0, 0, false) || tcp_proxy_socket_live(skb, key))
		return TCP_PACKET_PROXY;
	return stopping() ? -1 : TCP_PACKET_NATIVE;
}

static __noinline int publish_handoff(struct tuples_key *key,
				      const struct routing_result *result,
				      const struct pid_pname *pid_pname, __be32 syn_seq)
{
	struct ingress_scratch *scratch =
		bpf_map_lookup_elem(&ingress_scratch_map, &zero_key);

	if (!scratch)
		return -1;
	struct routing_handoff *handoff = &scratch->tmp.handoff;

	__builtin_memset(handoff, 0, sizeof(*handoff));
	handoff->result = *result;
	handoff->expires = bpf_ktime_get_ns() / 1000000000ULL + HANDOFF_LIFETIME_SECONDS;
	handoff->syn_seq = syn_seq;
	if (pid_pname)
		__builtin_memcpy(handoff->pname, pid_pname->pname, sizeof(handoff->pname));
	return bpf_map_update_elem(&routing_tuples_map, key, handoff, BPF_ANY);
}

static __noinline void fill_route_params(
	struct __sk_buff *skb, struct ingress_scratch *scratch,
	const struct pid_pname *pid_pname, bool is_wan)
{
	struct route_params *params = &scratch->params;
	const struct parsed_pkt *pkt = scratch_pkt(scratch);
	const struct tuples *tuples = &scratch->tuples;
	__be16 protocol = skb->protocol;
	__u32 ifindex = skb->ifindex;

	__builtin_memset(params, 0, sizeof(*params));
	params->sport = pkt->l4h.udph.source;
	params->dport = pkt->l4h.udph.dest;
	params->l4proto_type = pkt->l4proto == IPPROTO_TCP ? L4ProtoType_TCP : L4ProtoType_UDP;
	if (pkt->l4proto == IPPROTO_UDP) {
		if (is_utp(skb, pkt))
			params->l4proto_type |= L4ProtoType_uTP;
		params->is_quic = is_quic_long_header(skb, pkt);
	}
	params->ipversion_type =
		protocol == bpf_htons(ETH_P_IP) ? IpVersionType_4 : IpVersionType_6;
	params->wan_egress = is_wan;
	params->has_pname = !!pid_pname;
	if (pid_pname) {
		params->pid = pid_pname->pid;
		__builtin_memcpy(params->pname, pid_pname->pname, sizeof(params->pname));
	}
	params->dscp = tuples->dscp;
	params->ifindex = ifindex;
	params->physinif = is_wan ? 0 : skb_bridge_physinif(skb);
	__builtin_memcpy(params->mac, pkt->ethh.h_source, sizeof(params->mac));
	__builtin_memcpy(params->saddr, tuples->five.sip.u6_addr32, sizeof(params->saddr));
	__builtin_memcpy(params->daddr, tuples->five.dip.u6_addr32, sizeof(params->daddr));
	params->isdns = tuples->five.dport == bpf_htons(53);
}

/* Decode policy only; packet metadata and lifetime ownership stay with callers. */
static __always_inline void decode_route_result(struct routing_result *result,
						__s64 encoded)
{
	result->outbound = encoded;
	result->mark = encoded >> ROUTE_RESULT_MARK_SHIFT;
	result->must = (encoded >> ROUTE_RESULT_MUST_SHIFT) & 1;
	result->capture_flags = encoded >> ROUTE_RESULT_CAPTURE_SHIFT;
	if (result->outbound == OUTBOUND_DIRECT && !result->capture_flags &&
	    !(encoded & ROUTE_RESULT_SKIPPED_NOALIVE))
		result->flow_flags |= FLOW_EXPLICIT_DIRECT;
}

static __always_inline void fill_route_metadata(struct routing_result *result,
						const struct route_params *params,
						__u64 route_epoch, bool is_wan)
{
	/* WAN egress excludes forwarded traffic; a missing LAN L3 MAC is not local. */
	result->source_origin = is_wan ? SOURCE_LOCAL : SOURCE_LAN;
	result->generation = routing_generation;
	result->route_epoch = route_epoch;
	result->profile_id = params->profile_id;
	result->flow_flags |= params->l4proto_type;
	result->dscp = params->dscp;
	result->ifindex = params->ifindex;
	result->physinif = params->physinif;
	result->owner_pid = params->pid;
	__builtin_memcpy(result->mac, params->mac, sizeof(result->mac));
}

static __always_inline int do_tproxy_first_fragment(
	struct __sk_buff *skb, struct ingress_scratch *scratch,
	bool is_wan, int parse_ret)
{
	struct parsed_pkt *pkt = scratch_pkt(scratch);
	__u8 l4proto = pkt->l4proto;

	if (l4proto != IPPROTO_TCP && l4proto != IPPROTO_UDP) {
		if (stopping())
			return l4proto == IPPROTO_ICMP || l4proto == IPPROTO_ICMPV6 ?
			       TCX_NEXT : TCX_DROP;
		return l4proto && !is_extension_header(l4proto) ? TCX_NEXT : TCX_DROP;
	}
	if (parse_ret)
		return TCX_DROP;
	struct tuples *tuples = &scratch->tuples;
	__u8 original_outbound = OUTBOUND_DIRECT;
	enum route_debug_reason debug_reason = ROUTE_DEBUG_POLICY;
	__u16 matched_rule = ROUTE_RULE_NONE;
	bool new_decision = false;

	struct pid_pname *pid_pname = NULL;

	if (is_wan && pid_is_control_plane(skb, &pid_pname))
		return TCX_NEXT;
	struct device_route_state *device = device_route(pkt->ethh.h_source);
	__u64 route_epoch = device ? device->epoch : 0;

	if (device && device->updating)
		return TCX_DROP;
	if (l4proto == IPPROTO_UDP) {
		struct udp_conn_state *conn_state =
			bpf_map_lookup_elem(&udp_conn_state_map, &tuples->five);

		if (!conn_state && answers_inbound_udp(skb, is_wan, &tuples->five))
			conn_state = new_udp_conn_state(&tuples->five, true);
		if (conn_state && conn_state->is_wan_ingress_direction) {
			if (skb->mark)
				return TCX_DROP;
			goto direct;
		}
	}

	if (l4proto == IPPROTO_TCP) {
		int action = tcp_packet_action(skb, &tuples->five, &pkt->l4h.tcph, route_epoch, 0);

		/* Fragments can neither carry a mark nor split across proxy paths. */
		if (action < 0 || action == TCP_PACKET_PROXY || skb->mark)
			return TCX_DROP;
		if (action == TCP_PACKET_NATIVE || action == TCP_PACKET_NATIVE_SELECTED)
			goto direct;
	}
	struct udp_routing_cache_key *udp_key = &scratch->udp_key;
	bool isdns = tuples->five.dport == bpf_htons(53);

	if (l4proto == IPPROTO_UDP)
		fill_udp_routing_cache_key(udp_key, tuples);
	/* Online DNS is per-destination and must be classified before applying
	 * the fragment-direct rule, rather than adopting an ordinary UDP direct cache. */
	if (l4proto == IPPROTO_UDP && (!isdns || stopping())) {
		struct routing_result *saved = &scratch->route.result;

		if (bpf_map_lookup_elem(&udp_bindings_map, udp_key))
			return TCX_DROP;
		struct udp_binding source = { .source_origin = is_wan ? SOURCE_LOCAL : SOURCE_LAN };

		__builtin_memcpy(source.mac, pkt->ethh.h_source, sizeof(source.mac));
		int hit = read_udp_route(udp_key, saved, &source);

		if (hit < 0 ||
		    (hit && (saved->outbound != OUTBOUND_DIRECT ||
			     saved->mark || saved->capture_flags)))
			return TCX_DROP;
		if (hit && !isdns)
			goto direct;
	}
	/* Later fragments cannot prove an offline lifetime; do not admit a new
	 * fragmented UDP source using rules that crash mode has bypassed. */
	if (daemon_status() == DAEMON_OFFLINE)
		return TCX_DROP;

	struct route_params *params = &scratch->params;

	fill_route_params(skb, scratch, pid_pname, is_wan);

	__s64 route_result = route(params, &scratch->state);

	if (route_result < 0 ||
	    ((route_result & ROUTE_RESULT_SKIPPED_NOALIVE) &&
	     route_connectivity_offline() != scratch->state.offline) ||
	    (route_result >> ROUTE_RESULT_CAPTURE_SHIFT))
		return TCX_DROP;
	struct routing_result *decoded = &scratch->route.result;
	__u32 fallback = 0;

	__builtin_memset(decoded, 0, sizeof(*decoded));
	decode_route_result(decoded, route_result);
	matched_rule = scratch->state.matched_rule;
	if (observe_flags & (OBSERVE_ROUTE_LOG | OBSERVE_FLOW_EVENTS))
		original_outbound = decoded->outbound;
	if (decoded->outbound == OUTBOUND_BLOCK) {
		if (observe_flags & (OBSERVE_ROUTE_LOG | OBSERVE_FLOW_EVENTS)) {
			enum route_debug_reason reason = route_debug_policy_reason(route_result);

			record_route_decision(params, original_outbound,
					      reason, FLOW_EVENT_BLOCK, matched_rule);
		}
		return TCX_DROP;
	}
	if (stopping() && !(decoded->flow_flags & FLOW_EXPLICIT_DIRECT))
		return TCX_DROP;
	if (!stopping() && degrade_unavailable(decoded, skb->protocol, l4proto, &fallback)) {
		if (observe_flags & (OBSERVE_ROUTE_LOG | OBSERVE_FLOW_EVENTS)) {
			record_route_decision(params, original_outbound,
					      ROUTE_DEBUG_NO_CONNECTIVITY, FLOW_EVENT_BLOCK,
					      matched_rule);
		}
		return TCX_DROP;
	}
	if (decoded->outbound == OUTBOUND_DIRECT) {
		if (!fallback_live(fallback) || decoded->mark || skb->mark)
			return TCX_DROP;
		bool must = decoded->must;

		decoded->must = 0;
		decoded->flow_flags |= FLOW_OBSERVABLE_DIRECT;
		decoded->rule_id = matched_rule;
		fill_route_metadata(decoded, params, route_epoch, is_wan);
		if (l4proto == IPPROTO_UDP) {
			if (!isdns || must) {
				if (isdns && must &&
				    bpf_map_lookup_elem(&udp_bindings_map, udp_key))
					return TCX_DROP;
				int saved = save_udp_route(udp_key, decoded, fallback);

				if (saved < 0 || decoded->outbound != OUTBOUND_DIRECT ||
				    decoded->mark || decoded->capture_flags)
					return TCX_DROP;
				if (observe_flags & (OBSERVE_ROUTE_LOG | OBSERVE_FLOW_EVENTS))
					new_decision = !saved;
			} else if (observe_flags & (OBSERVE_ROUTE_LOG | OBSERVE_FLOW_EVENTS)) {
				new_decision = true;
			}
		} else {
			__u8 flow_flags = (is_wan ? FLOW_EVENT_FLAG_WAN : 0) |
				(skb->protocol == bpf_htons(ETH_P_IPV6) ? FLOW_EVENT_FLAG_IPV6 : 0);

			/* Fragmented TCP uses traffic_origin=0 (skipped by reply accounting),
			 * so omit flow_id to avoid unclosable flows while preserving route logs.
			 */
			if (save_tcp_flow_with_scratch(scratch, &tuples->five, decoded, fallback,
						       &pkt->l4h.tcph, 0, 0, 0, flow_flags, 0))
				return TCX_DROP;
			bpf_map_delete_elem(&routing_tuples_map, &tuples->five);
			if (observe_flags & (OBSERVE_ROUTE_LOG | OBSERVE_FLOW_EVENTS))
				new_decision = true;
		}
		if (observe_flags & (OBSERVE_ROUTE_LOG | OBSERVE_FLOW_EVENTS))
			debug_reason = original_outbound != OUTBOUND_DIRECT ?
				ROUTE_DEBUG_NO_CONNECTIVITY :
				route_debug_policy_reason(route_result);
		goto direct;
	}

	/* Proxying only the first fragment would split the datagram across paths. */
	return TCX_DROP;

direct:
	device = device_route(pkt->ethh.h_source);
	if (device && (device->updating || device->epoch != route_epoch))
		return TCX_DROP;
	/* Fragment payload cannot be attributed to a tuple beyond the first fragment. */
	if (l4proto == IPPROTO_UDP && !track_udp_conn_state(&tuples->five, false))
		return TCX_DROP;
	skb->mark = 0;
	if (new_decision && (observe_flags & OBSERVE_ROUTE_LOG)) {
		if (!is_wan)
			scratch->params.egress_ifindex =
				lookup_wan_egress_ifindex(skb, &scratch->params, 0);

		record_route_decision(&scratch->params, original_outbound,
				      debug_reason, FLOW_EVENT_OPEN, matched_rule);
	}
	return TCX_NEXT;
}

static __noinline void observe_api_client(
	struct __sk_buff *skb, const struct tuples_key *key, const struct ethhdr *ethh,
	u32 link_h_len)
{
	struct api_client client = {
		.observed_at = bpf_ktime_get_ns(),
		.ifindex = skb->ifindex,
		.physinif = skb_bridge_physinif(skb),
		.link_type = link_h_len == ETH_HLEN ? API_CLIENT_LINK_ETHERNET : API_CLIENT_LINK_IP,
	};

	if (link_h_len == ETH_HLEN)
		__builtin_memcpy(client.mac, ethh->h_source, sizeof(client.mac));
	/* Userspace verifies this packet's MAC against its scoped L3 neighbor. */
	bpf_map_update_elem(&api_client_map, key, &client, BPF_ANY);
}

static __noinline void observe_direct_domain(const void *ip)
{
	struct domain_activity_slot *slot = bpf_map_lookup_elem(&domain_activity_slots, ip);

	if (!slot)
		return;
	__u64 old = *(volatile __u64 *)&slot->last_seen_ns;
	__u64 now = bpf_ktime_get_ns();

	if (now <= old || (old && now - old < 5 * NSEC_PER_SEC) || daemon_offline() ||
	    __sync_val_compare_and_swap(&slot->last_seen_ns, old, now) != old)
		return;
	struct domain_activity_event *event = reserve_kernel_event(&domain_activity_events,
						   sizeof(*event), &domain_activity_losses);

	/* The updated slot remains available to a userspace rescan. */
	if (!event)
		return;
	__builtin_memcpy(event->ip, ip, sizeof(event->ip));
	event->token = slot->token;
	event->last_seen_ns = now;
	bpf_ringbuf_submit(event, 0);
}

// Routing and redirect the packet back.
static __always_inline int do_tproxy_unfragmented(
	struct __sk_buff *skb, struct ingress_scratch *scratch,
	bool is_wan, u32 link_h_len, bool mac_in_headroom, int parse_ret)
{
	struct parsed_pkt *pkt = scratch_pkt(scratch);
	__u8 l4proto = pkt->l4proto;

	if (parse_ret)
		return parse_ret == 2 || !stopping() ? TCX_NEXT : TCX_DROP;
	if (l4proto == IPPROTO_ICMPV6)
		return TCX_NEXT;

	struct tuples *tuples = &scratch->tuples;

	// Preserve these scalars before helpers can invalidate the verifier's skb knowledge.
	u16 protocol = skb->protocol;
	u32 ifindex = skb->ifindex;
	struct pid_pname *pid_pname = NULL;

	if (is_wan && pid_is_control_plane(skb, &pid_pname)) {
		// From control plane. Direct.
		return TCX_NEXT;
	}

	/* Observe the actual LAN ingress before direct TCP's established-flow
	 * shortcut. This keeps HTTP keep-alive requests fresh without depending
	 * on the L3 route device, ARP device, or bridge/bond topology.
	 */
	bool api_destination = is_api_destination(&tuples->five);

	if (!is_wan && api_destination)
		observe_api_client(skb, &tuples->five, &pkt->ethh, link_h_len);

	bool isdns = tuples->five.dport == bpf_htons(53);

	bool exempt = api_destination &&
		(api_ingress_slot == (__u32)-1 ||
		 api_ingress_matches(api_ingress_slot, is_wan ? 0 : ifindex));
	struct device_route_state *device = exempt ? NULL : device_route(pkt->ethh.h_source);

	if (device && device->updating)
		return TCX_DROP;
	__u64 route_epoch = device ? device->epoch : 0;

	struct tuples_key *routing_tuples_key = &tuples->five;
	struct dns_handoff *dns = NULL;
	struct udp_conn_state *udp = NULL;
	__u8 traffic_origin = SOURCE_UNKNOWN;

	if (l4proto == IPPROTO_TCP) {
		int action = tcp_packet_action(skb, routing_tuples_key, &pkt->l4h.tcph,
					       route_epoch, ((__u64)pkt->offset << 32) |
					       (pkt->packet_end - pkt->offset));

		if (action < 0)
			return TCX_DROP;
		if (action == TCP_PACKET_NATIVE_SELECTED) {
			const struct tcphdr *tcp = &pkt->l4h.tcph;

			if (!exempt && !tcp->rst && !(tcp->syn && tcp->ack) &&
			    (tcp->syn || pkt->offset < pkt->packet_end))
				observe_direct_domain(&tuples->five.dip);
			return TCX_NEXT;
		}
		if (action == TCP_PACKET_NATIVE) {
			if (observe_flags & (OBSERVE_FLOW_EVENTS | OBSERVE_DRAIN_FLOWS))
				observe_inbound_tcp_egress(skb, pkt, routing_tuples_key,
							   pid_pname, is_wan);
			return TCX_NEXT;
		}
		if (action == TCP_PACKET_PROXY)
			goto control_plane;
	}

	bool crashed = l4proto == IPPROTO_UDP && daemon_status() == DAEMON_OFFLINE;

	if (l4proto == IPPROTO_UDP) {
		struct tuples_key *five = &tuples->five;

		udp = touch_udp_conn_state(five);

		if (!udp)
			udp = new_udp_conn_state(five, answers_inbound_udp(skb, is_wan, five));
		if (!udp)
			return TCX_DROP;
		if (udp->is_wan_ingress_direction) {
			/* Reply (outbound) of an inbound flow -> direct. */
			if (observe_flags & (OBSERVE_FLOW_EVENTS | OBSERVE_DRAIN_FLOWS))
				observe_inbound_udp_egress(skb, pkt, five, udp, is_wan);
			return TCX_NEXT;
		}
	}

	struct routing_result *routing_result = &scratch->route.result;
	__u32 fallback = 0;
	__u8 original_outbound = OUTBOUND_DIRECT;
	enum route_debug_reason debug_reason = ROUTE_DEBUG_POLICY;
	bool new_decision = false;

	struct udp_routing_cache_key *udp_key = &scratch->udp_key;

	if (l4proto == IPPROTO_UDP)
		fill_udp_routing_cache_key(udp_key, tuples);
	/* Online DNS is per-destination. Crash bypass must not let an old proxy
	 * source escape its binding merely by sending to a DNS destination. */
	if (l4proto == IPPROTO_UDP && (!isdns || crashed || stopping())) {
		struct udp_binding *binding = bpf_map_lookup_elem(&udp_bindings_map, udp_key);
		struct udp_binding source = { .source_origin = is_wan ? SOURCE_LOCAL : SOURCE_LAN };

		__builtin_memcpy(source.mac, pkt->ethh.h_source, sizeof(source.mac));
		if (binding) {
			/* Its endpoint releases the old source before a new lifetime starts. */
			if (binding->route_epoch != route_epoch ||
			    !udp_source_matches(binding->source_origin, binding->mac, &source))
				return TCX_DROP;
			goto control_plane;
		}
		int hit = read_udp_route(udp_key, routing_result, &source);

		if (hit < 0)
			return TCX_DROP;
		/* During replacement only this DNS packet's route can prove explicit direct. */
		if (hit && (!isdns || crashed))
			goto selected;
	}

	struct route_params *params = &scratch->params;

	__builtin_memset(routing_result, 0, sizeof(*routing_result));
	fill_route_params(skb, scratch, pid_pname, is_wan);

	if (crashed) {
		if (unexpected_exit_behavior != OUTBOUND_DIRECT)
			return TCX_DROP;
		routing_result->outbound = OUTBOUND_DIRECT;
		routing_result->mark = skb->mark;
		routing_result->rule_id = ROUTE_RULE_NONE;
		fill_route_metadata(routing_result, params, route_epoch, is_wan);
		if (l4proto == IPPROTO_UDP && save_udp_route(udp_key, routing_result, 0) < 0)
			return TCX_DROP;
		goto selected;
	}

	__s64 route_ret = route(params, &scratch->state);

	if (route_ret < 0 ||
	    ((route_ret & ROUTE_RESULT_SKIPPED_NOALIVE) &&
	     route_connectivity_offline() != scratch->state.offline))
		return TCX_DROP;
	decode_route_result(routing_result, route_ret);
	routing_result->rule_id = scratch->state.matched_rule;

	if (observe_flags & (OBSERVE_ROUTE_LOG | OBSERVE_FLOW_EVENTS))
		original_outbound = routing_result->outbound;
	if (routing_result->outbound == OUTBOUND_BLOCK) {
		if (observe_flags & (OBSERVE_ROUTE_LOG | OBSERVE_FLOW_EVENTS)) {
			record_route_decision(params, original_outbound,
					      route_debug_policy_reason(route_ret),
					      FLOW_EVENT_BLOCK, routing_result->rule_id);
		}
		return TCX_DROP;
	}
	if (stopping() && !(routing_result->flow_flags & FLOW_EXPLICIT_DIRECT))
		return TCX_DROP;
	if (!stopping() && !routing_result->capture_flags &&
	    degrade_unavailable(routing_result, protocol, l4proto, &fallback)) {
		if (observe_flags & (OBSERVE_ROUTE_LOG | OBSERVE_FLOW_EVENTS)) {
			record_route_decision(params, original_outbound,
					      ROUTE_DEBUG_NO_CONNECTIVITY, FLOW_EVENT_BLOCK,
					      routing_result->rule_id);
		}
		return TCX_DROP;
	}
	if (observe_flags & (OBSERVE_ROUTE_LOG | OBSERVE_FLOW_EVENTS)) {
		new_decision = true;
		debug_reason = original_outbound != routing_result->outbound ?
			ROUTE_DEBUG_NO_CONNECTIVITY : route_debug_policy_reason(route_ret);
	}
	fill_route_metadata(routing_result, params, route_epoch, is_wan);
	if (routing_result->outbound == OUTBOUND_DIRECT && !routing_result->capture_flags)
		routing_result->flow_flags |= FLOW_OBSERVABLE_DIRECT;
	if (l4proto == IPPROTO_UDP && (!isdns || routing_result->must)) {
		bool dns_must = isdns && routing_result->must;

		if (dns_must) {
			struct udp_binding *binding =
				bpf_map_lookup_elem(&udp_bindings_map, udp_key);
			struct udp_binding source = {
				.source_origin = routing_result->source_origin,
			};

			__builtin_memcpy(source.mac, routing_result->mac, sizeof(source.mac));
			/* A live endpoint can outlast its initial routing-cache entry. */
			if (binding &&
			    (binding->route_epoch != route_epoch ||
			     !udp_source_matches(binding->source_origin, binding->mac, &source)))
				return TCX_DROP;
		}
		int saved = save_udp_route(udp_key, routing_result, fallback);

		if (saved < 0)
			return TCX_DROP;
		if (saved)
			new_decision = false;
		/* Adopt the source's existing outbound/mark, but do not let its
		 * non-DNS decision admit this explicitly bypassed packet to DNS plugins.
		 * This is per-packet: the cached source decision stays unchanged. */
		if (dns_must)
			routing_result->must = 1;
	}

selected:
	if (stopping() && !(routing_result->flow_flags & FLOW_EXPLICIT_DIRECT))
		return TCX_DROP;
	/* A membership commit may have raced route evaluation. */
	device = exempt ? NULL : device_route(pkt->ethh.h_source);
	if (device && (device->updating || device->epoch != route_epoch))
		return TCX_DROP;
	if (routing_result->outbound == OUTBOUND_DIRECT && !routing_result->capture_flags) {
		if (!fallback_live(fallback))
			return TCX_DROP;
		if (!api_destination && (routing_result->flow_flags & FLOW_OBSERVABLE_DIRECT))
			traffic_origin = is_wan ? SOURCE_LOCAL : SOURCE_LAN;
		goto direct;
	}
	if (daemon_offline())
		return TCX_DROP;
	if (l4proto == IPPROTO_UDP && isdns) {
		dns = &scratch->dns;
		__builtin_memset(dns, 0, sizeof(*dns));
		dns->reply.tuple = tuples->five;
		dns->result = *routing_result;
		if (pid_pname)
			__builtin_memcpy(dns->pname, pid_pname->pname, sizeof(dns->pname));
	} else if (publish_handoff(routing_tuples_key, routing_result, pid_pname,
				   l4proto == IPPROTO_TCP ? pkt->l4h.tcph.seq : 0)) {
		return TCX_DROP;
	}

control_plane:
	// Assign to control plane.
	if (prep_redirect_to_control_plane_scratch(skb, is_wan,
						   mac_in_headroom ? 0 : link_h_len,
						   scratch, dns))
		return TCX_DROP;
	if (udp && udp->traffic_origin)
		close_udp_flow(&tuples->five, udp);
	return bpf_redirect(PARAM.dae0_ifindex, 0);

direct:
	skb->mark = routing_result->mark;
	__u32 payload_bytes = traffic_origin ?
		direct_payload_size(skb, &pkt->l4h, l4proto, pkt->offset, pkt->packet_end) : 0;

	bool want_flow = (observe_flags & OBSERVE_FLOW_EVENTS) && traffic_origin &&
			 (!udp || !udp->flow_id);
	bool want_log = new_decision && (observe_flags & OBSERVE_ROUTE_LOG);
	struct kernel_flow_event *event = NULL;
	__u64 now = 0;
	__u64 flow_id = 0;
	__u8 flags = (is_wan ? FLOW_EVENT_FLAG_WAN : 0) |
		     (protocol == bpf_htons(ETH_P_IPV6) ? FLOW_EVENT_FLAG_IPV6 : 0);

	if (want_log || want_flow) {
		now = bpf_ktime_get_ns();
		event = reserve_route_event(now);
	}
	if (udp) {
		if (udp->traffic_origin != traffic_origin)
			udp->traffic_origin = traffic_origin;
		if (event && want_flow)
			flow_id = start_udp_flow(udp, now, flags, traffic_origin,
						 routing_result->mark, routing_result->rule_id);
		if (traffic_origin)
			account_udp_payload(udp, traffic_origin, payload_bytes, false);
	} else {
		if (event && want_flow)
			flow_id = next_flow_id();
		if (save_tcp_flow_with_scratch(scratch, routing_tuples_key, routing_result,
					       fallback, &pkt->l4h.tcph, traffic_origin,
					       flow_id, now & TCP_FLOW_START_NS_MASK, flags,
					       flow_id ? payload_bytes : 0)) {
			if (event)
				bpf_ringbuf_discard(event, 0);
			return TCX_DROP;
		}
		bpf_map_delete_elem(&routing_tuples_map, routing_tuples_key);
	}
	if (event && !flow_id && !want_log) {
		bpf_ringbuf_discard(event, 0);
		event = NULL;
	}
	if (event) {
		if (!new_decision) {
			fill_route_params(skb, scratch, pid_pname, is_wan);
			scratch->params.profile_id = routing_result->profile_id;
			original_outbound = routing_result->outbound;
			debug_reason = ROUTE_DEBUG_POLICY;
		}
		if (!is_wan)
			scratch->params.egress_ifindex =
				lookup_wan_egress_ifindex(skb, &scratch->params,
							  routing_result->mark);
		__u32 meta = pack_flow_event_meta(OUTBOUND_DIRECT, original_outbound,
						  debug_reason, FLOW_EVENT_OPEN);

		event->flow_id = flow_id;
		submit_route_event(event, &scratch->params, routing_result->mark, meta,
				   routing_result->rule_id);
		if (flow_id && !udp && routing_tuples_key->dport == bpf_htons(443) &&
		    !payload_bytes)
			arm_direct_sni(routing_tuples_key, pkt->l4h.tcph.seq, flow_id);
	}
	if (traffic_origin)
		record_direct_traffic(protocol, l4proto, false, payload_bytes);
	if (!exempt && (routing_result->flow_flags & FLOW_OBSERVABLE_DIRECT))
		observe_direct_domain(&tuples->five.dip);
	return TCX_NEXT;
}

struct sk_buff___dae_mac_header {
	__u16 mac_len;
	__u16 mac_header;
	__u16 network_header;
	unsigned char *head;
	unsigned char *data;
} __attribute__((preserve_access_index));

static __always_inline bool ingress_mac_in_headroom(struct __sk_buff *ctx)
{
	struct sk_buff___dae_mac_header *skb = bpf_cast_to_kern_ctx(ctx);

	/* A generic XDP copy can leave the MAC in headroom with mac_len zero.
	 * In that case TCX exposes the network header at the start of data.
	 */
	return !skb->mac_len &&
	       skb->network_header == skb->mac_header + ETH_HLEN &&
	       skb->data == skb->head + skb->network_header;
}

static __always_inline int do_tproxy(struct __sk_buff *skb, bool is_wan,
				     u32 link_h_len)
{
	struct ingress_scratch *scratch = bpf_map_lookup_elem(&ingress_scratch_map, &zero_key);

	if (!scratch)
		return TCX_DROP;
	struct parsed_pkt *pkt = scratch_pkt(scratch);
	bool mac_in_headroom = !is_wan && link_h_len && ingress_mac_in_headroom(skb);
	int ret = parse_transport_pkt(skb, mac_in_headroom ? 0 : link_h_len, pkt);

	if (ret < 0)
		return TCX_DROP;
	if (mac_in_headroom &&
	    bpf_skb_load_bytes_relative(skb, 0, &pkt->ethh, sizeof(pkt->ethh), BPF_HDR_START_MAC))
		return TCX_DROP;
	if (pkt->fragment_state != FRAGMENT_NONE) {
		struct device_route_state *device = device_route(pkt->ethh.h_source);

		if (device && device->updating)
			return TCX_DROP;
	}
	if (pkt->fragment_state == FRAGMENT_NONFIRST)
		return daemon_offline() ? TCX_DROP : TCX_NEXT;
	__u64 *gate = NULL;
	bool tcp = !ret && pkt->l4proto == IPPROTO_TCP;

	if (tcp && pkt->l4h.tcph.syn &&
	    (pkt->l4h.tcph.rst || pkt->l4h.tcph.fin))
		return TCX_DROP;
	if (tcp || (!ret && pkt->l4proto == IPPROTO_UDP))
		get_tuples(skb, &scratch->tuples, &pkt->l3h, &pkt->l4h, pkt->l4proto);
	if (tcp && (pkt->l4h.tcph.syn || pkt->l4h.tcph.rst)) {
		gate = tcp_handshake_gate(&scratch->tuples.five);
		if (!gate)
			return TCX_DROP;
	}
	if (pkt->fragment_state == FRAGMENT_FIRST)
		ret = do_tproxy_first_fragment(skb, scratch, is_wan, ret);
	else
		ret = do_tproxy_unfragmented(skb, scratch, is_wan, link_h_len,
					     mac_in_headroom, ret);
	if (gate)
		tcp_handshake_release(gate);
	return ret;
}

/* Return traffic toward LAN hosts (lan_egress) or local sockets (wan_ingress),
 * before NAT and the firewall on WAN ingress. */
static __always_inline int do_reply_path(struct __sk_buff *skb, u32 link_h_len,
					 bool wan)
{
	struct parsed_pkt pkt;
	int ret = parse_transport_pkt(skb, link_h_len, &pkt);

	if (ret < 0) {
		bpf_printk("parse_transport: %d", ret);
		return TCX_DROP;
	}
	if (pkt.fragment_state == FRAGMENT_NONFIRST)
		return stopping() ? TCX_DROP : TCX_NEXT;
	if (ret)
		return ret == 2 || !stopping() ? TCX_NEXT : TCX_DROP;

	if (!wan && skb->ingress_ifindex == NOWHERE_IFINDEX &&
	    pkt.l4proto == IPPROTO_ICMPV6 &&
	    pkt.l4h.icmp6h.icmp6_type == NDP_REDIRECT) {
		// Only drop NDP_REDIRECT packets from localhost on LAN egress.
		return TCX_DROP;
	}

	if (pkt.l4proto == IPPROTO_TCP && pkt.fragment_state == FRAGMENT_NONE &&
	    skb->cb[0] != DAE_REPLY_MARK) {
		__u32 payload_bytes = pkt.offset < pkt.packet_end ?
			pkt.packet_end - pkt.offset : 0;
		bool check_close = pkt.l4h.tcph.rst || pkt.l4h.tcph.fin;
		bool is_syn = pkt.l4h.tcph.syn && !pkt.l4h.tcph.ack;
		bool check_inbound =
			(observe_flags & (OBSERVE_FLOW_EVENTS | OBSERVE_DRAIN_FLOWS)) &&
			(is_syn || payload_bytes || check_close ||
			 ((observe_flags & OBSERVE_FLOW_EVENTS) && pkt.l4h.tcph.ack));

		if (payload_bytes || check_close || check_inbound) {
			struct tuples tuples;
			struct tuples_key reversed;

			get_tuples(skb, &tuples, &pkt.l3h, &pkt.l4h, pkt.l4proto);
			copy_reversed_tuples(&tuples.five, &reversed);
			struct tcp_flow_state *flow = bpf_map_lookup_elem(&tcp_flow_map, &reversed);

			/* WAN ingress also sees forwarded downloads; count those only on LAN egress. */
			if (flow && flow->traffic_origin == (wan ? SOURCE_LOCAL : SOURCE_LAN)) {
				if (payload_bytes) {
					record_direct_traffic(skb->protocol, pkt.l4proto, true,
							      payload_bytes);
					if (flow_accounting_active(flow->flow_id, flow->start_ns))
						__sync_fetch_and_add(&flow->download_bytes,
								     payload_bytes);
				}
				if (check_close)
					maybe_emit_tcp_close(&reversed, flow,
							     (pkt.l4h.tcph.rst ?
							      TCP_CLOSE_FLAG_RST : 0) |
							     (pkt.l4h.tcph.fin ?
							      TCP_CLOSE_FLAG_FIN : 0));
			} else if (check_inbound) {
				observe_inbound_tcp_ingress(skb, &pkt, &tuples.five,
							    &reversed, wan);
			}
		}
	}
	// Update UDP Conntrack
	if (pkt.l4proto == IPPROTO_UDP) {
		struct tuples tuples;
		struct tuples_key reversed_tuples_key;

		get_tuples(skb, &tuples, &pkt.l3h, &pkt.l4h, pkt.l4proto);
		copy_reversed_tuples(&tuples.five, &reversed_tuples_key);
		struct udp_routing_cache_key source = {
			.sip = tuples.five.dip,
			.sport = tuples.five.dport,
		};
		/* Replies renew only current-generation caches, releasing retired timer programs. */
		read_udp_route(&source, NULL, NULL);

		/* A packet without state may start an inbound flow, whose replies
		 * leave directly; its state waits for the answer. On WAN ingress,
		 * only a local socket can answer: NAT and forwarded flows get their
		 * state on LAN egress, and WAN egress recognizes replies of local
		 * sockets behind NAT. dae's relayed replies belong to proxied
		 * associations and start outbound state. */
		bool relayed = skb->cb[0] == DAE_REPLY_MARK;

		if (relayed) {
			/* Reinjection must not create a reversed original after host CT expired. */
			if (wan && lookup_ct_direction(skb, &tuples.five) != CT_REPLY)
				return TCX_DROP;
			skb->cb[0] = 0;
		}
		struct udp_conn_state *state = touch_udp_conn_state(&reversed_tuples_key);

		__u8 origin = wan ? SOURCE_LOCAL : SOURCE_LAN;
		__u32 bytes = 0;

		if (!relayed && pkt.fragment_state == FRAGMENT_NONE &&
		    ((state && state->traffic_origin == origin) ||
		     (observe_flags & OBSERVE_FLOW_EVENTS)))
			bytes = direct_payload_size(skb, &pkt.l4h, IPPROTO_UDP,
						    pkt.offset, pkt.packet_end);
		if (state) {
			if (bytes && state->is_wan_ingress_direction && !state->flow_id &&
			    (observe_flags & OBSERVE_FLOW_EVENTS)) {
				account_inbound_udp_request(&reversed_tuples_key, origin, bytes);
			} else if (bytes && state->traffic_origin == origin) {
				if (!state->is_wan_ingress_direction)
					record_direct_traffic(skb->protocol, pkt.l4proto,
							      true, bytes);
				account_udp_payload(state, origin, bytes, true);
			}
			return TCX_NEXT;
		}
		if (relayed && !new_udp_conn_state(&reversed_tuples_key, false))
			return TCX_DROP;
		if (!relayed) {
			bool local_ok = !wan || udp_to_local_socket(skb, &tuples.five);

			if (local_ok ||
			    (observe_flags & (OBSERVE_FLOW_EVENTS | OBSERVE_DRAIN_FLOWS))) {
				int direction = attached_ct_direction(skb);

				if (direction == CT_UNKNOWN)
					direction = lookup_ct_direction(skb, &tuples.five);
				/* Old outbound replies in a fresh generation are not inbound requests. */
				if (local_ok && direction == CT_ORIGINAL)
					note_inbound_udp(skb, &reversed_tuples_key, &pkt.ethh, wan);
				if (!local_ok && direction != CT_REPLY)
					record_inbound_probe(skb->ifindex, IPPROTO_UDP,
							     INBOUND_PROBE_NO_LOCAL_LISTENER,
							     skb->len);
				/* WAN ingress precedes local DNAT/REDIRECT and conntrack.
				 * Only a confirmed reply can claim the tentative WAN bytes. */
				if (bytes && (observe_flags & OBSERVE_FLOW_EVENTS) &&
				    (direction == CT_ORIGINAL ||
				     (wan && direction == CT_UNKNOWN)) &&
				    (wan || is_wan_ifindex(skb->ingress_ifindex)))
					account_inbound_udp_request(&reversed_tuples_key,
								    origin, bytes);
			}
		}
	}

	return TCX_NEXT;
}

SEC("tc/lan_egress_l2")
int lan_egress_l2(struct __sk_buff *skb)
{
	return do_reply_path(skb, ETH_HLEN, false);
}

SEC("tc/lan_egress_l3")
int lan_egress_l3(struct __sk_buff *skb)
{
	return do_reply_path(skb, 0, false);
}

SEC("tc/lan_ingress_l2")
int lan_ingress_l2(struct __sk_buff *skb)
{
	return do_tproxy(skb, false, ETH_HLEN);
}

SEC("tc/lan_ingress_l3")
int lan_ingress_l3(struct __sk_buff *skb)
{
	return do_tproxy(skb, false, 0);
}

SEC("tc/wan_ingress_l2")
int tproxy_wan_ingress_l2(struct __sk_buff *skb)
{
	return do_reply_path(skb, ETH_HLEN, true);
}

SEC("tc/wan_ingress_l3")
int tproxy_wan_ingress_l3(struct __sk_buff *skb)
{
	return do_reply_path(skb, 0, true);
}

// We cannot modify the dest address here.
// So we redirect to dae0, using ingress path in dae0peer.
static __always_inline int do_tproxy_wan_egress(struct __sk_buff *skb, u32 link_h_len)
{
	// Skip packets not from localhost.
	if (skb->ingress_ifindex != NOWHERE_IFINDEX)
		return TCX_NEXT;

	return do_tproxy(skb, true, link_h_len);
}

SEC("tc/wan_egress_l2")
int tproxy_wan_egress_l2(struct __sk_buff *skb)
{
	return do_tproxy_wan_egress(skb, ETH_HLEN);
}

SEC("tc/wan_egress_l3")
int tproxy_wan_egress_l3(struct __sk_buff *skb)
{
	return do_tproxy_wan_egress(skb, 0);
}

// Proxy traffic. Attached at Netkit primary or veth peer TCX ingress.
SEC("netkit/primary")
int tproxy_dae0peer_ingress(struct __sk_buff *skb)
{
	// Only packets redirected from wan_egress or lan_ingress have this cb mark.
	__u32 mark = skb->cb[0];
	__u64 cookie = (__u64)skb->cb[2] << 32 | skb->cb[1];

	if (mark != TPROXY_MARK && mark != DNS_METADATA_MARK)
		return TC_ACT_SHOT;
	if (mark == DNS_METADATA_MARK &&
	    (!cookie || cookie >> 63 ||
	     bpf_skb_set_tstamp(skb, cookie, BPF_SKB_TSTAMP_UNSPEC)))
		return TC_ACT_SHOT;
	skb->cb[0] = 0;
	skb->cb[1] = 0;
	skb->cb[2] = 0;

	/*
   * ip rule add fwmark 0x8000000/0x8000000 table 2023
   * ip route add local default dev lo table 2023
   * ip -6 rule add fwmark 0x8000000/0x8000000 table 2023
   * ip -6 route add local default dev lo table 2023

   * ip rule del fwmark 0x8000000/0x8000000 table 2023
   * ip route del local default dev lo table 2023
   * ip -6 rule del fwmark 0x8000000/0x8000000 table 2023
   * ip -6 route del local default dev lo table 2023
	 */
	// TODO: Redirect directly to lo?
	skb->mark = mark;
	if (bpf_skb_change_type(skb, PACKET_HOST))
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

/* Move the cookie into the trusted cb channel before qdisc interprets SCM_TXTIME. */
SEC("tc/dae0peer_egress")
int tproxy_dae0peer_egress(struct __sk_buff *skb)
{
	if (skb->mark != DNS_REPLY_MARK) {
		skb->cb[0] = DAE_REPLY_MARK;
		return TCX_NEXT;
	}
	/* Read tstamp_type first so the verifier permits delivery timestamp access. */
	__u8 type = *(volatile __u8 *)&skb->tstamp_type;
	__u64 cookie = skb->tstamp;

	if (type != BPF_SKB_TSTAMP_DELIVERY_MONO || !cookie || cookie >> 63)
		return TCX_DROP;
	skb->cb[0] = DNS_REPLY_MARK;
	skb->cb[1] = cookie;
	skb->cb[2] = cookie >> 32;
	if (bpf_skb_set_tstamp(skb, 0, BPF_SKB_TSTAMP_UNSPEC))
		return TCX_DROP;
	skb->mark = 0;
	return TCX_NEXT;
}

/* Shutdown resets and DNS replies share one parse of the IPv6 extension chain. */
static __always_inline bool
valid_dae0_reply(struct __sk_buff *skb, const struct dns_reply *reply)
{
	struct parsed_pkt pkt;
	struct tuples tuples;
	int ret = parse_transport_pkt(skb, ETH_HLEN, &pkt);
	__u8 protocol = pkt.l4proto;

	if (!reply)
		return !ret && pkt.fragment_state == FRAGMENT_NONE &&
			protocol == IPPROTO_TCP && pkt.l4h.tcph.rst;
	if (ret < 0 || (ret && pkt.fragment_state != FRAGMENT_NONFIRST) ||
	    (skb->protocol != bpf_htons(ETH_P_IP) && skb->protocol != bpf_htons(ETH_P_IPV6)))
		return false;
	/* The ingress parser stops at a non-first IPv6 fragment header; read its next protocol. */
	if (pkt.fragment_state == FRAGMENT_NONFIRST && skb->protocol == bpf_htons(ETH_P_IPV6) &&
	    bpf_skb_load_bytes(skb, pkt.offset, &protocol, sizeof(protocol)))
		return false;
	if (protocol != IPPROTO_UDP || reply->tuple.l4proto != IPPROTO_UDP)
		return false;
	get_tuples(skb, &tuples, &pkt.l3h, &pkt.l4h, protocol);
	if (__builtin_memcmp(&tuples.five.sip, &reply->tuple.dip, sizeof(union ip6)) ||
	    __builtin_memcmp(&tuples.five.dip, &reply->tuple.sip, sizeof(union ip6)))
		return false;
	if (pkt.fragment_state == FRAGMENT_NONFIRST)
		return true;
	if (tuples.five.sport != reply->tuple.dport || tuples.five.dport != reply->tuple.sport)
		return false;
	__u32 payload = bpf_ntohs(pkt.l4h.udph.len) - sizeof(struct udphdr);

	return pkt.fragment_state == FRAGMENT_FIRST ? payload >= pkt.packet_end - pkt.offset :
		payload == pkt.packet_end - pkt.offset;
}

// Reply traffic. Attached at Netkit peer or veth host TCX ingress.
SEC("netkit/peer")
int tproxy_dae0_ingress(struct __sk_buff *skb)
{
	bool stopping_now = stopping();
	struct dns_reply *reply = NULL;
	struct redirect_entry *redirect_entry;

	if (skb->cb[0] == DNS_REPLY_MARK) {
		__u64 cookie = (__u64)skb->cb[2] << 32 | skb->cb[1];

		if (stopping_now || !cookie || cookie >> 63)
			return TC_ACT_SHOT;
		reply = bpf_map_lookup_elem(&dns_reply_map, &cookie);
		if (!reply)
			return TC_ACT_SHOT;
	} else if (skb->cb[0] != DAE_REPLY_MARK) {
		return TC_ACT_SHOT;
	}
	if ((stopping_now || reply) && !valid_dae0_reply(skb, reply))
		return TC_ACT_SHOT;
	if (reply) {
		redirect_entry = &reply->path;
		goto redirect;
	}
	// reverse the tuple!
	struct redirect_tuple redirect_tuple = {};

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		__be32 addrs[2];

		if (skb_load_const(skb, ETH_HLEN + offsetof(struct iphdr, saddr),
				   addrs, sizeof(addrs)))
			return TC_ACT_SHOT;
		redirect_tuple.dip.u6_addr32[3] = addrs[0];
		redirect_tuple.sip.u6_addr32[3] = addrs[1];
	} else {
		union ip6 addrs[2];

		if (skb_load_const(skb, ETH_HLEN + offsetof(struct ipv6hdr, saddr),
				   addrs, sizeof(addrs)))
			return TC_ACT_SHOT;
		redirect_tuple.dip = addrs[0];
		redirect_tuple.sip = addrs[1];
	}
	redirect_entry = bpf_map_lookup_elem(&redirect_track, &redirect_tuple);

	if (!redirect_entry)
		return TC_ACT_OK;

redirect:
	{
		__u8 macs[ETH_ALEN * 2];

		__builtin_memcpy(macs, redirect_entry->smac, ETH_ALEN);
		__builtin_memcpy(macs + ETH_ALEN, redirect_entry->dmac, ETH_ALEN);
		if (bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_dest),
					macs, sizeof(macs), 0))
			return TC_ACT_SHOT;
	}
	__u32 type = redirect_entry->from_wan ? PACKET_HOST : PACKET_OTHERHOST;

	if (bpf_skb_change_type(skb, type))
		return TC_ACT_SHOT;
	__u64 flags = redirect_entry->from_wan ? BPF_F_INGRESS : 0;

	skb->cb[0] = DAE_REPLY_MARK;
	skb->cb[1] = 0;
	skb->cb[2] = 0;
	return bpf_redirect(redirect_entry->ifindex, flags);
}

SEC("sk_lookup")
int tproxy_sk_lookup(struct bpf_sk_lookup *ctx)
{
	__u32 key;
	struct bpf_sock *sk;
	long ret;

	if (ctx->ingress_ifindex != PARAM.dae0peer_ifindex)
		return SK_PASS;
	if (stopping())
		return SK_DROP;
	if (ctx->family != AF_INET && ctx->family != AF_INET6)
		return SK_PASS;

	if (ctx->protocol == IPPROTO_TCP)
		key = 0;
	else if (ctx->protocol == IPPROTO_UDP)
		key = 1;
	else
		return SK_PASS;

	sk = bpf_map_lookup_elem(&listen_socket_map, &key);
	if (!sk)
		return SK_DROP;

	ret = bpf_sk_assign(ctx, sk, BPF_SK_LOOKUP_F_REPLACE |
				     BPF_SK_LOOKUP_F_NO_REUSEPORT);
	bpf_sk_release(sk);
	return ret ? SK_DROP : SK_PASS;
}

struct get_real_comm_ctx {
	char *arg_buf;
	__u32 offset;
};

static int __noinline get_real_comm_step(__u32 index,
					 struct get_real_comm_ctx *ctx)
{
	/*
	* For string like: /usr/lib/sddm/sddm-helper --socket /tmp/sddm-auth1
	* We extract "sddm-helper" from it.
	*/
	if (index >= MAX_ARG_LEN) // always false, just to make verifier happy
		return 1;
	if (unlikely(ctx->arg_buf[index] == '/'))
		ctx->offset = index + 1;
	if (unlikely(ctx->arg_buf[index] == ' ' ||
		     ctx->arg_buf[index] == '\0')) {
		// Write to dst.
		ctx->arg_buf[index] = '\0';
		return 1;
	}
	return 0;
}

/// Parse command line arguments to get the real command name and tgid.
static __always_inline int get_pid_pname(struct pid_pname *pid_pname)
{
	int ret;

	if (!PARAM.has_bpf_get_current_task)
		goto current_comm;

	// Get pointer to args string.
	struct task_struct *task = (void *)bpf_get_current_task();
	char *args = (void *)BPF_CORE_READ(task, mm, arg_start);

	// Read args to buffer.
	char arg_buf[MAX_ARG_LEN]; // Allocate it out of ctx to pass CO-RE
	struct get_real_comm_ctx ctx = {};

	ctx.arg_buf = arg_buf;
	ret = bpf_core_read_user_str(arg_buf, MAX_ARG_LEN, args);
	if (unlikely(ret < 0)) {
		bpf_printk(
			"failed to read process name: bpf_core_read_user_str: %d",
			ret);
		return ret;
	}
	/* A full buffer may end before the basename in argv[0]. */
	if (unlikely(ret == sizeof(arg_buf)))
		goto current_comm;

	// Find range of command name.
	int index;

	bpf_for(index, 0, MAX_ARG_LEN) {
		if (get_real_comm_step(index, &ctx))
			break;
	}

	__u32 offset = ctx.offset;

	for (__u32 i = 0; i < TASK_COMM_LEN; i++) {
		__u32 arg_index = offset + i;

		/* Keep the checked scalar as the stack index. Otherwise LLVM can
		 * hoist arg_buf + offset and the verifier loses the bound on it.
		 */
		barrier_var(arg_index);
		if (arg_index >= MAX_ARG_LEN) {
			pid_pname->pname[i] = '\0';
			break;
		}
		char c = arg_buf[arg_index];

		pid_pname->pname[i] = c;
		if (c == '\0')
			break;
	}

	// Pupulate tgid
	ret = bpf_core_read(&pid_pname->pid, sizeof(pid_pname->pid),
			    &task->tgid);
	if (unlikely(ret < 0)) {
		bpf_printk("failed to read pid: %d", ret);
		return ret;
	}
	return 0;

current_comm:
	pid_pname->pid = bpf_get_current_pid_tgid() >> 32;
	if (bpf_get_current_comm(&pid_pname->pname, sizeof(pid_pname->pname)))
		pid_pname->pname[0] = '\0';
	return 0;
}

static __always_inline void current_owner(struct pid_pname *owner)
{
	if (get_pid_pname(owner)) {
		/* Keep the pid: dae's own packets must never loop back to dae. */
		__builtin_memset(owner, 0, sizeof(*owner));
		owner->pid = bpf_get_current_pid_tgid() >> 32;
	}
}

SEC("cgroup/sock_create")
int tproxy_wan_cg_sock_create(struct bpf_sock *sk)
{
	struct pid_pname owner = {};

	current_owner(&owner);
	bpf_sk_storage_get(&socket_owner_map, sk, &owner, BPF_SK_STORAGE_GET_F_CREATE);
	return 1;
}

/* Kernels without MPTCP expose an empty mptcp_sock in BTF. */
struct mptcp_sock___dae {
	struct inet_connection_sock sk;
};

/* Own sockets that skipped sock_create: those opened before the hooks were
 * attached, and kernel sockets. An MPTCP subflow belongs to its connection,
 * also when a kworker connects an MP_JOIN subflow. */
static __always_inline void own_socket(struct bpf_sock_addr *ctx)
{
	struct bpf_sock *sk = ctx->sk;
	struct pid_pname *connection = NULL;
	struct pid_pname owner = {};

	if (bpf_sk_storage_get(&socket_owner_map, sk, 0, 0))
		return;
	if (bpf_core_field_exists(struct mptcp_sock___dae, sk)) {
		struct mptcp_sock *msk = bpf_skc_to_mptcp_sock(sk);

		if (msk)
			connection = bpf_sk_storage_get(&socket_owner_map, msk, 0, 0);
	}
	if (connection)
		owner = *connection;
	else
		current_owner(&owner);
	bpf_sk_storage_get(&socket_owner_map, sk, &owner, BPF_SK_STORAGE_GET_F_CREATE);
}

SEC("cgroup/connect4")
int tproxy_wan_cg_connect4(struct bpf_sock_addr *ctx)
{
	own_socket(ctx);
	return 1;
}

SEC("cgroup/connect6")
int tproxy_wan_cg_connect6(struct bpf_sock_addr *ctx)
{
	own_socket(ctx);
	return 1;
}

SEC("cgroup/sendmsg4")
int tproxy_wan_cg_sendmsg4(struct bpf_sock_addr *ctx)
{
	own_socket(ctx);
	return 1;
}

SEC("cgroup/sendmsg6")
int tproxy_wan_cg_sendmsg6(struct bpf_sock_addr *ctx)
{
	own_socket(ctx);
	return 1;
}

static __always_inline void record_daemon_exit(__u32 pid)
{
	__u32 *candidate = bpf_map_lookup_elem(&replacement_pid_map, &zero_key);

	/* Exit precedes reaping; the parent joins before granting another PID. */
	if (candidate && (*candidate == pid || pid == PARAM.control_plane_pid ||
			  daemon_pid_registered(pid))) {
		__u32 cleared = 0;

		bpf_map_update_elem(&replacement_pid_map, &zero_key, &cleared, BPF_ANY);
	}
	unregister_daemon(pid);
	if (pid == PARAM.control_plane_pid && !stopping()) {
		__u8 exited = DAEMON_OFFLINE;

		bpf_map_update_elem(&exited_map, &zero_key, &exited, BPF_ANY);
	}
}

SEC("tp/sched/sched_process_exit")
int handle_exit(struct trace_event_raw_sched_process_template *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 pid = id >> 32;
	__u32 tid = id;

	if (pid == tid)
		record_daemon_exit(pid);
	return 0;
}

SEC("license") const char __license[] = "Dual BSD/GPL";
