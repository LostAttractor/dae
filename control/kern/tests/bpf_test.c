// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>

//go:build exclude

#define __DEBUG

#include "../tproxy.c"
#include "./bpf_test.h"

/* Fixtures need mutable inner tables; production only declares their types. */
struct map_lpm_type test_lpm SEC(".maps");
struct http_client_map test_http_clients SEC(".maps");

static const __u32 one_key = 1;

struct bridge_test_result {
	__u32 ifindex;
	__u32 physinif;
	__u32 verdict;
	__u32 mark;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, struct bridge_test_result);
	__uint(max_entries, 256);
} bridge_test_results SEC(".maps");

struct bridge_test_scratch {
	struct bridge_test_result result;
	struct ethhdr original;
	__be16 source;
	__u32 key;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct bridge_test_scratch);
	__uint(max_entries, 1);
} bridge_test_scratch_map SEC(".maps");

/* Read both devices as the tagged test frame moves from master to VLAN. */
SEC("tc/test_bridge_vlan_ingress")
int test_bridge_vlan_ingress(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex;
	struct bridge_test_result result = { .ifindex = ifindex };

	if (skb->protocol == bpf_htons(ETH_P_802_EX1)) {
		result.physinif = skb_bridge_physinif(skb);
		bpf_map_update_elem(&bridge_test_results, &ifindex, &result, BPF_ANY);
	}
	return TCX_NEXT;
}

/* Observe the real classifier decision on a live bridge, including direct.
 * The integration test sends fixed-size IPv4/IPv6 headers without options.
 */
SEC("tc/test_bridge_ingress")
int test_bridge_ingress(struct __sk_buff *skb)
{
	__u32 ip_len = skb->protocol == bpf_htons(ETH_P_IP) ? 20 : 40;
	struct bridge_test_scratch *scratch =
		bpf_map_lookup_elem(&bridge_test_scratch_map, &zero_key);

	if (!scratch || bpf_skb_load_bytes_relative(skb, ip_len, &scratch->source,
						    sizeof(scratch->source), BPF_HDR_START_NET) ||
	    bpf_skb_load_bytes_relative(skb, 0, &scratch->original,
					sizeof(scratch->original), BPF_HDR_START_MAC))
		return TCX_NEXT;
	scratch->key = bpf_ntohs(scratch->source);
	scratch->result.ifindex = skb->ifindex;
	scratch->result.physinif = skb_bridge_physinif(skb);

	int verdict = do_tproxy(skb, false, ETH_HLEN);

	scratch = bpf_map_lookup_elem(&bridge_test_scratch_map, &zero_key);
	if (scratch) {
		struct ethhdr redirected;

		/* A redirect needs a complete Ethernet frame at data, including
		 * the client's original source MAC and the dae peer destination.
		 */
		if (verdict == TCX_REDIRECT &&
		    (bpf_skb_load_bytes(skb, 0, &redirected, sizeof(redirected)) ||
		     redirected.h_proto != scratch->original.h_proto ||
		     __builtin_memcmp(redirected.h_source, scratch->original.h_source, ETH_ALEN) ||
		     __builtin_memcmp(redirected.h_dest, (void *)&PARAM.dae0peer_mac, ETH_ALEN)))
			verdict = TCX_DROP;
		scratch->result.verdict = verdict;
		scratch->result.mark = skb->mark;
		bpf_map_update_elem(&bridge_test_results, &scratch->key, &scratch->result, BPF_ANY);
	}
	return verdict;
}

/* A full profile exceeds the BPF stack limit; prepare test values in .bss. */
struct routing_profile test_profile;

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(max_entries, 5);
	__array(values, int());
} entry_call_map SEC(".maps") = {
	.values = {
		[0] = &tproxy_wan_egress_l2,
		[1] = &lan_egress_l2,
		[2] = &tproxy_wan_ingress_l2,
		[3] = &lan_ingress_l2,
		[4] = &lan_ingress_l3,
	},
};

/* The runner requires Ethernet frames; strip the fixture header before the real L3 entry. */
SEC("tc/test_lan_ingress_l3")
int test_lan_ingress_l3(struct __sk_buff *skb)
{
	__u8 packet[64];
	__u64 len = (skb->len - ETH_HLEN) & (sizeof(packet) - 1);

	/* Keep the zero check on the same bounded register passed to the helpers. */
	barrier_var(len);
	if (!len || len + ETH_HLEN != skb->len ||
	    bpf_skb_load_bytes(skb, ETH_HLEN, packet, len) ||
	    bpf_skb_store_bytes(skb, 0, packet, len, 0) ||
	    bpf_skb_change_tail(skb, len, 0))
		return TCX_DROP;
	bpf_tail_call(skb, &entry_call_map, 4);
	return TCX_DROP;
}

/* Own the socket and classify the same skb: each test run has its own dummy
 * socket, even without a userspace socket.
 */
static __always_inline void test_own_socket(struct __sk_buff *skb,
					    const struct pid_pname *value)
{
	struct bpf_sock *sk = skb->sk;
	struct pid_pname *owner;

	if (sk)
		sk = bpf_sk_fullsock(sk);
	if (!sk)
		return;
	owner = bpf_sk_storage_get(&socket_owner_map, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (owner)
		*owner = *value;
}

static __always_inline int test_register_daemon(__u64 pid)
{
	return bpf_map_update_elem(&daemon_identity_map, &zero_key, &pid, BPF_ANY);
}

static __always_inline int test_entry_mark_owner(struct __sk_buff *skb, bool daemon)
{
	struct pid_pname value = { .pid = PARAM.control_plane_pid + !daemon };

	if (test_register_daemon(PARAM.control_plane_pid))
		return TC_ACT_SHOT;
	test_own_socket(skb, &value);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_SHOT;
}

SEC("tc/test_entry_mark_daemon")
int test_entry_mark_daemon(struct __sk_buff *skb)
{
	return test_entry_mark_owner(skb, true);
}

SEC("tc/test_entry_mark_other")
int test_entry_mark_other(struct __sk_buff *skb)
{
	return test_entry_mark_owner(skb, false);
}

/* A local client process named "curl" sends through the WAN egress. */
SEC("tc/test_entry_pname")
int test_entry_pname(struct __sk_buff *skb)
{
	struct pid_pname value = { .pid = PARAM.control_plane_pid + 1, .pname = "curl" };

	test_own_socket(skb, &value);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_SHOT;
}

SEC("tc/test_current_owner")
int test_current_owner(struct __sk_buff *skb)
{
	struct pid_pname owner = {};

	current_owner(&owner);
	return bpf_skb_store_bytes(skb, 0, owner.pname, sizeof(owner.pname), 0);
}

/* An element marked closing by a closer that then deleted another key, e.g.
 * after the element was reused for this source, is removed at its expiry. */
SEC("tc/test_expire_closing_udp_route")
int test_expire_closing_udp_route(struct __sk_buff *skb)
{
	struct udp_routing_cache_key key = { .sport = bpf_htons(20099) };
	struct routing_result result = { .generation = routing_generation, .source_origin = SOURCE_LOCAL };
	struct udp_routing_cache_value *value;

	if (save_udp_route(&key, &result, 0) < 0)
		return TC_ACT_SHOT;
	value = bpf_map_lookup_elem(&udp_routing_cache_map, &key);
	if (!value)
		return TC_ACT_SHOT;
	bpf_spin_lock(&value->lock);
	value->cached_until = 0;
	bpf_spin_unlock(&value->lock);
	expire_udp_route(&udp_routing_cache_map, &key, value);
	return bpf_map_lookup_elem(&udp_routing_cache_map, &key) ? TC_ACT_SHOT : TC_ACT_OK;
}

/* Owners seen on TCP segments to SOCKET_OWNER_PORT, keyed by IPv4 source. */
#define SOCKET_OWNER_PORT 18443

struct socket_owner_probe {
	__u32 pid;
	__u32 owned;
	__u32 unowned;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __be32);
	__type(value, struct socket_owner_probe);
	__uint(max_entries, 16);
} socket_owner_probe_map SEC(".maps");

SEC("cgroup_skb/egress")
int test_socket_owner_probe(struct __sk_buff *skb)
{
	struct socket_owner_probe *probe, empty = {};
	struct pid_pname *owner;
	struct tcphdr tcph;
	struct iphdr iph;

	if (skb->protocol != bpf_htons(ETH_P_IP) ||
	    bpf_skb_load_bytes(skb, 0, &iph, sizeof(iph)) || iph.protocol != IPPROTO_TCP ||
	    bpf_skb_load_bytes(skb, iph.ihl * 4, &tcph, sizeof(tcph)) ||
	    tcph.dest != bpf_htons(SOCKET_OWNER_PORT))
		return 1;
	bpf_map_update_elem(&socket_owner_probe_map, &iph.saddr, &empty, BPF_NOEXIST);
	probe = bpf_map_lookup_elem(&socket_owner_probe_map, &iph.saddr);
	if (!probe)
		return 1;
	owner = socket_owner(skb);
	if (owner) {
		probe->pid = owner->pid;
		__sync_fetch_and_add(&probe->owned, 1);
	} else {
		__sync_fetch_and_add(&probe->unowned, 1);
	}
	return 1;
}

/* A UDP flow keeps its first direction while either direction is active, and
 * its state is removed only after a full timeout without packets. Returns the
 * failed step, or 0. */
SEC("tc/test_expire_udp_conn_state")
int test_expire_udp_conn_state(struct __sk_buff *skb)
{
	struct tuples_key key = { .sport = bpf_htons(20100), .l4proto = IPPROTO_UDP };
	struct udp_conn_state *state = track_udp_conn_state(&key, true);

	if (!state)
		return 1;
	expire_udp_conn_state(&udp_conn_state_map, &key, state);
	state = track_udp_conn_state(&key, false);
	if (!state || !state->is_wan_ingress_direction)
		return 2;
	/* A concurrent first packet adopts the winner's direction. */
	state = new_udp_conn_state(&key, false);
	if (!state || !state->is_wan_ingress_direction)
		return 3;
	state->last_seen -= UDP_CONN_STATE_TIMEOUT_S;
	expire_udp_conn_state(&udp_conn_state_map, &key, state);
	state = bpf_map_lookup_elem(&udp_conn_state_map, &key);
	if (!state)
		return 4;
	state->last_seen -= 1;
	expire_udp_conn_state(&udp_conn_state_map, &key, state);
	if (bpf_map_lookup_elem(&udp_conn_state_map, &key))
		return 5;
	/* Packets refresh the second they were seen in, nothing else. */
	state = track_udp_conn_state(&key, false);
	if (!state || state->is_wan_ingress_direction)
		return 6;
	state->last_seen -= UDP_CONN_STATE_TIMEOUT_S + 1;
	if (touch_udp_conn_state(&key) != state || state->last_seen != udp_conn_now())
		return 7;
	expire_udp_conn_state(&udp_conn_state_map, &key, state);
	if (!bpf_map_lookup_elem(&udp_conn_state_map, &key))
		return 8;
	/* A packet of another generation takes over only an initialized timer;
	 * a creator still setting it up leaves the handover to later packets. */
	struct udp_conn_state pending = { .generation = (__u16)routing_generation + 1 };

	key.sport = bpf_htons(20101);
	if (bpf_map_update_elem(&udp_conn_state_map, &key, &pending, BPF_NOEXIST))
		return 9;
	state = touch_udp_conn_state(&key);
	if (!state || state->generation == (__u16)routing_generation)
		return 10;
	bpf_map_delete_elem(&udp_conn_state_map, &key);
	return 0;
}

/* A redirect whose return path is unchanged keeps its redirect_track element:
 * an update would replace the LRU node. Returns the failed step, or 0. */
SEC("tc/test_redirect_track_unchanged")
int test_redirect_track_unchanged(struct __sk_buff *skb)
{
	struct tuples tuples = {};
	struct ethhdr ethh = { .h_source = { 2, 0, 0, 0, 0, 1 }, .h_dest = { 2, 0, 0, 0, 0, 2 } };
	struct redirect_tuple key = {};
	struct redirect_entry *first, *entry;

	tuples.five.sip.u6_addr32[3] = key.sip.u6_addr32[3] = bpf_htonl(0xc0a80102);
	tuples.five.dip.u6_addr32[3] = key.dip.u6_addr32[3] = bpf_htonl(0xcb007101);
	if (skb->protocol != bpf_htons(ETH_P_IP) ||
	    prep_redirect_to_control_plane(skb, false, ETH_HLEN, &tuples, &ethh, NULL))
		return 1;
	first = bpf_map_lookup_elem(&redirect_track, &key);
	if (!first || prep_redirect_to_control_plane(skb, false, ETH_HLEN, &tuples, &ethh, NULL))
		return 2;
	entry = bpf_map_lookup_elem(&redirect_track, &key);
	if (entry != first)
		return 3;
	ethh.h_source[5] = 3;
	if (prep_redirect_to_control_plane(skb, false, ETH_HLEN, &tuples, &ethh, NULL))
		return 4;
	entry = bpf_map_lookup_elem(&redirect_track, &key);
	return entry && entry->smac[5] == 3 ? 0 : 5;
}

SEC("tc/test_dns_reply_egress")
int test_dns_reply_egress(struct __sk_buff *skb)
{
	__u64 cookie = (__u64)skb->cb[2] << 32 | skb->cb[1];

	if (bpf_skb_set_tstamp(skb, cookie, BPF_SKB_TSTAMP_DELIVERY_MONO))
		return TCX_DROP;
	int ret = tproxy_dae0peer_egress(skb);

	if (ret != TCX_NEXT)
		return ret;
	__u8 type = *(volatile __u8 *)&skb->tstamp_type;

	return !type && !skb->tstamp && !skb->mark &&
		skb->cb[0] == DNS_REPLY_MARK &&
		((__u64)skb->cb[2] << 32 | skb->cb[1]) == cookie ? TC_ACT_OK : TCX_DROP;
}

/* The low three mark bytes encode origin, MAC suffix and candidate route to exercise the first-packet race. */
SEC("tc/test_save_udp_route")
int test_save_udp_route(struct __sk_buff *skb)
{
	struct udp_routing_cache_key key = { .sport = bpf_htons(52001) };
	struct routing_result result = {
		.generation = routing_generation,
		.source_origin = skb->mark,
		.mac = { 2, 0, 0, 0, 0, skb->mark >> 8 },
		.outbound = skb->mark >> 16,
	};

	return save_udp_route(&key, &result, 0) < 0 ? TCX_DROP : TC_ACT_OK;
}

SEC("tc/benchmark/parser")
int test_parser_benchmark(struct __sk_buff *skb)
{
	struct parsed_pkt pkt;
	int ret = parse_transport_pkt(skb, ETH_HLEN, &pkt);

	if (pkt.fragment_state == FRAGMENT_NONFIRST)
		return 0;
	return ret;
}

SEC("tc/pktgen/parser_ipv6_udp")
int testpktgen_parser_ipv6_udp(struct __sk_buff *skb)
{
	return set_ipv6_udp(skb, 50, 51, 20500, 443);
}

SEC("tc/setup/parser_ipv6_udp")
int testsetup_parser_ipv6_udp(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/parser_ipv6_udp")
int testcheck_parser_ipv6_udp(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_status_code(skb, TCX_NEXT);
}

static __always_inline int check_setup_result(struct __sk_buff *skb,
					       __u32 expected)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	__u32 *status = data;

	if ((void *)(status + 1) > data_end)
		return TC_ACT_SHOT;
	if (*status != expected) {
		bpf_printk("setup status(%u) != %u\n", *status, expected);
		return TC_ACT_SHOT;
	}
	bpf_printk("setup status: %u\n", *status);
	return TC_ACT_OK;
}

SEC("tc/pktgen/so_mark_exact")
int testpktgen_so_mark_exact(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/so_mark_exact")
int testsetup_so_mark_exact(struct __sk_buff *skb)
{
	struct pid_pname *pid_pname = NULL;

	if (test_register_daemon(PARAM.control_plane_pid))
		return TC_ACT_SHOT;
	skb->mark = 0x100U;
	return pid_is_control_plane(skb, &pid_pname);
}

SEC("tc/check/so_mark_exact")
int testcheck_so_mark_exact(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/so_mark_neighbor")
int testpktgen_so_mark_neighbor(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/so_mark_neighbor")
int testsetup_so_mark_neighbor(struct __sk_buff *skb)
{
	struct pid_pname *pid_pname = NULL;

	if (test_register_daemon(PARAM.control_plane_pid))
		return TC_ACT_SHOT;
	skb->mark = 0x100U ^ 1;
	return pid_is_control_plane(skb, &pid_pname);
}

SEC("tc/check/so_mark_neighbor")
int testcheck_so_mark_neighbor(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/so_mark_pid_precedence")
int testpktgen_so_mark_pid_precedence(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/so_mark_pid_precedence")
int testsetup_so_mark_pid_precedence(struct __sk_buff *skb)
{
	struct pid_pname value = { .pid = PARAM.control_plane_pid + 1 };
	struct pid_pname *pid_pname = NULL;

	if (test_register_daemon(PARAM.control_plane_pid))
		return TC_ACT_SHOT;
	test_own_socket(skb, &value);
	skb->mark = 0x100U;
	return pid_is_control_plane(skb, &pid_pname);
}

SEC("tc/check/so_mark_pid_precedence")
int testcheck_so_mark_pid_precedence(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/ipv4_first_fragment")
int testpktgen_ipv4_first_fragment(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,1), IPV4(1,1,1,1),
				     19233, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_fragment")
int testsetup_ipv4_first_fragment(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_BLOCK, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment")
int testcheck_ipv4_first_fragment(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_first_fragment_direct")
int testpktgen_ipv4_first_fragment_direct(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,10), IPV4(1,1,1,10),
				     19310, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_fragment_direct")
int testsetup_ipv4_first_fragment_direct(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_direct")
int testcheck_ipv4_first_fragment_direct(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/ipv4_first_fragment_premarked_direct")
int testpktgen_ipv4_first_fragment_premarked_direct(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,21), IPV4(1,1,1,21),
				     19321, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_fragment_premarked_direct")
int testsetup_ipv4_first_fragment_premarked_direct(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, &zero_key);
	skb->mark = 42;
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_premarked_direct")
int testcheck_ipv4_first_fragment_premarked_direct(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_first_fragment_marked_direct")
int testpktgen_ipv4_first_fragment_marked_direct(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,11), IPV4(1,1,1,11),
				     19311, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_fragment_marked_direct")
int testsetup_ipv4_first_fragment_marked_direct(struct __sk_buff *skb)
{
	struct match_set fallback = {
		.type = MatchType_Fallback,
		.outbound = OUTBOUND_DIRECT,
		.mark = 42,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &fallback, BPF_ANY);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_marked_direct")
int testcheck_ipv4_first_fragment_marked_direct(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_no_ipv4_tcp_routing_result(skb, TCX_DROP,
		IPV4(192,168,0,11), IPV4(1,1,1,11), 19311, 80);
}

SEC("tc/pktgen/ipv4_first_fragment_noalive_direct")
int testpktgen_ipv4_first_fragment_noalive_direct(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,17), IPV4(1,1,1,17),
				     19317, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_fragment_noalive_direct")
int testsetup_ipv4_first_fragment_noalive_direct(struct __sk_buff *skb)
{
	const __u8 outbound = OUTBOUND_USER_DEFINED_MIN + 20;
	struct outbound_connectivity_query query = {
		.outbound = outbound,
		.ipversion = 4,
		.l4proto = IPPROTO_TCP,
	};
	struct outbound_connectivity state = {
		.state = OUTBOUND_CONNECTIVITY_NOALIVE_DIRECT,
	};

	set_routing_fallback(outbound, &zero_key);
	bpf_map_update_elem(&outbound_connectivity_map, &query, &state, BPF_ANY);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_noalive_direct")
int testcheck_ipv4_first_fragment_noalive_direct(struct __sk_buff *skb)
{
	/* The kernel degrades a fragmented first packet like an unfragmented one. */
	clear_routing_entry(&zero_key);
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/ipv4_first_fragment_noalive_block")
int testpktgen_ipv4_first_fragment_noalive_block(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,18), IPV4(1,1,1,18),
				     19318, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_fragment_noalive_block")
int testsetup_ipv4_first_fragment_noalive_block(struct __sk_buff *skb)
{
	const __u8 outbound = OUTBOUND_USER_DEFINED_MIN + 21;
	struct outbound_connectivity_query query = {
		.outbound = outbound,
		.ipversion = 4,
		.l4proto = IPPROTO_TCP,
	};
	struct outbound_connectivity state = {
		.state = OUTBOUND_CONNECTIVITY_NOALIVE_BLOCK,
	};

	set_routing_fallback(outbound, &zero_key);
	bpf_map_update_elem(&outbound_connectivity_map, &query, &state, BPF_ANY);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_noalive_block")
int testcheck_ipv4_first_fragment_noalive_block(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_first_fragment_missing_connectivity")
int testpktgen_ipv4_first_fragment_missing_connectivity(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,19), IPV4(1,1,1,19),
				     19319, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_fragment_missing_connectivity")
int testsetup_ipv4_first_fragment_missing_connectivity(struct __sk_buff *skb)
{
	struct match_set fallback = {
		.type = MatchType_Fallback,
		.outbound = OUTBOUND_USER_DEFINED_MIN + 22,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &fallback, BPF_ANY);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_missing_connectivity")
int testcheck_ipv4_first_fragment_missing_connectivity(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_first_fragment_marked_missing_connectivity")
int testpktgen_ipv4_first_fragment_marked_missing_connectivity(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,35), IPV4(1,1,1,35),
				     19335, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_fragment_marked_missing_connectivity")
int testsetup_ipv4_first_fragment_marked_missing_connectivity(struct __sk_buff *skb)
{
	struct match_set fallback = {
		.type = MatchType_Fallback,
		.outbound = OUTBOUND_USER_DEFINED_MIN + 23,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &fallback, BPF_ANY);
	skb->mark = 42;
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_marked_missing_connectivity")
int testcheck_ipv4_first_fragment_marked_missing_connectivity(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_first_fragment_proxy")
int testpktgen_ipv4_first_fragment_proxy(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,12), IPV4(1,1,1,12),
				     19312, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_fragment_proxy")
int testsetup_ipv4_first_fragment_proxy(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_proxy")
int testcheck_ipv4_first_fragment_proxy(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_no_ipv4_tcp_routing_result(skb, TCX_DROP,
		IPV4(192,168,0,12), IPV4(1,1,1,12), 19312, 80);
}

SEC("tc/pktgen/ipv4_first_fragment_control_plane")
int testpktgen_ipv4_first_fragment_control_plane(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,13), IPV4(1,1,1,13),
				     19313, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_fragment_control_plane")
int testsetup_ipv4_first_fragment_control_plane(struct __sk_buff *skb)
{
	struct pid_pname value = { .pid = PARAM.control_plane_pid };

	if (test_register_daemon(PARAM.control_plane_pid))
		return TC_ACT_SHOT;
	test_own_socket(skb, &value);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_control_plane")
int testcheck_ipv4_first_fragment_control_plane(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/ipv4_first_fragment_padding")
int testpktgen_ipv4_first_fragment_padding(struct __sk_buff *skb)
{
	return set_ipv4_short_first_fragment(skb, IPV4(192,168,0,14),
		IPV4(1,1,1,14), IPPROTO_TCP);
}

SEC("tc/setup/ipv4_first_fragment_padding")
int testsetup_ipv4_first_fragment_padding(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_padding")
int testcheck_ipv4_first_fragment_padding(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_first_fragment_reserved_flag")
int testpktgen_ipv4_first_fragment_reserved_flag(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,30), IPV4(1,1,1,30),
				     19330, 80, 0x8000);
}

SEC("tc/setup/ipv4_first_fragment_reserved_flag")
int testsetup_ipv4_first_fragment_reserved_flag(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_reserved_flag")
int testcheck_ipv4_first_fragment_reserved_flag(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_fragment_reserved_flag_reply")
int testpktgen_ipv4_fragment_reserved_flag_reply(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,45), IPV4(1,1,1,45),
				     19345, 80, 0x8000);
}

SEC("tc/setup/ipv4_fragment_reserved_flag_reply")
int testsetup_ipv4_fragment_reserved_flag_reply(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 1);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_fragment_reserved_flag_reply")
int testcheck_ipv4_fragment_reserved_flag_reply(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_first_fragment_df_mf")
int testpktgen_ipv4_first_fragment_df_mf(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,31), IPV4(1,1,1,31),
				     19331, 80, 0x6000);
}

SEC("tc/setup/ipv4_first_fragment_df_mf")
int testsetup_ipv4_first_fragment_df_mf(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_df_mf")
int testcheck_ipv4_first_fragment_df_mf(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_first_fragment_tcp_doff_small")
int testpktgen_ipv4_first_fragment_tcp_doff_small(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment_doff(skb, 4);
}

SEC("tc/setup/ipv4_first_fragment_tcp_doff_small")
int testsetup_ipv4_first_fragment_tcp_doff_small(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_tcp_doff_small")
int testcheck_ipv4_first_fragment_tcp_doff_small(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_first_fragment_tcp_doff_truncated")
int testpktgen_ipv4_first_fragment_tcp_doff_truncated(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment_doff(skb, 15);
}

SEC("tc/setup/ipv4_first_fragment_tcp_doff_truncated")
int testsetup_ipv4_first_fragment_tcp_doff_truncated(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_tcp_doff_truncated")
int testcheck_ipv4_first_fragment_tcp_doff_truncated(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_first_fragment_udp_len_small")
int testpktgen_ipv4_first_fragment_udp_len_small(struct __sk_buff *skb)
{
	return set_ipv4_udp_fragment_len(skb, UDP_HLEN - 1);
}

SEC("tc/setup/ipv4_first_fragment_udp_len_small")
int testsetup_ipv4_first_fragment_udp_len_small(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_fragment_udp_len_small")
int testcheck_ipv4_first_fragment_udp_len_small(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_nonfirst_fragment")
int testpktgen_ipv4_nonfirst_fragment(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fragment(skb, IPV4(192,168,0,1), IPV4(1,1,1,1),
				     19233, 80, 1);
}

SEC("tc/setup/ipv4_nonfirst_fragment")
int testsetup_ipv4_nonfirst_fragment(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_nonfirst_fragment")
int testcheck_ipv4_nonfirst_fragment(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/ipv4_nonfirst_udp_fragment")
int testpktgen_ipv4_nonfirst_udp_fragment(struct __sk_buff *skb)
{
	return set_ipv4_udp_fragment(skb, IPV4(192,168,0,15), IPV4(1,1,1,15),
				     19315, 80, 0x0001);
}

SEC("tc/setup/ipv4_nonfirst_udp_fragment")
int testsetup_ipv4_nonfirst_udp_fragment(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_nonfirst_udp_fragment")
int testcheck_ipv4_nonfirst_udp_fragment(struct __sk_buff *skb)
{
	return check_ipv4_udp_state(skb, TCX_NEXT,
		IPV4(192,168,0,15), IPV4(1,1,1,15), 19315, 80, false);
}

SEC("tc/pktgen/ipv4_nonfirst_udp_fragment_lan_ingress")
int testpktgen_ipv4_nonfirst_udp_fragment_lan_ingress(struct __sk_buff *skb)
{
	return set_ipv4_udp_fragment(skb, IPV4(192,168,0,20), IPV4(1,1,1,20),
				     19320, 80, 0x0001);
}

SEC("tc/setup/ipv4_nonfirst_udp_fragment_lan_ingress")
int testsetup_ipv4_nonfirst_udp_fragment_lan_ingress(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 3);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_nonfirst_udp_fragment_lan_ingress")
int testcheck_ipv4_nonfirst_udp_fragment_lan_ingress(struct __sk_buff *skb)
{
	return check_ipv4_udp_state(skb, TCX_NEXT,
		IPV4(192,168,0,20), IPV4(1,1,1,20), 19320, 80, false);
}

SEC("tc/pktgen/ipv4_nonfirst_fragment_bad_ihl")
int testpktgen_ipv4_nonfirst_fragment_bad_ihl(struct __sk_buff *skb)
{
	return set_ipv4_nonfirst_fragment_ihl(skb, 4);
}

SEC("tc/setup/ipv4_nonfirst_fragment_bad_ihl")
int testsetup_ipv4_nonfirst_fragment_bad_ihl(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_nonfirst_fragment_bad_ihl")
int testcheck_ipv4_nonfirst_fragment_bad_ihl(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_nonfirst_fragment_misaligned")
int testpktgen_ipv4_nonfirst_fragment_misaligned(struct __sk_buff *skb)
{
	return set_ipv4_misaligned_nonfirst_fragment(skb);
}

SEC("tc/setup/ipv4_nonfirst_fragment_misaligned")
int testsetup_ipv4_nonfirst_fragment_misaligned(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_nonfirst_fragment_misaligned")
int testcheck_ipv4_nonfirst_fragment_misaligned(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_nonfirst_udp_fragment_reply")
int testpktgen_ipv4_nonfirst_udp_fragment_reply(struct __sk_buff *skb)
{
	return set_ipv4_udp_fragment(skb, IPV4(192,168,0,32), IPV4(1,1,1,32),
				     19332, 80, 0x0001);
}

SEC("tc/setup/ipv4_nonfirst_udp_fragment_reply")
int testsetup_ipv4_nonfirst_udp_fragment_reply(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 1);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_nonfirst_udp_fragment_reply")
int testcheck_ipv4_nonfirst_udp_fragment_reply(struct __sk_buff *skb)
{
	return check_ipv4_udp_state(skb, TCX_NEXT,
		IPV4(192,168,0,32), IPV4(1,1,1,32), 19332, 80, false);
}

SEC("tc/pktgen/ipv4_first_udp_fragment_routing")
int testpktgen_ipv4_first_udp_fragment_routing(struct __sk_buff *skb)
{
	return set_ipv4_udp_fragment(skb, IPV4(192,168,0,1), IPV4(1,1,1,1),
				     19234, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_udp_fragment_routing")
int testsetup_ipv4_first_udp_fragment_routing(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_BLOCK, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_udp_fragment_routing")
int testcheck_ipv4_first_udp_fragment_routing(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv4_udp_state(skb, TCX_DROP,
		IPV4(192,168,0,1), IPV4(1,1,1,1), 19234, 80, false);
}

SEC("tc/pktgen/ipv4_first_udp_fragment_direct")
int testpktgen_ipv4_first_udp_fragment_direct(struct __sk_buff *skb)
{
	return set_ipv4_udp_fragment(skb, IPV4(192,168,0,16), IPV4(1,1,1,16),
				     19316, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_udp_fragment_direct")
int testsetup_ipv4_first_udp_fragment_direct(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_udp_fragment_direct")
int testcheck_ipv4_first_udp_fragment_direct(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv4_udp_outbound_state(skb, TCX_NEXT,
		IPV4(192,168,0,16), IPV4(1,1,1,16), 19316, 80);
}

SEC("tc/pktgen/ipv4_first_udp_fragment_marked_ingress_state")
int testpktgen_ipv4_first_udp_fragment_marked_ingress_state(struct __sk_buff *skb)
{
	return set_ipv4_udp_fragment(skb, IPV4(192,168,0,36), IPV4(1,1,1,36),
				     19336, 80, 0x2000);
}

SEC("tc/setup/ipv4_first_udp_fragment_marked_ingress_state")
int testsetup_ipv4_first_udp_fragment_marked_ingress_state(struct __sk_buff *skb)
{
	set_ipv4_udp_ingress_state(IPV4(192,168,0,36), IPV4(1,1,1,36),
				   19336, 80);
	skb->mark = 42;
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_udp_fragment_marked_ingress_state")
int testcheck_ipv4_first_udp_fragment_marked_ingress_state(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv4_first_udp_fragment_lan_egress")
int testpktgen_ipv4_first_udp_fragment_lan_egress(struct __sk_buff *skb)
{
	return set_ipv4_udp_fragment(skb, IPV4(192,168,0,2), IPV4(1,1,1,2),
				     19235, 81, 0x2000);
}

SEC("tc/setup/ipv4_first_udp_fragment_lan_egress")
int testsetup_ipv4_first_udp_fragment_lan_egress(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 1);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_first_udp_fragment_lan_egress")
int testcheck_ipv4_first_udp_fragment_lan_egress(struct __sk_buff *skb)
{
	return check_ipv4_udp_state(skb, TCX_NEXT,
		IPV4(192,168,0,2), IPV4(1,1,1,2), 19235, 81, false);
}

SEC("tc/pktgen/ipv6_first_udp_fragment_routing")
int testpktgen_ipv6_first_udp_fragment_routing(struct __sk_buff *skb)
{
	return set_ipv6_udp_fragment(skb, 1, 2, 19236, 82, 0x0001);
}

SEC("tc/setup/ipv6_first_udp_fragment_routing")
int testsetup_ipv6_first_udp_fragment_routing(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_BLOCK, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_first_udp_fragment_routing")
int testcheck_ipv6_first_udp_fragment_routing(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv6_udp_state(skb, TCX_DROP, 1, 2, 19236, 82, false);
}

SEC("tc/pktgen/ipv6_first_udp_fragment_direct")
int testpktgen_ipv6_first_udp_fragment_direct(struct __sk_buff *skb)
{
	return set_ipv6_udp_fragment(skb, 17, 18, 19317, 80, 0x0001);
}

SEC("tc/setup/ipv6_first_udp_fragment_direct")
int testsetup_ipv6_first_udp_fragment_direct(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_first_udp_fragment_direct")
int testcheck_ipv6_first_udp_fragment_direct(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv6_udp_outbound_state(skb, TCX_NEXT, 17, 18, 19317, 80);
}

SEC("tc/pktgen/ipv6_first_tcp_fragment_direct")
int testpktgen_ipv6_first_tcp_fragment_direct(struct __sk_buff *skb)
{
	return set_ipv6_tcp_fragment(skb, 37, 38, 19337, 80);
}

SEC("tc/setup/ipv6_first_tcp_fragment_direct")
int testsetup_ipv6_first_tcp_fragment_direct(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_first_tcp_fragment_direct")
int testcheck_ipv6_first_tcp_fragment_direct(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/ipv6_first_udp_fragment_wan_ingress")
int testpktgen_ipv6_first_udp_fragment_wan_ingress(struct __sk_buff *skb)
{
	return set_ipv6_udp_fragment(skb, 3, 4, 19237, 83, 0x0001);
}

SEC("tc/setup/ipv6_first_udp_fragment_wan_ingress")
int testsetup_ipv6_first_udp_fragment_wan_ingress(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 2);
	return TC_ACT_OK;
}

/* No local socket answers: a forwarded flow gets its state on LAN egress. */
SEC("tc/check/ipv6_first_udp_fragment_wan_ingress")
int testcheck_ipv6_first_udp_fragment_wan_ingress(struct __sk_buff *skb)
{
	return check_ipv6_udp_state(skb, TCX_NEXT, 3, 4, 19237, 83, false);
}

SEC("tc/pktgen/ipv6_nonfirst_udp_fragment")
int testpktgen_ipv6_nonfirst_udp_fragment(struct __sk_buff *skb)
{
	return set_ipv6_udp_fragment(skb, 5, 6, 19238, 84, 0x0008);
}

SEC("tc/setup/ipv6_nonfirst_udp_fragment")
int testsetup_ipv6_nonfirst_udp_fragment(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_nonfirst_udp_fragment")
int testcheck_ipv6_nonfirst_udp_fragment(struct __sk_buff *skb)
{
	return check_ipv6_udp_state(skb, TCX_NEXT, 5, 6, 19238, 84, false);
}

SEC("tc/pktgen/ipv6_ah_udp_fragment")
int testpktgen_ipv6_ah_udp_fragment(struct __sk_buff *skb)
{
	return set_ipv6_ah_udp_fragment(skb, 9, 10, 19240, 86);
}

SEC("tc/setup/ipv6_ah_udp_fragment")
int testsetup_ipv6_ah_udp_fragment(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_BLOCK, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_ah_udp_fragment")
int testcheck_ipv6_ah_udp_fragment(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv6_short_ah_fragment")
int testpktgen_ipv6_short_ah_fragment(struct __sk_buff *skb)
{
	return set_ipv6_short_ah_fragment(skb);
}

SEC("tc/setup/ipv6_short_ah_fragment")
int testsetup_ipv6_short_ah_fragment(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_short_ah_fragment")
int testcheck_ipv6_short_ah_fragment(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv6_ah_udp_unfragmented")
int testpktgen_ipv6_ah_udp_unfragmented(struct __sk_buff *skb)
{
	return set_ipv6_ah_udp(skb, 22, 23, 19322, 80);
}

SEC("tc/setup/ipv6_ah_udp_unfragmented")
int testsetup_ipv6_ah_udp_unfragmented(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_ah_udp_unfragmented")
int testcheck_ipv6_ah_udp_unfragmented(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv6_udp_state(skb, TCX_NEXT, 22, 23, 19322, 80, false);
}

SEC("tc/pktgen/ipv6_excessive_extensions")
int testpktgen_ipv6_excessive_extensions(struct __sk_buff *skb)
{
	return set_ipv6_extensions(skb, IPV6_MAX_EXTENSIONS + 1);
}

SEC("tc/setup/ipv6_excessive_extensions")
int testsetup_ipv6_excessive_extensions(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_excessive_extensions")
int testcheck_ipv6_excessive_extensions(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv6_max_extensions")
int testpktgen_ipv6_max_extensions(struct __sk_buff *skb)
{
	return set_ipv6_extensions(skb, IPV6_MAX_EXTENSIONS);
}

SEC("tc/setup/ipv6_max_extensions")
int testsetup_ipv6_max_extensions(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_max_extensions")
int testcheck_ipv6_max_extensions(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_status_code(skb, TC_ACT_REDIRECT);
}

SEC("tc/pktgen/ipv6_repeated_atomic_fragments")
int testpktgen_ipv6_repeated_atomic_fragments(struct __sk_buff *skb)
{
	return set_ipv6_repeated_atomic_fragments(skb);
}

SEC("tc/setup/ipv6_repeated_atomic_fragments")
int testsetup_ipv6_repeated_atomic_fragments(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_repeated_atomic_fragments")
int testcheck_ipv6_repeated_atomic_fragments(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv6_truncated_fragment")
int testpktgen_ipv6_truncated_fragment(struct __sk_buff *skb)
{
	return set_ipv6_truncated_fragment(skb);
}

SEC("tc/setup/ipv6_truncated_fragment")
int testsetup_ipv6_truncated_fragment(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_truncated_fragment")
int testcheck_ipv6_truncated_fragment(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv6_misaligned_first_fragment")
int testpktgen_ipv6_misaligned_first_fragment(struct __sk_buff *skb)
{
	return set_ipv6_misaligned_first_fragment(skb);
}

SEC("tc/setup/ipv6_misaligned_first_fragment")
int testsetup_ipv6_misaligned_first_fragment(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_misaligned_first_fragment")
int testcheck_ipv6_misaligned_first_fragment(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv6_invalid_version_nonfirst_fragment")
int testpktgen_ipv6_invalid_version_nonfirst_fragment(struct __sk_buff *skb)
{
	return set_ipv6_invalid_version_nonfirst_fragment(skb);
}

SEC("tc/setup/ipv6_invalid_version_nonfirst_fragment")
int testsetup_ipv6_invalid_version_nonfirst_fragment(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_invalid_version_nonfirst_fragment")
int testcheck_ipv6_invalid_version_nonfirst_fragment(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

static __always_inline int test_utp_classification(struct __sk_buff *skb)
{
	struct ingress_scratch *scratch = bpf_map_lookup_elem(&ingress_scratch_map, &zero_key);
	if (!scratch)
		return TC_ACT_SHOT;
	struct parsed_pkt *pkt = scratch_pkt(scratch);
	if (parse_transport_pkt(skb, ETH_HLEN, pkt) || pkt->l4proto != IPPROTO_UDP)
		return TC_ACT_SHOT;
	get_tuples(skb, &scratch->tuples, &pkt->l3h, &pkt->l4h, pkt->l4proto);
	fill_route_params(skb, scratch, NULL, false);
	return !!(scratch->params.l4proto_type & L4ProtoType_uTP);
}

SEC("tc/pktgen/utp_extension_outside_datagram")
int testpktgen_utp_extension_outside_datagram(struct __sk_buff *skb)
{
	return set_utp_packet(skb, 30, 20, UTP_EXT_EXT_BITS, UTP_EXT_BITS_LEN);
}

SEC("tc/setup/utp_extension_outside_datagram")
int testsetup_utp_extension_outside_datagram(struct __sk_buff *skb)
{
	return test_utp_classification(skb);
}

SEC("tc/check/utp_extension_outside_datagram")
int testcheck_utp_extension_outside_datagram(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/utp_extension_overrun")
int testpktgen_utp_extension_overrun(struct __sk_buff *skb)
{
	return set_utp_packet(skb, 26, 26, UTP_EXT_EXT_BITS, 10);
}

SEC("tc/setup/utp_extension_overrun")
int testsetup_utp_extension_overrun(struct __sk_buff *skb)
{
	return test_utp_classification(skb);
}

SEC("tc/check/utp_extension_overrun")
int testcheck_utp_extension_overrun(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/utp_extension_valid")
int testpktgen_utp_extension_valid(struct __sk_buff *skb)
{
	/* BEP 29 ST_SYN with legacy ext_bits (type 2, 8-byte payload) => 30B exact. */
	return set_utp_packet(skb, 30, 30, UTP_EXT_EXT_BITS, UTP_EXT_BITS_LEN);
}

SEC("tc/setup/utp_extension_valid")
int testsetup_utp_extension_valid(struct __sk_buff *skb)
{
	return test_utp_classification(skb);
}

SEC("tc/check/utp_extension_valid")
int testcheck_utp_extension_valid(struct __sk_buff *skb)
{
	return check_setup_result(skb, true);
}

SEC("tc/pktgen/utp_syn_trailing_payload")
int testpktgen_utp_syn_trailing_payload(struct __sk_buff *skb)
{
	return set_utp_packet(skb, 24, 24, 0, 0);
}

SEC("tc/setup/utp_syn_trailing_payload")
int testsetup_utp_syn_trailing_payload(struct __sk_buff *skb)
{
	return test_utp_classification(skb);
}

SEC("tc/check/utp_syn_trailing_payload")
int testcheck_utp_syn_trailing_payload(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/utp_syn_sack_rejected")
int testpktgen_utp_syn_sack_rejected(struct __sk_buff *skb)
{
	return set_utp_packet(skb, 26, 26, UTP_EXT_SACK, 4);
}

SEC("tc/setup/utp_syn_sack_rejected")
int testsetup_utp_syn_sack_rejected(struct __sk_buff *skb)
{
	return test_utp_classification(skb);
}

SEC("tc/check/utp_syn_sack_rejected")
int testcheck_utp_syn_sack_rejected(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/utp_telegram_turn_dtls")
int testpktgen_utp_telegram_turn_dtls(struct __sk_buff *skb)
{
	return set_telegram_turn_dtls_packet(skb);
}

SEC("tc/setup/utp_telegram_turn_dtls")
int testsetup_utp_telegram_turn_dtls(struct __sk_buff *skb)
{
	return test_utp_classification(skb);
}

SEC("tc/check/utp_telegram_turn_dtls")
int testcheck_utp_telegram_turn_dtls(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/utp_telegram_turn_dtls_20b")
int testpktgen_utp_telegram_turn_dtls_20b(struct __sk_buff *skb)
{
	return set_telegram_turn_dtls_20b_packet(skb);
}

SEC("tc/setup/utp_telegram_turn_dtls_20b")
int testsetup_utp_telegram_turn_dtls_20b(struct __sk_buff *skb)
{
	return test_utp_classification(skb);
}

SEC("tc/check/utp_telegram_turn_dtls_20b")
int testcheck_utp_telegram_turn_dtls_20b(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/utp_syn_small_nonzero_wnd")
int testpktgen_utp_syn_small_nonzero_wnd(struct __sk_buff *skb)
{
	return set_utp_packet_wnd(skb, 20, 20, 0, 0, 512);
}

SEC("tc/setup/utp_syn_small_nonzero_wnd")
int testsetup_utp_syn_small_nonzero_wnd(struct __sk_buff *skb)
{
	return test_utp_classification(skb);
}

SEC("tc/check/utp_syn_small_nonzero_wnd")
int testcheck_utp_syn_small_nonzero_wnd(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/utp_telegram_reflector")
int testpktgen_utp_telegram_reflector(struct __sk_buff *skb)
{
	return set_telegram_reflector_packet(skb);
}

SEC("tc/setup/utp_telegram_reflector")
int testsetup_utp_telegram_reflector(struct __sk_buff *skb)
{
	return test_utp_classification(skb);
}

SEC("tc/check/utp_telegram_reflector")
int testcheck_utp_telegram_reflector(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/utp_stun_response")
int testpktgen_utp_stun_response(struct __sk_buff *skb)
{
	return set_stun_response_packet(skb);
}

SEC("tc/setup/utp_stun_response")
int testsetup_utp_stun_response(struct __sk_buff *skb)
{
	return test_utp_classification(skb);
}

SEC("tc/check/utp_stun_response")
int testcheck_utp_stun_response(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/utp_dns_port53")
int testpktgen_utp_dns_port53(struct __sk_buff *skb)
{
	return set_dns_utp_collision_packet(skb);
}

SEC("tc/setup/utp_dns_port53")
int testsetup_utp_dns_port53(struct __sk_buff *skb)
{
	return test_utp_classification(skb);
}

SEC("tc/check/utp_dns_port53")
int testcheck_utp_dns_port53(struct __sk_buff *skb)
{
	return check_setup_result(skb, false);
}

SEC("tc/pktgen/utp_syn")
int testpktgen_utp_syn(struct __sk_buff *skb)
{
	return set_utp_packet(skb, 20, 20, 0, 0);
}

static __always_inline int select_utp_route(struct __sk_buff *skb)
{
	struct match_set match = {
		.type = MatchType_L4Proto,
		.l4proto_type = L4ProtoType_uTP,
		.outbound = OUTBOUND_DIRECT,
	};

	bpf_map_update_elem(&routing_map, &zero_key, &match, BPF_ANY);
	set_routing_fallback(OUTBOUND_BLOCK, &one_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_SHOT;
}

SEC("tc/setup/utp_syn")
int testsetup_utp_syn(struct __sk_buff *skb)
{
	return select_utp_route(skb);
}

SEC("tc/check/utp_syn")
int testcheck_utp_syn(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/utp_syn_zero_wnd")
int testpktgen_utp_syn_zero_wnd(struct __sk_buff *skb)
{
	/* libtorrent 2.0 initial ST_SYN legitimately carries wnd_size == 0. */
	return set_utp_packet_wnd(skb, 20, 20, 0, 0, 0);
}

SEC("tc/setup/utp_syn_zero_wnd")
int testsetup_utp_syn_zero_wnd(struct __sk_buff *skb)
{
	return select_utp_route(skb);
}

SEC("tc/check/utp_syn_zero_wnd")
int testcheck_utp_syn_zero_wnd(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/utp_first_fragment")
int testpktgen_utp_first_fragment(struct __sk_buff *skb)
{
	/* Truncated first fragment cannot be a complete 20B ST_SYN; must not match uTP. */
	return set_utp_packet(skb, 24, 40, 0, 0);
}

SEC("tc/setup/utp_first_fragment")
int testsetup_utp_first_fragment(struct __sk_buff *skb)
{
	return select_utp_route(skb);
}

SEC("tc/check/utp_first_fragment")
int testcheck_utp_first_fragment(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_DROP);
}

SEC("tc/pktgen/ipv6_atomic_udp_fragment")
int testpktgen_ipv6_atomic_udp_fragment(struct __sk_buff *skb)
{
	return set_ipv6_udp_fragment(skb, 7, 8, 19239, 85, 0x0000);
}

SEC("tc/setup/ipv6_atomic_udp_fragment")
int testsetup_ipv6_atomic_udp_fragment(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_atomic_udp_fragment")
int testcheck_ipv6_atomic_udp_fragment(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_status_code(skb, TC_ACT_REDIRECT);
}

SEC("tc/pktgen/ipv4_nonfirst_icmp_fragment")
int testpktgen_ipv4_nonfirst_icmp_fragment(struct __sk_buff *skb)
{
	return set_ipv4_nonfirst_fragment(skb, IPV4(192,168,0,1),
					  IPV4(1,1,1,1), IPPROTO_ICMP);
}

SEC("tc/setup/ipv4_nonfirst_icmp_fragment")
int testsetup_ipv4_nonfirst_icmp_fragment(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv4_nonfirst_icmp_fragment")
int testcheck_ipv4_nonfirst_icmp_fragment(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/ipv6_nonfirst_icmp_fragment")
int testpktgen_ipv6_nonfirst_icmp_fragment(struct __sk_buff *skb)
{
	return set_ipv6_nonfirst_fragment(skb, 1, 2, IPPROTO_ICMPV6);
}

SEC("tc/setup/ipv6_nonfirst_icmp_fragment")
int testsetup_ipv6_nonfirst_icmp_fragment(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipv6_nonfirst_icmp_fragment")
int testcheck_ipv6_nonfirst_icmp_fragment(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/dport_match")
int testpktgen_dport_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/dport_match")
int testsetup_dport_match(struct __sk_buff *skb)
{
	/* dport(80) -> proxy */
	struct match_set ms = {
		.port_range = {80, 80},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dport_match")
int testcheck_dport_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/dport_mismatch")
int testpktgen_dport_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/dport_mismatch")
int testsetup_dport_mismatch(struct __sk_buff *skb)
{
	/* dport(80) -> proxy */
	struct match_set ms = {
		.port_range = {80, 80},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dport_mismatch")
int testcheck_dport_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TCX_NEXT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/profile_domain_shared_id")
int testpktgen_profile_domain_shared_id(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(4,4,4,9), 19233, 80);
}

SEC("tc/setup/profile_domain_shared_id")
int testsetup_profile_domain_shared_id(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, &zero_key);
	struct match_set domain = {
		.type = MatchType_DomainSet,
		.index = 7, /* Domain ID differs from physical slot 2 and profile step 0. */
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &two_key, &domain, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);
	set_domain_routing(IPV4(4,4,4,9), 1 << 7, 1 << 7);

	__u32 ifindex = skb->ifindex;
	__u32 profile_id = 70001;
	test_profile.length = 2;
	test_profile.steps[0] = 2;
	test_profile.steps[1] = 0;
	bpf_map_update_elem(&routing_profile_map, &profile_id, &test_profile, BPF_ANY);
	bpf_map_update_elem(&routing_interface_map, &ifindex, &profile_id, BPF_ANY);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/profile_domain_shared_id")
int testcheck_profile_domain_shared_id(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex;
	__u32 profile_id = 70001;
	bpf_map_delete_elem(&routing_interface_map, &ifindex);
	clear_routing_entry(&zero_key);
	clear_routing_entry(&two_key);
	return check_routing_ipv4_tcp_profile(
		skb, profile_id,
		IPV4(192,168,0,1), IPV4(4,4,4,9), 19233, 80);
}

SEC("tc/pktgen/profile_interface")
int testpktgen_profile_interface(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/profile_interface")
int testsetup_profile_interface(struct __sk_buff *skb)
{
	/* The default identity profile would match this proxy rule. */
	struct match_set proxy = {
		.port_range = {80, 80},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &proxy, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, &two_key);

	/* Sparse stable IDs directly select a profile with one physical step. */
	__u32 ifindex = skb->ifindex;
	__u32 profile_id = 70001;
	test_profile.length = 1;
	test_profile.steps[0] = 2;
	bpf_map_update_elem(&routing_profile_map, &profile_id, &test_profile, BPF_ANY);
	bpf_map_update_elem(&routing_interface_map, &ifindex, &profile_id, BPF_ANY);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/profile_interface")
int testcheck_profile_interface(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex;
	__u32 profile_id = 70001;
	bpf_map_delete_elem(&routing_interface_map, &ifindex);
	clear_routing_entry(&zero_key);
	clear_routing_entry(&one_key);
	clear_routing_entry(&two_key);
	return check_routing_ipv4_tcp_profile(
		skb, profile_id,
		IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/pktgen/profile_udp_cache_switch")
int testpktgen_profile_udp_cache_switch(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,0,2), IPV4(1,1,1,2),
			    19234, 443);
}

SEC("tc/setup/profile_udp_cache_switch")
int testsetup_profile_udp_cache_switch(struct __sk_buff *skb)
{
	const __u8 retained_outbound = OUTBOUND_USER_DEFINED_MIN + 50;
	const __u8 selected_outbound = OUTBOUND_USER_DEFINED_MIN + 51;
	__u32 ifindex = skb->ifindex;
	__u32 profile_id = 70002;
	test_profile.length = 1;
	test_profile.steps[0] = 2;

	set_ipv4_udp_routing_cache(skb,
		IPV4(192,168,0,2), IPV4(1,1,1,2), 19234, 443,
		retained_outbound, bpf_ktime_get_ns() + 10 * UDP_ROUTING_CACHE_TTL_NS);
	/* The source lifetime keeps its first profile after an interface change. */
	struct udp_routing_cache_key key;
	make_ipv4_udp_cache_key(&key, IPV4(192,168,0,2), IPV4(1,1,1,2), 19234, 443, ifindex);
	struct udp_routing_cache_value *value = bpf_map_lookup_elem(&udp_routing_cache_map, &key);
	if (value)
		value->result.profile_id = 70001;
	set_outbound_connectivity(retained_outbound);
	set_outbound_connectivity(selected_outbound);
	set_routing_fallback(selected_outbound, &two_key);
	bpf_map_update_elem(&routing_profile_map, &profile_id, &test_profile, BPF_ANY);
	bpf_map_update_elem(&routing_interface_map, &ifindex, &profile_id, BPF_ANY);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/profile_udp_cache_switch")
int testcheck_profile_udp_cache_switch(struct __sk_buff *skb)
{
	const __u8 retained_outbound = OUTBOUND_USER_DEFINED_MIN + 50;
	struct tuples_key handoff_key;
	struct udp_routing_cache_key cache_key;
	struct routing_result *result;
	struct udp_routing_cache_value *cached;
	__u32 ifindex = skb->ifindex;
	int ret = check_status_code(skb, TC_ACT_REDIRECT);

	make_ipv4_udp_routing_key(&handoff_key,
		IPV4(192,168,0,2), IPV4(1,1,1,2), 19234, 443);
	result = bpf_map_lookup_elem(&routing_tuples_map, &handoff_key);
	if (!result || result->outbound != retained_outbound ||
	    result->profile_id != 70001)
		ret = TC_ACT_SHOT;

	make_ipv4_udp_cache_key(&cache_key,
		IPV4(192,168,0,2), IPV4(1,1,1,2), 19234, 443, ifindex);
	cached = bpf_map_lookup_elem(&udp_routing_cache_map, &cache_key);
	/* Both cached policy and handoff retain the first source decision. */
	if (!cached || cached->result.outbound != retained_outbound || cached->result.profile_id != 70001)
		ret = TC_ACT_SHOT;

	bpf_map_delete_elem(&routing_tuples_map, &handoff_key);
	bpf_map_delete_elem(&udp_routing_cache_map, &cache_key);
	bpf_map_delete_elem(&routing_interface_map, &ifindex);
	clear_routing_entry(&two_key);
	return ret;
}

SEC("tc/pktgen/profile_shared_capture")
int testpktgen_profile_shared_capture(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(4,4,4,10), 19235, 443);
}

SEC("tc/setup/profile_shared_capture")
int testsetup_profile_shared_capture(struct __sk_buff *skb)
{
	__u32 capture_index = 8;
	__u32 fallback_index = 2;
	struct match_set capture = {
		.type = MatchType_L4Proto,
		.outbound = OUTBOUND_DIRECT,
		.l4proto_type = L4ProtoType_TCP,
		.flags = (CAPTURE_HTTP | CAPTURE_DESTINATION) << MATCH_CAPTURE_SHIFT,
		.action = MatchAction_Capture,
	};
	struct match_set fallback = {
		.type = MatchType_Fallback,
		.outbound = OUTBOUND_DIRECT,
		.mark = 42,
	};
	bpf_map_update_elem(&routing_map, &capture_index, &capture, BPF_ANY);
	bpf_map_update_elem(&routing_map, &fallback_index, &fallback, BPF_ANY);
	/* Both profiles share capture. Destination candidates retain the policy
	 * identity but defer its terminal until the target has been rewritten. */
	test_profile.length = 2;
	test_profile.steps[0] = capture_index;
	test_profile.steps[1] = fallback_index;
	bpf_map_update_elem(&routing_profile_map, &zero_key, &test_profile, BPF_ANY);
	__u32 profile_id = 70003;
	bpf_map_update_elem(&routing_profile_map, &profile_id, &test_profile, BPF_ANY);
	__u32 ifindex = skb->ifindex;
	bpf_map_update_elem(&routing_interface_map, &ifindex, &profile_id, BPF_ANY);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/profile_shared_capture")
int testcheck_profile_shared_capture(struct __sk_buff *skb)
{
	int ret = check_routing_ipv4_tcp_with_result(skb, TC_ACT_REDIRECT,
		OUTBOUND_CONTROL_PLANE_ROUTING, false,
		IPV4(192,168,0,1), IPV4(4,4,4,10), 19235, 443);
	struct tuples_key key = {};
	make_ipv4_udp_routing_key(&key,
		IPV4(192,168,0,1), IPV4(4,4,4,10), 19235, 443);
	key.l4proto = IPPROTO_TCP;
	struct routing_result *result = bpf_map_lookup_elem(&routing_tuples_map, &key);
	if (!result || result->profile_id != 70003 || result->mark != 0 ||
	    result->capture_flags != (CAPTURE_HTTP | CAPTURE_DESTINATION))
		ret = TC_ACT_SHOT;
	bpf_map_delete_elem(&routing_tuples_map, &key);
	__u32 ifindex = skb->ifindex;
	bpf_map_delete_elem(&routing_interface_map, &ifindex);
	__u32 capture_index = 8;
	clear_routing_entry(&capture_index);
	clear_routing_entry(&two_key);
	test_profile.length = MAX_MATCH_SET_LEN;
	int i;
	bpf_for(i, 0, MAX_MATCH_SET_LEN) {
		test_profile.steps[i] = i;
	}
	bpf_map_update_elem(&routing_profile_map, &zero_key, &test_profile, BPF_ANY);
	return ret;
}

SEC("tc/pktgen/ipset_match")
int testpktgen_ipset_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(224,1,0,2), 19233, 80);
}

SEC("tc/setup/ipset_match")
int testsetup_ipset_match(struct __sk_buff *skb)
{
	/* dip(224.1.0.0/16) -> direct */
	struct match_set ms = {
		.type = MatchType_IpSet,
		.outbound = OUTBOUND_DIRECT,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_DIRECT);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 112 }, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xe0010000); // 224.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&test_lpm, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: proxy */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipset_match")
int testcheck_ipset_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TCX_NEXT,
				      IPV4(192,168,0,1), IPV4(224,1,0,2),
				      19233, 80);
}

SEC("tc/pktgen/ipset_mismatch")
int testpktgen_ipset_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(225,1,0,2), 19233, 80);
}

SEC("tc/setup/ipset_mismatch")
int testsetup_ipset_mismatch(struct __sk_buff *skb)
{
	// dip(224.1.0.0/16) -> direct
	struct match_set ms = {
		.type = MatchType_IpSet,
		.outbound = OUTBOUND_DIRECT,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_DIRECT);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 112 }, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xe0010000); // 224.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&test_lpm, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: proxy */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipset_mismatch")
int testcheck_ipset_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(225,1,0,2),
				      19233, 80);
}

SEC("tc/pktgen/source_ipset_match")
int testpktgen_source_ipset_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,50,1), IPV4(224,1,0,2), 19233, 80);
}

SEC("tc/setup/source_ipset_match")
int testsetup_source_ipset_match(struct __sk_buff *skb)
{
	/* sip(192.168.50.0/24) -> direct */
	struct match_set ms = {
		.type = MatchType_SourceIpSet,
		.outbound = OUTBOUND_DIRECT,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_DIRECT);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 120 },
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xc0a83200); // 192.168.50.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&test_lpm, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: proxy */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/source_ipset_match")
int testcheck_source_ipset_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TCX_NEXT,
				      IPV4(192,168,50,1), IPV4(224,1,0,2),
				      19233, 80);
}

SEC("tc/pktgen/source_ipset_mismatch")
int testpktgen_source_ipset_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,51,1), IPV4(224,1,0,2), 19233, 80);
}

SEC("tc/setup/source_ipset_mismatch")
int testsetup_source_ipset_mismatch(struct __sk_buff *skb)
{
	/* sip(192.168.50.0/24) -> direct */
	struct match_set ms = {
		.type = MatchType_SourceIpSet,
		.outbound = OUTBOUND_DIRECT,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_DIRECT);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 120 },
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xc0a83200); // 192.168.50.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&test_lpm, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: proxy */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/source_ipset_mismatch")
int testcheck_source_ipset_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,51,1), IPV4(224,1,0,2),
				      19233, 80);
}

SEC("tc/pktgen/sport_match")
int testpktgen_sport_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/sport_match")
int testsetup_sport_match(struct __sk_buff *skb)
{
	/* sport(19000-20000) -> proxy */
	struct match_set ms = {
		.port_range = {19000, 20000},
		.type = MatchType_SourcePort,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/sport_match")
int testcheck_sport_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/sport_mismatch")
int testpktgen_sport_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/sport_mismatch")
int testsetup_sport_mismatch(struct __sk_buff *skb)
{
	/* sport(19230-19232) -> proxy */
	struct match_set ms = {
		.port_range = {19230, 19232},
		.type = MatchType_SourcePort,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/sport_mismatch")
int testcheck_sport_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TCX_NEXT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/l4proto_match")
int testpktgen_l4proto_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/l4proto_match")
int testsetup_l4proto_match(struct __sk_buff *skb)
{
	/* l4proto(tcp) -> proxy */
	struct match_set ms = {
		.l4proto_type = L4ProtoType_TCP,
		.type = MatchType_L4Proto,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/l4proto_match")
int testcheck_l4proto_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/l4proto_mismatch")
int testpktgen_l4proto_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/l4proto_mismatch")
int testsetup_l4proto_mismatch(struct __sk_buff *skb)
{
	/* l4proto(udp) -> proxy */
	struct match_set ms = {
		.l4proto_type = L4ProtoType_UDP,
		.type = MatchType_L4Proto,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/l4proto_mismatch")
int testcheck_l4proto_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TCX_NEXT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/ipversion_match")
int testpktgen_ipversion_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/ipversion_match")
int testsetup_ipversion_match(struct __sk_buff *skb)
{
	/* ipversion(4) -> proxy */
	struct match_set ms = {
		.ip_version = IpVersionType_4,
		.type = MatchType_IpVersion,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipversion_match")
int testcheck_ipversion_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/ipversion_mismatch")
int testpktgen_ipversion_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/ipversion_mismatch")
int testsetup_ipversion_mismatch(struct __sk_buff *skb)
{
	/* ipversion(6) -> proxy */
	struct match_set ms = {
		.ip_version = IpVersionType_6,
		.type = MatchType_IpVersion,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipversion_mismatch")
int testcheck_ipversion_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TCX_NEXT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/mac_match")
int testpktgen_mac_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/mac_match")
int testsetup_mac_match(struct __sk_buff *skb)
{
	/* mac('06:07:08:09:0a:0b') -> proxy */
	struct match_set ms = {
		.type = MatchType_Mac,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 128 },
	};
	__u8 *data = (__u8 *)&lpm_key.data;
	data[10] = 0x6;
	data[11] = 0x7;
	data[12] = 0x8;
	data[13] = 0x9;
	data[14] = 0xa;
	data[15] = 0xb;
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&test_lpm, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/mac_match")
int testcheck_mac_match(struct __sk_buff *skb)
{
	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 128 },
	};
	__u8 *data = (__u8 *)&lpm_key.data;
	data[10] = 0x6;
	data[11] = 0x7;
	data[12] = 0x8;
	data[13] = 0x9;
	data[14] = 0xa;
	data[15] = 0xb;
	bpf_map_delete_elem(&test_lpm, &lpm_key);

	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/mac_mismatch")
int testpktgen_mac_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/mac_mismatch")
int testsetup_mac_mismatch(struct __sk_buff *skb)
{
	/* mac('00:01:02:03:04:05') -> proxy */
	struct match_set ms = {
		.type = MatchType_Mac,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 128 },
	};
	__u8 *data = (__u8 *)&lpm_key.data;
	data[10] = 0x0;
	data[11] = 0x1;
	data[12] = 0x2;
	data[13] = 0x3;
	data[14] = 0x4;
	data[15] = 0x5;
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&test_lpm, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/mac_mismatch")
int testcheck_mac_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TCX_NEXT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/dscp_match")
int testpktgen_dscp_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/dscp_match")
int testsetup_dscp_match(struct __sk_buff *skb)
{
	/* dscp(4) -> proxy */
	struct match_set ms = {
		.dscp = 4,
		.type = MatchType_Dscp,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dscp_match")
int testcheck_dscp_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/dscp_mismatch")
int testpktgen_dscp_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/dscp_mismatch")
int testsetup_dscp_mismatch(struct __sk_buff *skb)
{
	/* dscp(5) -> proxy */
	struct match_set ms = {
		.dscp = 5,
		.type = MatchType_Dscp,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dscp_mismatch")
int testcheck_dscp_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TCX_NEXT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/and_match_1")
int testpktgen_and_match_1(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/and_match_1")
int testsetup_and_match_1(struct __sk_buff *skb)
{
	/* dip(1.1.0.0/16) && l4proto(tcp) && dport(1-1023, 8443) -> proxy */
	struct match_set ms1 = {
		.type = MatchType_IpSet,
		.action = MatchAction_And,
		.mark = 4,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms1, BPF_ANY);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 112 }, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0x01010000); // 1.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&test_lpm, &lpm_key, &lpm_value, BPF_ANY);
	
	struct match_set ms2 = {
		.l4proto_type = L4ProtoType_TCP,
		.type = MatchType_L4Proto,
		.action = MatchAction_And,
		.mark = 3,
	};
	bpf_map_update_elem(&routing_map, &one_key, &ms2, BPF_ANY);

	struct match_set ms3 = {
		.port_range = {1, 1023},
		.type = MatchType_Port,
		.action = MatchAction_Or,
		.mark = 1,
	};
	bpf_map_update_elem(&routing_map, &two_key, &ms3, BPF_ANY);

	struct match_set ms4 = {
		.port_range = {8443, 8443},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &three_key, &ms4, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &four_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/and_match_1")
int testcheck_and_match_1(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/and_match_2")
int testpktgen_and_match_2(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 8443);
}

SEC("tc/setup/and_match_2")
int testsetup_and_match_2(struct __sk_buff *skb)
{
	/* dip(1.1.0.0/16) && l4proto(tcp) && dport(1-1023, 8443) -> proxy */
	struct match_set ms1 = {
		.type = MatchType_IpSet,
		.action = MatchAction_And,
		.mark = 4,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms1, BPF_ANY);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 112 }, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0x01010000); // 1.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&test_lpm, &lpm_key, &lpm_value, BPF_ANY);

	struct match_set ms2 = {
		.l4proto_type = L4ProtoType_TCP,
		.type = MatchType_L4Proto,
		.action = MatchAction_And,
		.mark = 3,
	};
	bpf_map_update_elem(&routing_map, &one_key, &ms2, BPF_ANY);

	struct match_set ms3 = {
		.port_range = {1, 1023},
		.type = MatchType_Port,
		.action = MatchAction_Or,
		.mark = 1,
	};
	bpf_map_update_elem(&routing_map, &two_key, &ms3, BPF_ANY);

	struct match_set ms4 = {
		.port_range = {8443, 8443},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &three_key, &ms4, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &four_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/and_match_2")
int testcheck_and_match_2(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 8443);
}

SEC("tc/pktgen/and_mismatch")
int testpktgen_and_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 2333);
}

SEC("tc/setup/and_mismatch")
int testsetup_and_mismatch(struct __sk_buff *skb)
{
	/* dip(1.1.0.0/16) && l4proto(tcp) && dport(1-1023, 8443) -> proxy */
	struct match_set ms1 = {
		.type = MatchType_IpSet,
		.action = MatchAction_And,
		.mark = 4,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms1, BPF_ANY);

	struct lpm_key lpm_key = {
		.trie_key = { .prefixlen = 112 }, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0x01010000); // 1.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);
	bpf_map_update_elem(&test_lpm, &lpm_key, &lpm_value, BPF_ANY);

	struct match_set ms2 = {
		.l4proto_type = L4ProtoType_TCP,
		.type = MatchType_L4Proto,
		.action = MatchAction_And,
		.mark = 3,
	};
	bpf_map_update_elem(&routing_map, &one_key, &ms2, BPF_ANY);

	struct match_set ms3 = {
		.port_range = {1, 1023},
		.type = MatchType_Port,
		.action = MatchAction_Or,
		.mark = 1,
	};
	bpf_map_update_elem(&routing_map, &two_key, &ms3, BPF_ANY);

	struct match_set ms4 = {
		.port_range = {8443, 8443},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &three_key, &ms4, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &four_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/and_mismatch")
int testcheck_and_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TCX_NEXT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 2333);
}

SEC("tc/pktgen/not_match")
int testpktgen_not_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/not_match")
int testsetup_not_match(struct __sk_buff *skb)
{
	/* !dport(80) -> proxy */
	struct match_set ms = {
		.port_range = {80, 80},
		.flags = MATCH_FLAG_NOT,
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/not_match")
int testcheck_not_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TCX_NEXT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/not_mismtach")
int testpktgen_not_mismtach(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/not_mismtach")
int testsetup_not_mismtach(struct __sk_buff *skb)
{
	/* !dport(80) -> proxy */
	struct match_set ms1 = {
		.port_range = {80, 80},
		.flags = MATCH_FLAG_NOT,
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms1, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/not_mismtach")
int testcheck_not_mismtach(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/skip_while_noalive_alive")
int testpktgen_skip_while_noalive_alive(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/skip_while_noalive_alive")
int testsetup_skip_while_noalive_alive(struct __sk_buff *skb)
{
	/* dport(80) -> proxy(skip_while_noalive); proxy group is alive */
	struct match_set ms = {
		.port_range = {80, 80},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
		.flags = MATCH_FLAG_SKIP_NOALIVE,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/skip_while_noalive_alive")
int testcheck_skip_while_noalive_alive(struct __sk_buff *skb)
{
	/* The group is usable, so the rule hits and traffic is proxied. */
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/skip_while_noalive_dead")
int testpktgen_skip_while_noalive_dead(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/skip_while_noalive_dead")
int testsetup_skip_while_noalive_dead(struct __sk_buff *skb)
{
	/* dport(80) -> proxy(skip_while_noalive); the dead proxy group still
	 * hands its flows to userspace. */
	struct match_set ms = {
		.port_range = {80, 80},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
		.flags = MATCH_FLAG_SKIP_NOALIVE,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity_dead_userspace(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/skip_while_noalive_dead")
int testcheck_skip_while_noalive_dead(struct __sk_buff *skb)
{
	/* The rule-level annotation takes precedence over the userspace handoff,
	 * so the rule is skipped and traffic falls through to direct. */
	return check_routing_ipv4_tcp(skb,
				      TCX_NEXT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/test_route_connectivity_snapshot")
int test_route_connectivity_snapshot(struct __sk_buff *skb)
{
	struct route_params params = {
		.l4proto_type = L4ProtoType_TCP,
		.ipversion_type = IpVersionType_4,
	};
	struct route_state state = {};
	const __u32 skip = MatchAction_Route | (MATCH_FLAG_SKIP_NOALIVE << ROUTE_ACTION_FLAGS_SHIFT);
	const __u8 dead = OUTBOUND_USER_DEFINED_MIN;
	const __u8 alive = dead + 1;
	__u8 status = daemon_status();
	bool was_offline = status == DAEMON_STARTING || status == DAEMON_OFFLINE;
	__u8 next = was_offline ? DAEMON_ONLINE : DAEMON_OFFLINE;

	set_outbound_connectivity_dead_userspace(dead);
	set_outbound_connectivity(alive);
	if (route_apply(&state, &params, skip | ((__u32)dead << ROUTE_ACTION_OUTBOUND_SHIFT),
			0, ROUTE_RULE_NONE) != ROUTE_CONTINUE ||
	    !state.skipped_noalive || state.offline != was_offline)
		return TC_ACT_SHOT;

	/* Make a lifecycle race deterministic: reevaluation uses the original
	 * snapshot, and the post-route check can still see the transition.
	 */
	if (bpf_map_update_elem(&exited_map, &zero_key, &next, BPF_ANY))
		return TC_ACT_SHOT;
	enum route_step_result result = route_apply(
		&state, &params, skip | ((__u32)alive << ROUTE_ACTION_OUTBOUND_SHIFT),
		0, ROUTE_RULE_NONE);

	if (result != (was_offline ? ROUTE_CONTINUE : ROUTE_STOP) ||
	    state.offline != was_offline || route_connectivity_offline() == state.offline)
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

SEC("tc/pktgen/noalive_userspace")
int testpktgen_noalive_userspace(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/noalive_userspace")
int testsetup_noalive_userspace(struct __sk_buff *skb)
{
	/* Without skip_while_noalive, a dead group that hands its flows to
	 * userspace still reaches the control plane. */
	struct match_set ms = {
		.port_range = {80, 80},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);
	set_outbound_connectivity_dead_userspace(OUTBOUND_USER_DEFINED_MIN);

	/* fallback: direct */
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/noalive_userspace")
int testcheck_noalive_userspace(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/domain_not_partial_and_port_match")
int testpktgen_domain_not_partial_and_port_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(4,4,4,1), 19233, 80);
}

SEC("tc/setup/domain_not_partial_and_port_match")
int testsetup_domain_not_partial_and_port_match(struct __sk_buff *skb)
{
	/* !domain(...) is ambiguous for this shared IP; dport(80) still matches. */
	struct match_set domain = {
		.type = MatchType_DomainSet,
		.flags = MATCH_FLAG_NOT,
		.action = MatchAction_And,
		.mark = 2,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &domain, BPF_ANY);

	struct match_set port = {
		.port_range = {80, 80},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &one_key, &port, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	/* Rule 0 matches some, but not all, domains mapped to 4.4.4.1. */
	set_domain_routing(IPV4(4,4,4,1), 1 << 0, 0);
	set_routing_fallback(OUTBOUND_DIRECT, &two_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/domain_not_partial_and_port_match")
int testcheck_domain_not_partial_and_port_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp_with_outbound(
		skb, TC_ACT_REDIRECT, OUTBOUND_CONTROL_PLANE_ROUTING,
		IPV4(192,168,0,1), IPV4(4,4,4,1), 19233, 80);
}

SEC("tc/pktgen/domain_not_partial_and_port_mismatch")
int testpktgen_domain_not_partial_and_port_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(4,4,4,2), 19233, 79);
}

SEC("tc/setup/domain_not_partial_and_port_mismatch")
int testsetup_domain_not_partial_and_port_mismatch(struct __sk_buff *skb)
{
	/* The ambiguous domain must not override a later failed AND condition. */
	struct match_set domain = {
		.type = MatchType_DomainSet,
		.flags = MATCH_FLAG_NOT,
		.action = MatchAction_And,
		.mark = 2,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &domain, BPF_ANY);

	struct match_set port = {
		.port_range = {80, 80},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &one_key, &port, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	set_domain_routing(IPV4(4,4,4,2), 1 << 0, 0);
	set_routing_fallback(OUTBOUND_DIRECT, &two_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/domain_not_partial_and_port_mismatch")
int testcheck_domain_not_partial_and_port_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(
		skb, TCX_NEXT,
		IPV4(192,168,0,1), IPV4(4,4,4,2), 19233, 79);
}

SEC("tc/pktgen/domain_partial_resolved_by_or")
int testpktgen_domain_partial_resolved_by_or(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(4,4,4,3), 19233, 80);
}

SEC("tc/setup/domain_partial_resolved_by_or")
int testsetup_domain_partial_resolved_by_or(struct __sk_buff *skb)
{
	/* Rule 0 is partial, but rule 1 definitively satisfies the same OR
	 * subrule, so no control-plane lookup is needed. */
	struct match_set partial = {
		.type = MatchType_DomainSet,
		.action = MatchAction_Or,
		.mark = 1,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &partial, BPF_ANY);

	struct match_set definite = {
		.type = MatchType_DomainSet,
		.index = 1,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &one_key, &definite, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	set_domain_routing(IPV4(4,4,4,3), (1 << 0) | (1 << 1), 1 << 1);
	set_routing_fallback(OUTBOUND_DIRECT, &two_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/domain_partial_resolved_by_or")
int testcheck_domain_partial_resolved_by_or(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(
		skb, TC_ACT_REDIRECT,
		IPV4(192,168,0,1), IPV4(4,4,4,3), 19233, 80);
}

SEC("tc/pktgen/domain_partial_must")
int testpktgen_domain_partial_must(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(4,4,4,4), 19233, 80);
}

SEC("tc/setup/domain_partial_must")
int testsetup_domain_partial_must(struct __sk_buff *skb)
{
	/* An uncertain must rule cannot establish must. Exact routing has to
	 * decide whether this domain actually matches the rule. */
	struct match_set domain = {
		.type = MatchType_DomainSet,
		.action = MatchAction_Must,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &domain, BPF_ANY);

	set_flow_end(&one_key);
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, &two_key);
	set_domain_routing(IPV4(4,4,4,4), 1 << 0, 0);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/domain_partial_must")
int testcheck_domain_partial_must(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp_with_result(
		skb, TC_ACT_REDIRECT, OUTBOUND_CONTROL_PLANE_ROUTING, false,
		IPV4(192,168,0,1), IPV4(4,4,4,4), 19233, 80);
}

SEC("tc/pktgen/domain_partial_keeps_prior_must")
int testpktgen_domain_partial_keeps_prior_must(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(4,4,4,6), 19233, 80);
}

SEC("tc/setup/domain_partial_keeps_prior_must")
int testsetup_domain_partial_keeps_prior_must(struct __sk_buff *skb)
{
	/* A definite earlier must rule remains valid when a later rule requires
	 * an exact userspace domain match. */
	struct match_set must_port = {
		.port_range = {80, 80},
		.type = MatchType_Port,
		.action = MatchAction_Must,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &must_port, BPF_ANY);

	set_flow_end(&one_key);
	struct match_set domain = {
		.type = MatchType_DomainSet,
		.index = 1,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &two_key, &domain, BPF_ANY);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);

	set_routing_fallback(OUTBOUND_DIRECT, &three_key);
	set_domain_routing(IPV4(4,4,4,6), 1 << 1, 0);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/domain_partial_keeps_prior_must")
int testcheck_domain_partial_keeps_prior_must(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp_with_result(
		skb, TC_ACT_REDIRECT, OUTBOUND_CONTROL_PLANE_ROUTING, true,
		IPV4(192,168,0,1), IPV4(4,4,4,6), 19233, 80);
}

SEC("tc/pktgen/domain_bitmap_second_word")
int testpktgen_domain_bitmap_second_word(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(4,4,4,7), 19233, 80);
}

SEC("tc/setup/domain_bitmap_second_word")
int testsetup_domain_bitmap_second_word(struct __sk_buff *skb)
{
	/* Fill rule indices 0..31 with definite misses so the domain rule lands
	 * at index 32, the first bit in the second bitmap word. */
	struct match_set miss = {
		.port_range = {1, 1},
		.type = MatchType_Port,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN);
	for (__u32 i = 0; i < 32; i++)
		bpf_map_update_elem(&routing_map, &i, &miss, BPF_ANY);

	__u32 domain_key = 32;
	struct match_set domain = {
		.type = MatchType_DomainSet,
		.index = 32,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
	};
	bpf_map_update_elem(&routing_map, &domain_key, &domain, BPF_ANY);
	set_domain_routing_word(IPV4(4,4,4,7), 1, 1 << 0, 1 << 0);

	__u32 fallback_key = 33;
	set_routing_fallback(OUTBOUND_DIRECT, &fallback_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/domain_bitmap_second_word")
int testcheck_domain_bitmap_second_word(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(
		skb, TC_ACT_REDIRECT,
		IPV4(192,168,0,1), IPV4(4,4,4,7), 19233, 80);
}

SEC("tc/pktgen/domain_partial_skips_noalive")
int testpktgen_domain_partial_skips_noalive(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(4,4,4,8), 19233, 80);
}

SEC("tc/setup/domain_partial_skips_noalive")
int testsetup_domain_partial_skips_noalive(struct __sk_buff *skb)
{
	struct match_set domain = {
		.type = MatchType_DomainSet,
		.outbound = OUTBOUND_USER_DEFINED_MIN,
		.flags = MATCH_FLAG_SKIP_NOALIVE,
	};
	bpf_map_update_elem(&routing_map, &zero_key, &domain, BPF_ANY);
	struct outbound_connectivity_query connectivity = {
		.outbound = OUTBOUND_USER_DEFINED_MIN,
		.ipversion = 4,
		.l4proto = IPPROTO_TCP,
	};
	bpf_map_delete_elem(&outbound_connectivity_map, &connectivity);
	set_domain_routing(IPV4(4,4,4,8), 1 << 0, 0);
	set_routing_fallback(OUTBOUND_DIRECT, &one_key);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/domain_partial_skips_noalive")
int testcheck_domain_partial_skips_noalive(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(
		skb, TCX_NEXT,
		IPV4(192,168,0,1), IPV4(4,4,4,8), 19233, 80);
}

SEC("tc/pktgen/udp_route_cache_miss")
int testpktgen_udp_route_cache_miss(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,1,1), IPV4(1,1,1,1),
			    20001, 443);
}

SEC("tc/setup/udp_route_cache_miss")
int testsetup_udp_route_cache_miss(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN + 30, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/udp_route_cache_miss")
int testcheck_udp_route_cache_miss(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv4_udp_routing_cache(
		skb, TC_ACT_REDIRECT, IPV4(192,168,1,1), IPV4(1,1,1,1),
		20001, 443,
		true, OUTBOUND_USER_DEFINED_MIN + 30);
}

SEC("tc/pktgen/udp_route_cache_hit")
int testpktgen_udp_route_cache_hit(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,1,2), IPV4(1,1,1,2),
			    20002, 443);
}

SEC("tc/setup/udp_route_cache_hit")
int testsetup_udp_route_cache_hit(struct __sk_buff *skb)
{
	const __u8 cached_outbound = OUTBOUND_USER_DEFINED_MIN + 31;

	set_ipv4_udp_routing_cache(skb, IPV4(192,168,1,2), IPV4(1,1,1,2),
		20002, 443, cached_outbound,
		bpf_ktime_get_ns() + 10 * UDP_ROUTING_CACHE_TTL_NS);
	set_outbound_connectivity(cached_outbound);
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN + 32, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/udp_route_cache_hit")
int testcheck_udp_route_cache_hit(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv4_udp_routing_cache(
		skb, TC_ACT_REDIRECT, IPV4(192,168,1,2), IPV4(1,1,1,2),
		20002, 443,
		true, OUTBOUND_USER_DEFINED_MIN + 31);
}

SEC("tc/pktgen/udp_route_cache_target_change")
int testpktgen_udp_route_cache_target_change(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,1,9), IPV4(1,1,1,9),
			    20009, 80);
}

SEC("tc/setup/udp_route_cache_target_change")
int testsetup_udp_route_cache_target_change(struct __sk_buff *skb)
{
	const __u8 cached_outbound = OUTBOUND_USER_DEFINED_MIN + 41;

	set_ipv4_udp_routing_cache(skb, IPV4(192,168,1,9), IPV4(1,1,1,8),
		20009, 443, cached_outbound,
		bpf_ktime_get_ns() + 10 * UDP_ROUTING_CACHE_TTL_NS);
	set_ipv4_udp_routing_handoff(
		IPV4(192,168,1,9), IPV4(1,1,1,8), 20009, 443,
		cached_outbound);
	set_outbound_connectivity(cached_outbound);
	set_routing_fallback(OUTBOUND_BLOCK, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/udp_route_cache_target_change")
int testcheck_udp_route_cache_target_change(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	int ret = check_ipv4_udp_routing_cache(
		skb, TC_ACT_REDIRECT, IPV4(192,168,1,9), IPV4(1,1,1,9),
		20009, 80, true, OUTBOUND_USER_DEFINED_MIN + 41);
	delete_ipv4_udp_routing_cache(skb,
		IPV4(192,168,1,9), IPV4(1,1,1,8), 20009, 443);
	delete_ipv4_udp_routing_handoff(
		IPV4(192,168,1,9), IPV4(1,1,1,8), 20009, 443);
	return ret;
}

SEC("tc/pktgen/udp_route_cache_skip_noalive")
int testpktgen_udp_route_cache_skip_noalive(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,1,10), IPV4(1,1,1,10),
			    20010, 443);
}

SEC("tc/setup/udp_route_cache_skip_noalive")
int testsetup_udp_route_cache_skip_noalive(struct __sk_buff *skb)
{
	const __u8 cached_outbound = OUTBOUND_USER_DEFINED_MIN + 42;
	const __u8 fallback_outbound = OUTBOUND_USER_DEFINED_MIN + 43;
	struct match_set cached_rule = {
		.type = MatchType_Fallback,
		.outbound = cached_outbound,
		.flags = MATCH_FLAG_SKIP_NOALIVE,
	};

	set_ipv4_udp_routing_cache(skb, IPV4(192,168,1,10), IPV4(1,1,1,10),
		20010, 443, cached_outbound,
		bpf_ktime_get_ns() + 10 * UDP_ROUTING_CACHE_TTL_NS);
	bpf_map_update_elem(&routing_map, &zero_key, &cached_rule, BPF_ANY);
	set_outbound_connectivity_state(
		cached_outbound, OUTBOUND_CONNECTIVITY_NOALIVE_DIRECT);
	set_routing_fallback(fallback_outbound, &one_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/udp_route_cache_skip_noalive")
int testcheck_udp_route_cache_skip_noalive(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	clear_routing_entry(&one_key);
	return check_ipv4_udp_routing_state(
		skb, TC_ACT_REDIRECT, IPV4(192,168,1,10), IPV4(1,1,1,10),
		20010, 443, true, true, OUTBOUND_USER_DEFINED_MIN + 42);
}

SEC("tc/pktgen/udp_route_cache_dns_change")
int testpktgen_udp_route_cache_dns_change(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,1,11), IPV4(1,1,1,11),
			    20011, 53);
}

SEC("tc/setup/udp_route_cache_dns_change")
int testsetup_udp_route_cache_dns_change(struct __sk_buff *skb)
{
	const __u8 cached_outbound = OUTBOUND_USER_DEFINED_MIN + 44;

	set_ipv4_udp_routing_cache(skb, IPV4(192,168,1,11), IPV4(1,1,1,11),
		20011, 443, cached_outbound,
		bpf_ktime_get_ns() + 10 * UDP_ROUTING_CACHE_TTL_NS);
	set_ipv4_udp_routing_handoff(
		IPV4(192,168,1,11), IPV4(1,1,1,11), 20011, 443,
		cached_outbound);
	set_outbound_connectivity(cached_outbound);
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN + 45, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/udp_route_cache_dns_change")
int testcheck_udp_route_cache_dns_change(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	int ret = check_status_code(skb, TC_ACT_REDIRECT);
	struct tuples_key key;
	struct udp_routing_cache_key cache_key;

	make_ipv4_udp_routing_key(&key, IPV4(192,168,1,11), IPV4(1,1,1,11), 20011, 53);
	__u64 cookie = (__u64)skb->cb[2] << 32 | skb->cb[1];
	struct dns_handoff *handoff = bpf_map_lookup_elem(&dns_handoff_map, &cookie);

	if (skb->cb[0] != DNS_METADATA_MARK || !handoff ||
	    handoff->result.outbound != OUTBOUND_USER_DEFINED_MIN + 45 ||
	    handoff->result.capture_flags != CAPTURE_DNS || handoff->result.must ||
	    bpf_map_lookup_elem(&routing_tuples_map, &key))
		ret = TC_ACT_SHOT;
	/* DNS gets fresh policy without replacing the existing non-DNS source route. */
	make_ipv4_udp_cache_key(&cache_key, IPV4(192,168,1,11), IPV4(1,1,1,11),
			       20011, 443, skb->ifindex);
	struct udp_routing_cache_value *cached = bpf_map_lookup_elem(&udp_routing_cache_map, &cache_key);

	if (!cached || cached->result.outbound != OUTBOUND_USER_DEFINED_MIN + 44)
		ret = TC_ACT_SHOT;
	bpf_map_delete_elem(&routing_tuples_map, &key);
	delete_ipv4_udp_routing_cache(skb,
		IPV4(192,168,1,11), IPV4(1,1,1,11), 20011, 443);
	delete_ipv4_udp_routing_handoff(
		IPV4(192,168,1,11), IPV4(1,1,1,11), 20011, 443);
	return ret;
}

SEC("tc/pktgen/udp_route_cache_expired")
int testpktgen_udp_route_cache_expired(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,1,3), IPV4(1,1,1,3),
			    20003, 443);
}

SEC("tc/setup/udp_route_cache_expired")
int testsetup_udp_route_cache_expired(struct __sk_buff *skb)
{
	set_ipv4_udp_routing_cache(skb, IPV4(192,168,1,3), IPV4(1,1,1,3),
		20003, 443, OUTBOUND_USER_DEFINED_MIN + 33, 1);
	set_outbound_connectivity(OUTBOUND_USER_DEFINED_MIN + 33);
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN + 34, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/udp_route_cache_expired")
int testcheck_udp_route_cache_expired(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv4_udp_routing_cache(
		skb, TC_ACT_REDIRECT, IPV4(192,168,1,3), IPV4(1,1,1,3),
		20003, 443,
		true, OUTBOUND_USER_DEFINED_MIN + 34);
}

SEC("tc/pktgen/udp_route_cache_connectivity_direct")
int testpktgen_udp_route_cache_connectivity_direct(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,1,4), IPV4(1,1,1,4),
			    20004, 443);
}

SEC("tc/setup/udp_route_cache_connectivity_direct")
int testsetup_udp_route_cache_connectivity_direct(struct __sk_buff *skb)
{
	const __u8 cached_outbound = OUTBOUND_USER_DEFINED_MIN + 35;

	set_ipv4_udp_routing_cache(skb, IPV4(192,168,1,4), IPV4(1,1,1,4),
		20004, 443, cached_outbound,
		bpf_ktime_get_ns() + 10 * UDP_ROUTING_CACHE_TTL_NS);
	set_routing_fallback(cached_outbound, &zero_key);
	set_outbound_connectivity_state(
		cached_outbound, OUTBOUND_CONNECTIVITY_NOALIVE_DIRECT);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/udp_route_cache_connectivity_direct")
int testcheck_udp_route_cache_connectivity_direct(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv4_udp_routing_cache(
		skb, TC_ACT_REDIRECT, IPV4(192,168,1,4), IPV4(1,1,1,4),
		20004, 443, true, OUTBOUND_USER_DEFINED_MIN + 35);
}

SEC("tc/pktgen/udp_route_cache_connectivity_block")
int testpktgen_udp_route_cache_connectivity_block(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,1,5), IPV4(1,1,1,5),
			    20005, 443);
}

SEC("tc/setup/udp_route_cache_connectivity_block")
int testsetup_udp_route_cache_connectivity_block(struct __sk_buff *skb)
{
	const __u8 cached_outbound = OUTBOUND_USER_DEFINED_MIN + 37;

	set_ipv4_udp_routing_cache(skb, IPV4(192,168,1,5), IPV4(1,1,1,5),
		20005, 443, cached_outbound,
		bpf_ktime_get_ns() + 10 * UDP_ROUTING_CACHE_TTL_NS);
	set_routing_fallback(cached_outbound, &zero_key);
	set_outbound_connectivity_state(
		cached_outbound, OUTBOUND_CONNECTIVITY_NOALIVE_BLOCK);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/udp_route_cache_connectivity_block")
int testcheck_udp_route_cache_connectivity_block(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv4_udp_routing_cache(
		skb, TC_ACT_REDIRECT, IPV4(192,168,1,5), IPV4(1,1,1,5),
		20005, 443, true, OUTBOUND_USER_DEFINED_MIN + 37);
}

SEC("tc/pktgen/udp_route_cache_connectivity_userspace")
int testpktgen_udp_route_cache_connectivity_userspace(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,1,6), IPV4(1,1,1,6),
			    20006, 443);
}

SEC("tc/setup/udp_route_cache_connectivity_userspace")
int testsetup_udp_route_cache_connectivity_userspace(struct __sk_buff *skb)
{
	const __u8 cached_outbound = OUTBOUND_USER_DEFINED_MIN + 39;

	set_ipv4_udp_routing_cache(skb, IPV4(192,168,1,6), IPV4(1,1,1,6),
		20006, 443, cached_outbound,
		bpf_ktime_get_ns() + 10 * UDP_ROUTING_CACHE_TTL_NS);
	set_routing_fallback(cached_outbound, &zero_key);
	set_outbound_connectivity_dead_userspace(cached_outbound);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/udp_route_cache_connectivity_userspace")
int testcheck_udp_route_cache_connectivity_userspace(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv4_udp_routing_cache(
		skb, TC_ACT_REDIRECT, IPV4(192,168,1,6), IPV4(1,1,1,6),
		20006, 443,
		true, OUTBOUND_USER_DEFINED_MIN + 39);
}

SEC("tc/pktgen/udp_route_cache_direct_stored")
int testpktgen_udp_route_cache_direct_stored(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,1,7), IPV4(1,1,1,7),
			    20007, 443);
}

SEC("tc/setup/udp_route_cache_direct_stored")
int testsetup_udp_route_cache_direct_stored(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/udp_route_cache_direct_stored")
int testcheck_udp_route_cache_direct_stored(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv4_udp_routing_state(
		skb, TCX_NEXT, IPV4(192,168,1,7), IPV4(1,1,1,7),
		20007, 443, false, true, OUTBOUND_DIRECT);
}

SEC("tc/pktgen/udp_route_cache_block_not_stored")
int testpktgen_udp_route_cache_block_not_stored(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,1,8), IPV4(1,1,1,8),
			    20008, 443);
}

SEC("tc/setup/udp_route_cache_block_not_stored")
int testsetup_udp_route_cache_block_not_stored(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_BLOCK, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/udp_route_cache_block_not_stored")
int testcheck_udp_route_cache_block_not_stored(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv4_udp_routing_cache(
		skb, TCX_DROP, IPV4(192,168,1,8), IPV4(1,1,1,8),
		20008, 443,
		false, OUTBOUND_BLOCK);
}

SEC("tc/pktgen/udp_bound_source_skips_routing")
int testpktgen_udp_bound_source_skips_routing(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,2,1), IPV4(9,9,9,9), 21001, 443);
}

SEC("tc/setup/udp_bound_source_skips_routing")
int testsetup_udp_bound_source_skips_routing(struct __sk_buff *skb)
{
	struct udp_routing_cache_key key;
	struct udp_binding bound = { .source_origin = SOURCE_LOCAL };

	make_ipv4_udp_cache_key(&key, IPV4(192,168,2,1), 0, 21001, 0, 0);
	bpf_map_update_elem(&udp_bindings_map, &key, &bound, BPF_ANY);
	set_routing_fallback(OUTBOUND_BLOCK, &zero_key);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/udp_bound_source_skips_routing")
int testcheck_udp_bound_source_skips_routing(struct __sk_buff *skb)
{
	struct udp_routing_cache_key key;

	make_ipv4_udp_cache_key(&key, IPV4(192,168,2,1), 0, 21001, 0, 0);
	bpf_map_delete_elem(&udp_bindings_map, &key);
	clear_routing_entry(&zero_key);
	return check_ipv4_udp_routing_state(skb, TC_ACT_REDIRECT,
		IPV4(192,168,2,1), IPV4(9,9,9,9), 21001, 443, false, false, 0);
}

SEC("tc/pktgen/udp_noalive_direct_forwards_in_kernel")
int testpktgen_udp_noalive_direct_forwards_in_kernel(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,2,2), IPV4(9,9,9,9), 21002, 443);
}

SEC("tc/setup/udp_noalive_direct_forwards_in_kernel")
int testsetup_udp_noalive_direct_forwards_in_kernel(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN + 50, &zero_key);
	set_outbound_connectivity_state(OUTBOUND_USER_DEFINED_MIN + 50,
		OUTBOUND_CONNECTIVITY_NOALIVE_DIRECT);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

/* A new flow of an unavailable group is cached as a kernel direct decision. */
SEC("tc/check/udp_noalive_direct_forwards_in_kernel")
int testcheck_udp_noalive_direct_forwards_in_kernel(struct __sk_buff *skb)
{
	clear_routing_entry(&zero_key);
	return check_ipv4_udp_routing_state(skb, TCX_NEXT,
		IPV4(192,168,2,2), IPV4(9,9,9,9), 21002, 443, false, true,
		OUTBOUND_DIRECT);
}

SEC("tc/pktgen/tcp_unowned_packets_pass")
int testpktgen_tcp_unowned_packets_pass(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,3,1), IPV4(203,0,113,1), 22001, 443);
}

/* Packets that no proxy setup or socket owns pass with their own mark; saved
 * properties apply until the sender's RST or a new SYN replaces them. */
SEC("tc/setup/tcp_unowned_packets_pass")
int testsetup_tcp_unowned_packets_pass(struct __sk_buff *skb)
{
	struct tuples_key key;
	struct tcphdr tcp = { .ack = 1, .seq = bpf_htonl(17), .ack_seq = bpf_htonl(42), .doff = 5 };
	struct routing_result result = { .outbound = OUTBOUND_DIRECT, .mark = 0x55, .route_epoch = 4 };
	int ret = TCX_DROP;

	make_ipv4_udp_routing_key(&key, IPV4(192,168,3,1), IPV4(203,0,113,1), 22001, 443);
	key.l4proto = IPPROTO_TCP;
	__u64 *gate = tcp_handshake_gate(&key);

	if (!gate)
		return ret;
	/* Flows that predate the datapath or lost their entry keep running. */
	skb->mark = 0x42;
	if (tcp_handshake_gate(&key) ||
	    tcp_packet_action(skb, &key, &tcp, 4, 0) != TCP_PACKET_NATIVE || skb->mark != 0x42 ||
	    bpf_map_lookup_elem(&tcp_flow_map, &key))
		goto out;
	if (save_tcp_flow(&key, &result, 0, &tcp, 0, 0, 0, 0, 0) ||
	    tcp_packet_action(skb, &key, &tcp, 4, 0) != TCP_PACKET_NATIVE || skb->mark != 0x55)
		goto out;
	/* A changed device policy ends the flow through the listener. */
	if (tcp_packet_action(skb, &key, &tcp, 5, 0) != TCP_PACKET_PROXY)
		goto out;
	/* The sender's RST follows its flow, then later packets are unowned. */
	tcp.rst = 1;
	if (tcp_packet_action(skb, &key, &tcp, 4, 0) != TCP_PACKET_NATIVE || skb->mark != 0x55 ||
	    bpf_map_lookup_elem(&tcp_flow_map, &key))
		goto out;
	tcp.rst = 0;
	skb->mark = 0x42;
	if (tcp_packet_action(skb, &key, &tcp, 4, 0) != TCP_PACKET_NATIVE || skb->mark != 0x42)
		goto out;
	/* Only routed SYNs change properties: a SYN-ACK follows the tuple's flow. */
	tcp.syn = 1;
	if (save_tcp_flow(&key, &result, 0, &tcp, 0, 0, 0, 0, 0) ||
	    tcp_packet_action(skb, &key, &tcp, 4, 0) != TCP_PACKET_NATIVE || skb->mark != 0x55 ||
	    !bpf_map_lookup_elem(&tcp_flow_map, &key))
		goto out;
	ret = TCX_NEXT;
out:
	tcp_handshake_release(gate);
	return ret;
}

SEC("tc/check/tcp_unowned_packets_pass")
int testcheck_tcp_unowned_packets_pass(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/tcp_new_syn_replaces_flow")
int testpktgen_tcp_new_syn_replaces_flow(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,3,2), IPV4(203,0,113,2), 22002, 443);
}

/* A retransmission keeps its handshake's decision; a new SYN replaces it. A
 * proxy setup owns every packet of its tuple. */
SEC("tc/setup/tcp_new_syn_replaces_flow")
int testsetup_tcp_new_syn_replaces_flow(struct __sk_buff *skb)
{
	struct tuples_key key;
	struct tcphdr tcp = { .syn = 1, .seq = bpf_htonl(21), .doff = 5 };
	struct routing_result result = { .outbound = OUTBOUND_DIRECT, .mark = 0x55 };
	int ret = TCX_DROP;

	make_ipv4_udp_routing_key(&key, IPV4(192,168,3,2), IPV4(203,0,113,2), 22002, 443);
	key.l4proto = IPPROTO_TCP;
	__u64 *gate = tcp_handshake_gate(&key);

	if (!gate)
		return ret;
	if (save_tcp_flow(&key, &result, 0, &tcp, 0, 0, 0, 0, 0) ||
	    tcp_packet_action(skb, &key, &tcp, 0, 0) != TCP_PACKET_NATIVE || skb->mark != 0x55)
		goto out;
	tcp.seq = bpf_htonl(22);
	if (tcp_packet_action(skb, &key, &tcp, 0, 0) != TCP_PACKET_ROUTE ||
	    bpf_map_lookup_elem(&tcp_flow_map, &key))
		goto out;
	result.outbound = OUTBOUND_USER_DEFINED_MIN;
	if (publish_handoff(&key, &result, NULL, bpf_htonl(22)) ||
	    tcp_packet_action(skb, &key, &tcp, 0, 0) != TCP_PACKET_PROXY)
		goto out;
	tcp.syn = 0;
	tcp.ack = 1;
	if (tcp_packet_action(skb, &key, &tcp, 0, 0) != TCP_PACKET_PROXY)
		goto out;
	tcp.syn = 1;
	if (tcp_packet_action(skb, &key, &tcp, 0, 0) != TCP_PACKET_PROXY ||
	    bpf_map_lookup_elem(&tcp_flow_map, &key))
		goto out;
	ret = TCX_NEXT;
out:
	tcp_handshake_release(gate);
	return ret;
}

SEC("tc/check/tcp_new_syn_replaces_flow")
int testcheck_tcp_new_syn_replaces_flow(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/offline_fallback_lease")
int testpktgen_offline_fallback_lease(struct __sk_buff *skb)
{
	return set_ipv4_udp(skb, IPV4(192,168,3,3), IPV4(203,0,113,3), 22003, 443);
}

SEC("tc/setup/offline_fallback_lease")
int testsetup_offline_fallback_lease(struct __sk_buff *skb)
{
	const __u32 token = 9, invalid_token = 10, next_token = 11;
	const __u32 reserved = FALLBACK_TOKEN_RESERVED;
	struct outbound_connectivity_query query = {
		.outbound = OUTBOUND_USER_DEFINED_MIN, .l4proto = IPPROTO_UDP, .ipversion = 4,
	};
	struct outbound_connectivity connectivity = {
		.state = OUTBOUND_CONNECTIVITY_NOALIVE_DIRECT, .fallback = token,
	};
	struct routing_result result = { .outbound = OUTBOUND_USER_DEFINED_MIN, .mark = 0x35, .source_origin = SOURCE_LOCAL };
	struct udp_routing_cache_key key = { .sport = bpf_htons(22003) };
	__u32 fallback = 0;
	__u8 lease = FALLBACK_LEASE_LIVE, exited = DAEMON_ONLINE;
	int ret = TCX_DROP;

	if (bpf_map_update_elem(&fallback_lease_map, &reserved, &lease, BPF_ANY) ||
	    bpf_map_update_elem(&fallback_lease_map, &token, &lease, BPF_ANY))
		goto out;
	lease = 2;
	if (bpf_map_update_elem(&fallback_lease_map, &invalid_token, &lease, BPF_ANY))
		goto out;
#pragma unroll
	for (int state = DAEMON_ONLINE; state <= DAEMON_STARTING; state++) {
		exited = state;
		if (bpf_map_update_elem(&exited_map, &zero_key, &exited, BPF_ANY) ||
		    daemon_offline() != (state != DAEMON_ONLINE) || !fallback_live(0) ||
		    fallback_live(reserved) || fallback_live(invalid_token) || !fallback_live(token))
			goto out;
	}
	/* Network fallback is evaluated online, separately from unexpected exit. */
	if (bpf_map_update_elem(&outbound_connectivity_map, &query, &connectivity, BPF_ANY) ||
	    !degrade_unavailable(&result, bpf_htons(ETH_P_IP), IPPROTO_UDP, &fallback))
		goto out;
	exited = DAEMON_ONLINE;
	if (bpf_map_update_elem(&exited_map, &zero_key, &exited, BPF_ANY) ||
	    degrade_unavailable(&result, bpf_htons(ETH_P_IP), IPPROTO_UDP, &fallback) ||
	    result.outbound != OUTBOUND_DIRECT || result.mark != 0x35 || fallback != token)
		goto out;
	result.generation = routing_generation;
	if (save_udp_route(&key, &result, fallback) < 0 || read_udp_route(&key, &result, NULL) != 1)
		goto out;
	exited = DAEMON_OFFLINE;
	if (bpf_map_update_elem(&exited_map, &zero_key, &exited, BPF_ANY) ||
	    !fallback_live(token) || read_udp_route(&key, &result, NULL) != 1)
		goto out;
	/* A fresh runtime's private lease set cannot revive the old native grant. */
	if (bpf_map_delete_elem(&fallback_lease_map, &token) || fallback_live(token) ||
	    read_udp_route(&key, &result, NULL) != 0)
		goto out;
	lease = FALLBACK_LEASE_LIVE;
	if (bpf_map_update_elem(&fallback_lease_map, &next_token, &lease, BPF_ANY) ||
	    !fallback_live(next_token) || fallback_live(token))
		goto out;
	ret = TCX_NEXT;
out:
	exited = DAEMON_ONLINE;
	bpf_map_update_elem(&exited_map, &zero_key, &exited, BPF_ANY);
	return ret;
}

SEC("tc/check/offline_fallback_lease")
int testcheck_offline_fallback_lease(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/registered_daemon_socket")
int testpktgen_registered_daemon_socket(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,3,4), IPV4(203,0,113,4), 22004, 443);
}

SEC("tc/setup/registered_daemon_socket")
int testsetup_registered_daemon_socket(struct __sk_buff *skb)
{
	struct pid_pname owner = { .pid = PARAM.control_plane_pid + 1 };
	struct pid_pname *actual = NULL;
	__u32 registered = owner.pid;
	__u8 exited = 1;
	int ret = TCX_DROP;

	if (test_register_daemon(registered) ||
	    bpf_map_update_elem(&exited_map, &zero_key, &exited, BPF_ANY))
		goto out;
	/* Registration and a packet mark cannot grant a packet without socket ownership. */
	skb->mark = 0x100;
	if (pid_is_control_plane(skb, &actual))
		goto out;
	test_own_socket(skb, &owner);
	if (!pid_is_control_plane(skb, &actual) || !actual || actual->pid != registered)
		goto out;
	/* The old generation's PID and the same mark are insufficient. */
	owner.pid = PARAM.control_plane_pid;
	test_own_socket(skb, &owner);
	if (pid_is_control_plane(skb, &actual))
		goto out;
	owner.pid = registered;
	test_own_socket(skb, &owner);
	unregister_daemon(PARAM.control_plane_pid);
	if (!pid_is_control_plane(skb, &actual))
		goto out;
	unregister_daemon(registered);
	if (pid_is_control_plane(skb, &actual) || daemon_pid_registered(registered))
		goto out;
	/* A late exit cannot clear a newer daemon's registration. */
	if (test_register_daemon(registered + 1))
		goto out;
	unregister_daemon(registered);
	if (!daemon_pid_registered(registered + 1) || pid_is_control_plane(skb, &actual))
		goto out;
	ret = TCX_NEXT;
out:
	test_register_daemon(0);
	exited = 0;
	bpf_map_update_elem(&exited_map, &zero_key, &exited, BPF_ANY);
	return ret;
}

SEC("tc/check/registered_daemon_socket")
int testcheck_registered_daemon_socket(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/test_daemon_exit")
int test_daemon_exit(struct __sk_buff *skb)
{
	record_daemon_exit(PARAM.control_plane_pid);
	return TCX_NEXT;
}

SEC("tc/test_process_exit")
int test_process_exit(struct __sk_buff *skb)
{
	__u32 pid;

	if (bpf_skb_load_bytes(skb, 0, &pid, sizeof(pid)))
		return TCX_DROP;
	record_daemon_exit(pid);
	return TCX_NEXT;
}

SEC("tc/test_guard_udp_timers")
int test_guard_udp_timers(struct __sk_buff *skb)
{
	struct tuples_key key = { .l4proto = IPPROTO_UDP };
	struct udp_conn_state *state = new_udp_conn_state(&key, false);
	struct udp_routing_cache_key source = {};
	struct routing_result result = {
		.flow_flags = FLOW_EXPLICIT_DIRECT,
		.generation = routing_generation,
		.source_origin = SOURCE_LOCAL,
	};

	if (!state || save_udp_route(&source, &result, 0) < 0)
		return TCX_DROP;
	state->last_seen = udp_conn_now() - UDP_CONN_STATE_TIMEOUT_S - 1;
	if (bpf_timer_start(&state->timer, 100000000, 0))
		return TCX_DROP;
	struct udp_routing_cache_value *value = bpf_map_lookup_elem(&udp_routing_cache_map, &source);

	if (!value)
		return TCX_DROP;
	bpf_spin_lock(&value->lock);
	value->cached_until = 1;
	bpf_spin_unlock(&value->lock);
	return bpf_timer_start(&value->timer, 100000000, 0) ? TCX_DROP : TCX_NEXT;
}

SEC("tc/pktgen/inbound_syn_no_listener_probe")
int testpktgen_inbound_syn_no_listener_probe(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(203, 0, 113, 55), IPV4(198, 51, 100, 10), 44001, 2222);
}

SEC("tc/setup/inbound_syn_no_listener_probe")
int testsetup_inbound_syn_no_listener_probe(struct __sk_buff *skb)
{
	__u32 prev_flags = observe_flags;
	__u8 online = DAEMON_ONLINE;
	int ret = TCX_DROP;

	observe_flags = OBSERVE_FLOW_EVENTS;
	bpf_map_update_elem(&exited_map, &zero_key, &online, BPF_ANY);

	struct inbound_probe_key pkey = {
		.ifindex = skb->ifindex,
		.l4proto = IPPROTO_TCP,
		.reason = INBOUND_PROBE_NO_LOCAL_LISTENER,
	};
	bpf_map_delete_elem(&inbound_probe_stats, &pkey);

	if (tproxy_wan_ingress_l2(skb) != TCX_NEXT)
		goto out;

	struct tuples_key rev = {
		.l4proto = IPPROTO_TCP,
		.sport = bpf_htons(2222),
		.dport = bpf_htons(44001),
	};
	rev.sip.u6_addr32[2] = bpf_htonl(0x0000ffff);
	rev.sip.u6_addr32[3] = bpf_htonl(IPV4(198, 51, 100, 10));
	rev.dip.u6_addr32[2] = bpf_htonl(0x0000ffff);
	rev.dip.u6_addr32[3] = bpf_htonl(IPV4(203, 0, 113, 55));

	if (bpf_map_lookup_elem(&inbound_tcp_pending_map, &rev) ||
	    bpf_map_lookup_elem(&inbound_tcp_flow_map, &rev))
		goto out;

	struct inbound_probe_value *pval = bpf_map_lookup_elem(&inbound_probe_stats, &pkey);

	if (!pval || pval->packets != 1 || !pval->bytes)
		goto out;
	ret = TCX_NEXT;
out:
	bpf_map_delete_elem(&inbound_probe_stats, &pkey);
	observe_flags = prev_flags;
	return ret;
}

SEC("tc/check/inbound_syn_no_listener_probe")
int testcheck_inbound_syn_no_listener_probe(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/inbound_dnat_tcp_handshake")
int testpktgen_inbound_dnat_tcp_handshake(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192, 168, 1, 50), IPV4(203, 0, 113, 56), 8443, 44002);
}

static __noinline int make_inbound_test_tcp_packet(struct __sk_buff *skb, bool reply, __u8 flags,
						  __u32 seq, __u32 ack_seq)
{
	__u32 server = IPV4(192, 168, 1, 50);
	__u32 client = IPV4(203, 0, 113, 56);
	__u32 src = reply ? server : client;
	__u32 dst = reply ? client : server;
	__u16 sport = reply ? 8443 : 44002;
	__u16 dport = reply ? 44002 : 8443;
	__be32 seqs[] = { bpf_htonl(seq), bpf_htonl(ack_seq) };
	int ret = flags & 0x08 ?
		set_ipv4_tcp_fragment(skb, src, dst, sport, dport, 0) :
		set_ipv4_tcp(skb, src, dst, sport, dport);

	return ret ||
		bpf_skb_store_bytes(skb, ETH_HLEN + IP4_HLEN + 4, seqs, sizeof(seqs), 0) ||
		bpf_skb_store_bytes(skb, ETH_HLEN + IP4_HLEN + 13, &flags, 1, 0);
}

static __always_inline int inbound_test_tcp_packet(struct __sk_buff *skb, bool reply, __u8 flags,
						    __u32 seq, __u32 ack_seq)
{
	if (make_inbound_test_tcp_packet(skb, reply, flags, seq, ack_seq))
		return TCX_DROP;
	return reply ? lan_ingress_l2(skb) : lan_egress_l2(skb);
}

static __noinline int seed_inbound_tcp_pending(struct __sk_buff *skb, const struct tuples_key *reply_key,
					       __u32 wan_if, __u32 seq)
{
	struct inbound_tcp_pending pending = {
		.meta = {
			.seen_sec = udp_conn_now(),
			.wan_ifindex = wan_if,
			.lan_ifindex = skb->ifindex,
			.flags = FLOW_EVENT_FLAG_DNAT,
			.nat_dport = bpf_htons(443),
		},
		.syn_seq = seq,
		.syn_end_seq = seq + 1,
	};

	pending.meta.nat_daddr[10] = 0xff;
	pending.meta.nat_daddr[11] = 0xff;
	__be32 vip = bpf_htonl(IPV4(198, 51, 100, 10));

	__builtin_memcpy(pending.meta.nat_daddr + 12, &vip, sizeof(vip));
	return bpf_map_update_elem(&inbound_tcp_pending_map, reply_key, &pending, BPF_ANY);
}

SEC("tc/setup/inbound_dnat_tcp_handshake")
int testsetup_inbound_dnat_tcp_handshake(struct __sk_buff *skb)
{
	__u32 prev_flags = observe_flags;
	__u8 online = DAEMON_ONLINE;
	__u32 wan_if = 99;
	int ret = TCX_DROP;

	observe_flags = OBSERVE_FLOW_EVENTS;
	observe_flow_since_ns = 0;
	bpf_map_update_elem(&exited_map, &zero_key, &online, BPF_ANY);

	struct tuples_key reply_key = {
		.l4proto = IPPROTO_TCP,
		.sport = bpf_htons(8443),
		.dport = bpf_htons(44002),
	};

	reply_key.sip.u6_addr32[2] = bpf_htonl(0x0000ffff);
	reply_key.sip.u6_addr32[3] = bpf_htonl(IPV4(192, 168, 1, 50));
	reply_key.dip.u6_addr32[2] = bpf_htonl(0x0000ffff);
	reply_key.dip.u6_addr32[3] = bpf_htonl(IPV4(203, 0, 113, 56));

	if (seed_inbound_tcp_pending(skb, &reply_key, wan_if, 1000))
		goto out;

	/* SYN-ACK, its retransmission and an unrelated ACK leave the flow pending. */
	if (inbound_test_tcp_packet(skb, true, 0x12, 2000, 1001) != TCX_NEXT ||
	    inbound_test_tcp_packet(skb, true, 0x12, 2000, 1001) != TCX_NEXT ||
	    inbound_test_tcp_packet(skb, false, 0x10, 1001, 2000) != TCX_NEXT ||
	    bpf_map_lookup_elem(&inbound_tcp_flow_map, &reply_key))
		goto out;

	if (inbound_test_tcp_packet(skb, false, 0x10, 1001, 2001) != TCX_NEXT)
		goto out;
	struct inbound_tcp_flow_state *inb = bpf_map_lookup_elem(&inbound_tcp_flow_map, &reply_key);

	if (!inb || !inb->flow_id || inb->ingress_ifindex != wan_if ||
	    inb->egress_ifindex != skb->ifindex ||
	    inb->nat_dport != bpf_htons(443) ||
	    (inb->flags & (FLOW_EVENT_FLAG_INBOUND | FLOW_EVENT_FLAG_DNAT)) !=
	    (FLOW_EVENT_FLAG_INBOUND | FLOW_EVENT_FLAG_DNAT))
		goto out;
	__u64 first_id = inb->flow_id;

	/* Repeated ACKs keep the flow ID. Both FINs close the first flow. */
	if (inbound_test_tcp_packet(skb, false, 0x10, 1001, 2001) != TCX_NEXT ||
	    inbound_test_tcp_packet(skb, false, 0x11, 1001, 2001) != TCX_NEXT ||
	    inbound_test_tcp_packet(skb, true, 0x11, 2001, 1002) != TCX_NEXT)
		goto out;
	inb = bpf_map_lookup_elem(&inbound_tcp_flow_map, &reply_key);
	if (!inb || inb->flow_id != first_id || !(inb->start_ns & TCP_FLOW_CLOSE_EMITTED))
		goto out;

	if (seed_inbound_tcp_pending(skb, &reply_key, wan_if, 3000) ||
	    inbound_test_tcp_packet(skb, true, 0x12, 4000, 3001) != TCX_NEXT ||
	    inbound_test_tcp_packet(skb, false, 0x10, 3001, 4001) != TCX_NEXT)
		goto out;
	inb = bpf_map_lookup_elem(&inbound_tcp_flow_map, &reply_key);
	if (!inb || inb->flow_id == first_id || (inb->start_ns & TCP_FLOW_CLOSE_EMITTED))
		goto out;

	if (inbound_test_tcp_packet(skb, true, 0x18, 4001, 3001) != TCX_NEXT ||
	    inbound_test_tcp_packet(skb, false, 0x18, 3001, 4005) != TCX_NEXT)
		goto out;
	inb = bpf_map_lookup_elem(&inbound_tcp_flow_map, &reply_key);
	if (!inb || inb->upload_bytes != 4 || inb->download_bytes != 4)
		goto out;

	/* Inbound bytes belong only to the Observe session that admitted the flow. */
	observe_flow_since_ns = (inb->start_ns & TCP_FLOW_START_NS_MASK) + 1;
	if (inbound_test_tcp_packet(skb, true, 0x18, 4005, 3005) != TCX_NEXT ||
	    inbound_test_tcp_packet(skb, false, 0x18, 3005, 4009) != TCX_NEXT)
		goto out;
	struct direct_traffic *traffic = bpf_map_lookup_elem(&direct_traffic_map, &zero_key);

	inb = bpf_map_lookup_elem(&inbound_tcp_flow_map, &reply_key);
	if (!traffic || traffic->upload_bytes || traffic->download_bytes ||
	    !inb || inb->upload_bytes != 4 || inb->download_bytes != 4)
		goto out;

	if (inbound_test_tcp_packet(skb, true, 0x04, 4009, 0) != TCX_NEXT ||
	    bpf_map_lookup_elem(&inbound_tcp_flow_map, &reply_key))
		goto out;
	ret = TCX_NEXT;
out:
	bpf_map_delete_elem(&inbound_tcp_pending_map, &reply_key);
	bpf_map_delete_elem(&inbound_tcp_flow_map, &reply_key);
	observe_flags = prev_flags;
	return ret;
}

SEC("tc/check/inbound_dnat_tcp_handshake")
int testcheck_inbound_dnat_tcp_handshake(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/inbound_outbound_budget_isolation")
int testpktgen_inbound_outbound_budget_isolation(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192, 168, 1, 51), IPV4(198, 51, 100, 11), 50001, 443);
}

SEC("tc/setup/inbound_outbound_budget_isolation")
int testsetup_inbound_outbound_budget_isolation(struct __sk_buff *skb)
{
	__u32 prev_flags = observe_flags;
	__u32 prev_limit = observe_rate_limit;
	__u32 out_slot = FLOW_BUDGET_OUTBOUND;
	__u32 in_slot = FLOW_BUDGET_INBOUND;
	__u64 now = bpf_ktime_get_ns();
	__u64 sec = now / NSEC_PER_SEC;
	int ret = TCX_DROP;

	observe_flags = OBSERVE_FLOW_EVENTS;
	observe_rate_limit = 0;

	struct flow_event_window *out_win = bpf_map_lookup_elem(&flow_event_budget, &out_slot);
	struct flow_event_window *in_win = bpf_map_lookup_elem(&flow_event_budget, &in_slot);

	if (!out_win || !in_win)
		goto out;
	out_win->second = sec;
	out_win->attempts = 0;
	in_win->second = sec;
	in_win->attempts = 256;

	/* Exhausting inbound budget must never block outbound flow admission. */
	if (flow_event_admit_slot(now, FLOW_BUDGET_INBOUND))
		goto out;
	if (!flow_event_admit_slot(now, FLOW_BUDGET_OUTBOUND))
		goto out;
	ret = TCX_NEXT;
out:
	if (out_win)
		out_win->attempts = 0;
	if (in_win)
		in_win->attempts = 0;
	observe_flags = prev_flags;
	observe_rate_limit = prev_limit;
	return ret;
}

SEC("tc/check/inbound_outbound_budget_isolation")
int testcheck_inbound_outbound_budget_isolation(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}

SEC("tc/pktgen/wan_egress_fib_lookup")
int testpktgen_wan_egress_fib_lookup(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192, 168, 1, 52), IPV4(198, 51, 100, 12), 50002, 443);
}

SEC("tc/setup/wan_egress_fib_lookup")
int testsetup_wan_egress_fib_lookup(struct __sk_buff *skb)
{
	struct route_params params = {
		.ifindex = skb->ifindex,
		.l4proto_type = L4ProtoType_TCP,
		.ipversion_type = IpVersionType_4,
		.sport = bpf_htons(50002),
		.dport = bpf_htons(443),
	};
	params.saddr[3] = bpf_htonl(IPV4(192, 168, 1, 52));
	params.daddr[3] = bpf_htonl(IPV4(198, 51, 100, 12));

	__u32 unmark_if = lookup_wan_egress_ifindex(skb, &params, 0);
	__u32 mark_if = lookup_wan_egress_ifindex(skb, &params, 37);

	/* Both calls must verify cleanly and return a valid non-negative ifindex (0 if unrouted). */
	return (unmark_if <= 0x7fffffffU && mark_if <= 0x7fffffffU) ? TCX_NEXT : TCX_DROP;
}

SEC("tc/check/wan_egress_fib_lookup")
int testcheck_wan_egress_fib_lookup(struct __sk_buff *skb)
{
	return check_status_code(skb, TCX_NEXT);
}
