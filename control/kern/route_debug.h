/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef DAE_ROUTE_DEBUG_H
#define DAE_ROUTE_DEBUG_H

enum route_debug_reason {
	ROUTE_DEBUG_POLICY,
	ROUTE_DEBUG_NO_CONNECTIVITY,
	ROUTE_DEBUG_SKIPPED_NO_CONNECTIVITY,
};

enum {
	TCP_FLOW_FIN_TX        = 1ULL << 61,
	TCP_FLOW_FIN_RX        = 1ULL << 62,
	TCP_FLOW_CLOSE_EMITTED = 1ULL << 63,
	TCP_FLOW_START_NS_MASK = (1ULL << 61) - 1,
	/* Bit 63 distinguishes kernel-assigned flow IDs from userspace IDs. */
	KERNEL_FLOW_ID_BIT     = 1ULL << 63,
};

enum {
	TCP_CLOSE_FLAG_RST = 1U << 0,
	TCP_CLOSE_FLAG_FIN = 1U << 1,
	TCP_CLOSE_FLAG_TX  = 1U << 2,
};

static __always_inline __u64 atomic_or_u64(__u64 *ptr, __u64 mask)
{
	return __sync_fetch_and_or(ptr, mask);
}

/* Pinned tuples outlive browser sessions and program replacements. A new
 * session must never resume accounting for a cookie admitted before it. */
static __always_inline bool flow_accounting_active(__u64 id, __u64 start_ns)
{
	return id && (observe_flags & (OBSERVE_FLOW_EVENTS | OBSERVE_DRAIN_FLOWS)) &&
	       (start_ns & TCP_FLOW_START_NS_MASK) >= observe_flow_since_ns;
}

struct kernel_flow_event {
	__u64 flow_id;
	__u64 timestamp_ns;
	__u64 upload_bytes;
	__u64 download_bytes;
	__u32 duration_ms;
	__u32 generation;
	__u32 profile;
	__u32 mark;
	__u32 ifindex;
	__u32 physinif;
	__u32 egress_ifindex;
	__u32 pid;
	__u8 saddr[16];
	__u8 daddr[16];
	__u8 nat_daddr[16];
	__be16 sport;
	__be16 dport;
	__be16 nat_dport;
	__u16 rule_id;
	__u8 mac[6];
	__u8 pname[TASK_COMM_LEN];
	__u8 event_type;
	__u8 l4proto_type;
	__u8 dscp;
	__u8 flags;
	__u8 outbound;
	__u8 original_outbound;
	__u8 reason;
	__u8 close_reason;
	__u8 reserved[10];
};

_Static_assert(sizeof(struct kernel_flow_event) == 160, "kernel flow event ABI size");

/* Retain the ringbuf record layout in BTF for bpf2go. */
struct kernel_flow_event kernel_flow_event_layout SEC(".discard");

struct kernel_sni_event {
	__u64 cookie;
	__u32 generation;
	__u16 name_len;
	__u8 event_type;
	__u8 telemetry;
	__u8 hostname[256];
};

_Static_assert(sizeof(struct kernel_sni_event) == 272 &&
	       __builtin_offsetof(struct kernel_sni_event, hostname) == 16, "SNI event ABI");
struct kernel_sni_event kernel_sni_event_layout SEC(".discard");

enum flow_budget_slot {
	FLOW_BUDGET_OUTBOUND = 0,
	FLOW_BUDGET_INBOUND = 1,
};

struct flow_event_window {
	__u64 second;
	__u64 attempts;
	__u64 limited;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 512 * 1024);
} flow_events SEC(".maps");

struct kernel_event_loss_counter flow_event_losses SEC(".maps");

/* CPU-local budgets avoid contention and isolate inbound storms from outbound flows. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct flow_event_window);
	__uint(max_entries, 2);
} flow_event_budget SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct cookie_sequence);
	__uint(max_entries, 1);
} flow_id_seq SEC(".maps");

static __noinline __u64 next_flow_id(void)
{
	__u64 next = next_cookie(&flow_id_seq, (1ULL << 55) - 1);

	return next ? KERNEL_FLOW_ID_BIT | ((__u64)(routing_generation & 0xFFU) << 55) | next : 0;
}

static __always_inline enum route_debug_reason route_debug_policy_reason(__s64 encoded)
{
	if (encoded & ROUTE_RESULT_SKIPPED_NOALIVE)
		return ROUTE_DEBUG_SKIPPED_NO_CONNECTIVITY;
	return ROUTE_DEBUG_POLICY;
}

static __always_inline __u32 pack_flow_event_meta(__u8 outbound, __u8 original,
						  enum route_debug_reason reason,
						  __u8 event_type)
{
	return (__u32)outbound |
	       ((__u32)original << 8) |
	       ((__u32)reason << 16) |
	       ((__u32)event_type << 24);
}

static __always_inline bool flow_event_admit_slot(__u64 now_ns, __u32 slot)
{
	struct flow_event_window *window = bpf_map_lookup_elem(&flow_event_budget, &slot);

	if (!window)
		return false;
	__u64 second = now_ns / NSEC_PER_SEC;

	if (window->second != second) {
		window->second = second;
		window->attempts = 0;
	}
	__u32 limit = observe_rate_limit;

	if (slot == FLOW_BUDGET_INBOUND) {
		if (!limit || limit > 256)
			limit = 256;
	} else if (!limit) {
		limit = (observe_flags & (OBSERVE_FLOW_EVENTS | OBSERVE_DRAIN_FLOWS)) ? 2048 : 16;
	}
	if (window->attempts >= limit) {
		window->limited++;
		return false;
	}
	window->attempts++;
	return true;
}

static __always_inline struct kernel_flow_event *reserve_flow_open(__u64 now)
{
	if (daemon_offline())
		return NULL;
	struct kernel_flow_event *event = reserve_kernel_event(&flow_events, sizeof(*event),
							       &flow_event_losses);

	if (event) {
		__builtin_memset(event, 0, sizeof(*event));
		event->timestamp_ns = now;
	}
	return event;
}

static __always_inline struct kernel_flow_event *reserve_route_event(__u64 now)
{
	return flow_event_admit_slot(now, FLOW_BUDGET_OUTBOUND) ? reserve_flow_open(now) : NULL;
}

static __noinline void submit_route_event(struct kernel_flow_event *event,
					  const struct route_params *params, __u32 mark,
					  __u32 meta_word, __u16 rule_id)
{
	__u8 outbound = meta_word;
	__u8 original = meta_word >> 8;
	__u8 reason = meta_word >> 16;
	__u8 event_type = meta_word >> 24;

	event->generation = routing_generation;
	event->profile = params->profile_id;
	event->mark = mark;
	/* Keep ifindex unambiguously ingress and egress_ifindex unambiguously egress. */
	if (params->wan_egress) {
		event->ifindex = 0;
		event->egress_ifindex = params->ifindex;
	} else {
		event->ifindex = params->ifindex;
		event->egress_ifindex = params->egress_ifindex;
	}
	event->physinif = params->physinif;
	event->pid = params->pid;
	__builtin_memcpy(event->saddr, params->saddr, sizeof(event->saddr));
	__builtin_memcpy(event->daddr, params->daddr, sizeof(event->daddr));
	event->sport = params->sport;
	event->dport = params->dport;
	event->rule_id = rule_id;
	__builtin_memcpy(event->mac, params->mac, sizeof(event->mac));
	__builtin_memcpy(event->pname, params->pname, sizeof(event->pname));
	event->event_type = event_type;
	event->l4proto_type = params->l4proto_type;
	event->dscp = params->dscp;
	event->flags = (params->wan_egress ? FLOW_EVENT_FLAG_WAN : 0) |
		       (params->ipversion_type == IpVersionType_6 ? FLOW_EVENT_FLAG_IPV6 : 0) |
		       (reason != ROUTE_DEBUG_POLICY ? FLOW_EVENT_FLAG_FALLBACK : 0);
	event->outbound = outbound;
	event->original_outbound = original;
	event->reason = reason;
	event->close_reason = FLOW_CLOSE_NONE;
	bpf_ringbuf_submit(event, 0);
}

static __always_inline void
record_route_decision(const struct route_params *params, __u8 original,
		      enum route_debug_reason reason, __u8 type, __u16 rule_id)
{
	struct kernel_flow_event *event = reserve_route_event(bpf_ktime_get_ns());

	if (event) {
		__u8 outbound = type == FLOW_EVENT_BLOCK ? OUTBOUND_BLOCK : OUTBOUND_DIRECT;

		if (type == FLOW_EVENT_BLOCK && (observe_flags & OBSERVE_FLOW_EVENTS))
			event->flow_id = next_flow_id();
		submit_route_event(event, params, 0, pack_flow_event_meta(outbound, original,
									  reason, type), rule_id);
	}
}

static __always_inline struct kernel_flow_event *
reserve_flow_close_event_slot(const struct tuples_key *key, bool swap_tuple,
			      __u32 slot, __u64 *now_out)
{
	if (daemon_offline())
		return NULL;
	__u64 now = bpf_ktime_get_ns();

	if (!flow_event_admit_slot(now, slot))
		return NULL;
	struct kernel_flow_event *event = reserve_kernel_event(&flow_events, sizeof(*event),
							       &flow_event_losses);

	if (!event)
		return NULL;
	*now_out = now;
	__builtin_memset(event, 0, sizeof(*event));
	event->timestamp_ns = now;
	event->generation = routing_generation;
	if (swap_tuple) {
		__builtin_memcpy(event->saddr, key->dip.u6_addr8, sizeof(event->saddr));
		__builtin_memcpy(event->daddr, key->sip.u6_addr8, sizeof(event->daddr));
		event->sport = key->dport;
		event->dport = key->sport;
	} else {
		__builtin_memcpy(event->saddr, key->sip.u6_addr8, sizeof(event->saddr));
		__builtin_memcpy(event->daddr, key->dip.u6_addr8, sizeof(event->daddr));
		event->sport = key->sport;
		event->dport = key->dport;
	}
	event->event_type = FLOW_EVENT_CLOSE;
	event->outbound = OUTBOUND_DIRECT;
	event->original_outbound = OUTBOUND_DIRECT;
	event->reason = ROUTE_DEBUG_POLICY;
	return event;
}

static __always_inline struct kernel_flow_event *
reserve_flow_close_event(const struct tuples_key *key, __u64 *now_out)
{
	return reserve_flow_close_event_slot(key, false, FLOW_BUDGET_OUTBOUND, now_out);
}

static __always_inline __u32 flow_close_duration_ms(__u64 start_ns, __u64 now)
{
	__u64 elapsed_ms = (start_ns && now > start_ns) ? (now - start_ns) / 1000000ULL : 0;

	return elapsed_ms > 0xffffffffULL ? 0xffffffffU : (__u32)elapsed_ms;
}

static __noinline void record_tcp_flow_close(const struct tuples_key *key,
					     const struct tcp_flow_state *flow,
					     __u8 close_reason)
{
	__u64 now = 0;
	struct kernel_flow_event *event = reserve_flow_close_event(key, &now);

	if (!event)
		return;
	event->flow_id = flow->flow_id;
	event->upload_bytes = flow->upload_bytes;
	event->download_bytes = flow->download_bytes;
	event->duration_ms = flow_close_duration_ms(flow->start_ns & TCP_FLOW_START_NS_MASK, now);
	event->mark = flow->mark;
	event->rule_id = flow->rule_id;
	event->l4proto_type = L4ProtoType_TCP;
	event->flags = flow->flags;
	event->close_reason = close_reason;
	bpf_ringbuf_submit(event, 0);
}

static __noinline void maybe_emit_tcp_close(const struct tuples_key *key,
					    struct tcp_flow_state *flow,
					    __u32 flags)
{
	if (!flow_accounting_active(flow->flow_id, flow->start_ns))
		return;
	if (flags & (TCP_CLOSE_FLAG_RST | TCP_CLOSE_FLAG_TX))
		discard_direct_sni(flow);
	if (flags & TCP_CLOSE_FLAG_RST) {
		__u64 prev = atomic_or_u64(&flow->start_ns, TCP_FLOW_CLOSE_EMITTED);

		if (!(prev & TCP_FLOW_CLOSE_EMITTED))
			record_tcp_flow_close(key, flow, FLOW_CLOSE_RST);
		return;
	}
	if (!(flags & TCP_CLOSE_FLAG_FIN))
		return;
	bool tx = flags & TCP_CLOSE_FLAG_TX;
	__u64 self_bit = tx ? TCP_FLOW_FIN_TX : TCP_FLOW_FIN_RX;
	__u64 peer_bit = tx ? TCP_FLOW_FIN_RX : TCP_FLOW_FIN_TX;
	__u64 prev = atomic_or_u64(&flow->start_ns, self_bit);

	if ((prev & peer_bit) && !(prev & TCP_FLOW_CLOSE_EMITTED)) {
		__u64 emitted = atomic_or_u64(&flow->start_ns, TCP_FLOW_CLOSE_EMITTED);

		if (!(emitted & TCP_FLOW_CLOSE_EMITTED))
			record_tcp_flow_close(key, flow, FLOW_CLOSE_FIN);
	}
}

static __noinline void record_inbound_tcp_flow_close(const struct tuples_key *reply_key,
						     const struct inbound_tcp_flow_state *flow,
						     __u8 close_reason)
{
	__u64 now = 0;
	struct kernel_flow_event *event = reserve_flow_close_event_slot(reply_key, true,
									FLOW_BUDGET_INBOUND, &now);

	if (!event)
		return;
	event->flow_id = flow->flow_id;
	event->upload_bytes = flow->upload_bytes;
	event->download_bytes = flow->download_bytes;
	event->duration_ms = flow_close_duration_ms(flow->start_ns & TCP_FLOW_START_NS_MASK, now);
	event->ifindex = flow->ingress_ifindex;
	event->egress_ifindex = flow->egress_ifindex;
	__builtin_memcpy(event->nat_daddr, flow->nat_daddr, sizeof(event->nat_daddr));
	event->nat_dport = flow->nat_dport;
	event->rule_id = ROUTE_RULE_NONE;
	event->l4proto_type = L4ProtoType_TCP;
	event->flags = flow->flags;
	event->close_reason = close_reason;
	bpf_ringbuf_submit(event, 0);
}

static __noinline void maybe_emit_inbound_tcp_close(const struct tuples_key *reply_key,
						    struct inbound_tcp_flow_state *flow,
						    __u32 flags)
{
	bool publish = flow_accounting_active(flow->flow_id, flow->start_ns);

	if (flags & TCP_CLOSE_FLAG_RST) {
		__u64 prev = atomic_or_u64(&flow->start_ns, TCP_FLOW_CLOSE_EMITTED);

		if (publish && !(prev & TCP_FLOW_CLOSE_EMITTED))
			record_inbound_tcp_flow_close(reply_key, flow, FLOW_CLOSE_RST);
		return;
	}
	if (!(flags & TCP_CLOSE_FLAG_FIN))
		return;
	bool tx = flags & TCP_CLOSE_FLAG_TX;
	__u64 self_bit = tx ? TCP_FLOW_FIN_TX : TCP_FLOW_FIN_RX;
	__u64 peer_bit = tx ? TCP_FLOW_FIN_RX : TCP_FLOW_FIN_TX;
	__u64 prev = atomic_or_u64(&flow->start_ns, self_bit);

	if ((prev & peer_bit) && !(prev & TCP_FLOW_CLOSE_EMITTED)) {
		__u64 emitted = atomic_or_u64(&flow->start_ns, TCP_FLOW_CLOSE_EMITTED);

		if (publish && !(emitted & TCP_FLOW_CLOSE_EMITTED))
			record_inbound_tcp_flow_close(reply_key, flow, FLOW_CLOSE_FIN);
	}
}

static __always_inline void account_udp_payload(struct udp_conn_state *state, __u8 origin,
						__u32 bytes, bool download)
{
	if (!bytes || !(observe_flags & (OBSERVE_FLOW_EVENTS | OBSERVE_DRAIN_FLOWS)))
		return;
	bpf_spin_lock(&state->lock);
	if (state->traffic_origin == origin &&
	    flow_accounting_active(state->flow_id, state->start_ns)) {
		if (download)
			state->download_bytes += bytes;
		else
			state->upload_bytes += bytes;
	}
	bpf_spin_unlock(&state->lock);
}

static __noinline void close_udp_flow(const struct tuples_key *key, struct udp_conn_state *state)
{
	bpf_spin_lock(&state->lock);
	__u64 id = state->flow_id;
	__u64 start = state->start_ns;
	__u64 upload = state->upload_bytes;
	__u64 download = state->download_bytes;
	__u32 mark = state->mark;
	__u16 rule = state->rule_id;
	__u8 flags = state->flags;

	state->traffic_origin = SOURCE_UNKNOWN;
	state->flow_id = 0;
	bpf_spin_unlock(&state->lock);
	if (!flow_accounting_active(id, start))
		return;
	bool inbound = !!(flags & FLOW_EVENT_FLAG_INBOUND);
	__u64 now = 0;
	struct kernel_flow_event *event = reserve_flow_close_event_slot(
		key, inbound, inbound ? FLOW_BUDGET_INBOUND : FLOW_BUDGET_OUTBOUND, &now);

	if (!event)
		return;
	event->flow_id = id;
	event->upload_bytes = upload;
	event->download_bytes = download;
	event->duration_ms = flow_close_duration_ms(start, now);
	event->mark = mark;
	event->rule_id = rule;
	event->l4proto_type = L4ProtoType_UDP;
	event->flags = flags;
	event->close_reason = FLOW_CLOSE_UDP_TIMEOUT;
	bpf_ringbuf_submit(event, 0);
}

#endif /* DAE_ROUTE_DEBUG_H */
