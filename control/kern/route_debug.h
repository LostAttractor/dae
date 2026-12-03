/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef DAE_ROUTE_DEBUG_H
#define DAE_ROUTE_DEBUG_H

enum route_debug_reason {
	ROUTE_DEBUG_POLICY,
	ROUTE_DEBUG_NO_CONNECTIVITY,
	ROUTE_DEBUG_SKIPPED_NO_CONNECTIVITY,
};

#define ROUTE_DEBUG_WAN 1
#define ROUTE_DEBUG_IPV6 2

struct route_debug_event {
	__u8 saddr[16];
	__u8 daddr[16];
	__be16 sport;
	__be16 dport;
	__u32 generation;
	__u32 profile;
	__u32 mark;
	__u32 ifindex;
	__u8 mac[6];
	__u8 l4proto_type;
	__u8 dscp;
	__u8 flags;
	__u8 outbound;
	__u8 original_outbound;
	__u8 reason;
};

_Static_assert(sizeof(struct route_debug_event) == 64, "route debug event ABI size");

struct route_debug_window {
	__u64 second;
	__u64 attempts;
	__u64 limited;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 * 1024);
} route_debug_events SEC(".maps");

struct kernel_event_loss_counter route_debug_losses SEC(".maps");

/* CPU-local budgets avoid contention between independent packet processors. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct route_debug_window);
	__uint(max_entries, 1);
} route_debug_budget SEC(".maps");

static __always_inline enum route_debug_reason route_debug_policy_reason(__s64 encoded)
{
	if (encoded & ROUTE_RESULT_SKIPPED_NOALIVE)
		return ROUTE_DEBUG_SKIPPED_NO_CONNECTIVITY;
	return ROUTE_DEBUG_POLICY;
}

static __noinline void record_route_debug(const struct route_params *params,
					  __u8 outbound, __u8 original, __u32 mark,
					  enum route_debug_reason reason)
{
	if (daemon_offline())
		return;
	struct route_debug_window *window = bpf_map_lookup_elem(&route_debug_budget, &zero_key);

	if (!window)
		return;
	__u64 second = bpf_ktime_get_ns() / NSEC_PER_SEC;

	if (window->second != second) {
		window->second = second;
		window->attempts = 0;
	}
	if (window->attempts >= 16) {
		window->limited++;
		return;
	}
	window->attempts++;
	struct route_debug_event *event = reserve_kernel_event(&route_debug_events, sizeof(*event),
							      &route_debug_losses);

	if (!event)
		return;
	__builtin_memcpy(event->saddr, params->saddr, sizeof(event->saddr));
	__builtin_memcpy(event->daddr, params->daddr, sizeof(event->daddr));
	event->sport = params->sport;
	event->dport = params->dport;
	event->generation = routing_generation;
	event->profile = params->profile_id;
	event->mark = mark;
	event->ifindex = params->ifindex;
	__builtin_memcpy(event->mac, params->mac, sizeof(event->mac));
	event->l4proto_type = params->l4proto_type;
	event->dscp = params->dscp;
	event->flags = (params->wan_egress ? ROUTE_DEBUG_WAN : 0) |
		       (params->ipversion_type == IpVersionType_6 ? ROUTE_DEBUG_IPV6 : 0);
	event->outbound = outbound;
	event->original_outbound = original;
	event->reason = reason;
	bpf_ringbuf_submit(event, 0);
}

#endif /* DAE_ROUTE_DEBUG_H */
