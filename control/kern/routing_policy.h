/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef DAE_ROUTING_POLICY_H
#define DAE_ROUTING_POLICY_H

#include "routing_abi.h"

/* Pointer-free input and state preserve global verifier boundaries. */
struct route_params {
	__be32 saddr[4];
	__be32 daddr[4];
	__be32 pname[4];
	__u32 ifindex;
	__u32 profile_id;
	__u32 physinif;
	__u32 egress_ifindex;
	__u32 pid;
	__be16 sport;
	__be16 dport;
	__u8 mac[6];
	__u8 l4proto_type;
	__u8 ipversion_type;
	__u8 dscp;
	bool isdns;
	bool has_pname;
	bool wan_egress;
	bool is_quic;
};

struct route_state {
	__s64 result;
	__u32 position;
	/* Nested forward blocks share one ambiguity boundary. */
	__u32 uncertain_until;
	__u16 matched_rule;
	__u16 rule_start;
	__u8 clause_result;
	__u8 must;
	__u8 capture_flags;
	bool rule_uncertain;
	bool flow_bump;
	bool skipped_noalive;
	bool offline;
	__u8 http_client_admission;
};

struct domain_routing {
	__u32 bump[MAX_MATCH_SET_LEN / 32];
	__u32 routing[MAX_MATCH_SET_LEN / 32];
};

/* Both bitmaps are published atomically in one value. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __be32[4]);
	__type(value, struct domain_routing);
	__uint(max_entries, MAX_DOMAIN_ROUTING_NUM);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} domain_routing_map SEC(".maps");

int route_rules(struct route_params *params, struct route_state *state);
__u32 route_select_profile(struct route_params *params);
int route_api_ingress(const struct route_params *params, __u32 index);
int route_http_client(const struct route_params *params, struct route_state *state);
int route_http_inspect_gate(const struct route_params *params);
int route_match_lpm(const struct route_params *params, __u32 type, __u32 index);
enum route_step_result route_apply(struct route_state *state,
				   const struct route_params *params,
				   __u32 action_word, __u32 mark, __u32 rule_id);

#endif /* DAE_ROUTING_POLICY_H */
