/* SPDX-License-Identifier: AGPL-3.0-only */

#ifndef DAE_BRIDGE_RX_H
#define DAE_BRIDGE_RX_H

struct bridge_rx_sample {
	__u64 skb;
	__u64 dev;
	__u64 pid_tgid;
	__u32 member;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	/* Kernel addresses are only compared inside BPF. */
	__uint(map_flags, BPF_F_WRONLY);
	__type(key, __u32);
	__type(value, struct bridge_rx_sample);
} bridge_rx_map SEC(".maps");

#endif /* DAE_BRIDGE_RX_H */
