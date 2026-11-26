// SPDX-License-Identifier: AGPL-3.0-only

//go:build ignore

#include "vmlinux_include.h"
#include "headers/bpf_helpers.h"
#include "headers/bpf_core_read.h"
#include "headers/bpf_tracing.h"
#include "bridge_rx.h"

static const __u32 zero;

SEC("tp_btf/netif_receive_skb")
int BPF_PROG(bridge_rx, struct sk_buff *skb)
{
	struct bridge_rx_sample *s = bpf_map_lookup_elem(&bridge_rx_map, &zero);
	struct net_device *brdev = NULL;
	struct net_device *dev = skb->dev;
	int member;

	if (!s)
		return 0;
	s->skb = 0;
	if (!dev || !(BPF_CORE_READ_BITFIELD(dev, priv_flags) & IFF_EBRIDGE))
		return 0;
	member = skb->skb_iif;
	if (member <= 0 || member == dev->ifindex)
		return 0;

	/* br_pass_frame_up changes dev to the bridge recorded at the start of
	 * br_input_skb_cb. The receive core has yet to overwrite skb_iif.
	 */
	if (bpf_probe_read_kernel(&brdev, sizeof(brdev), skb->cb) || brdev != dev)
		return 0;
	s->dev = (__u64)dev;
	s->member = member;
	s->pid_tgid = bpf_get_current_pid_tgid();
	barrier();
	s->skb = (__u64)skb;
	return 0;
}

/* Generic XDP can replace the entire skb before TC. While copying, identify
 * the exact pointer-to-skb argument. Both addresses are pointer-aligned, so
 * setting its low bit keeps it distinct from any packet address.
 */
SEC("fentry/skb_cow_data_for_xdp")
int bridge_cow_in(__u64 *ctx)
{
	struct bridge_rx_sample *s = bpf_map_lookup_elem(&bridge_rx_map, &zero);
	struct sk_buff *skb;
	__u64 pskb;

	if (!s || !s->skb || s->pid_tgid != bpf_get_current_pid_tgid())
		return 0;
	if (!bpf_get_func_arg(ctx, 1, &pskb) &&
	    !bpf_probe_read_kernel(&skb, sizeof(skb), (void *)pskb) && skb)
		__sync_val_compare_and_swap(&s->skb, (__u64)skb, pskb | 1);
	return 0;
}

SEC("fexit/skb_cow_data_for_xdp")
int bridge_cow_out(__u64 *ctx)
{
	struct bridge_rx_sample *s = bpf_map_lookup_elem(&bridge_rx_map, &zero);
	struct sk_buff *skb = NULL;
	__u64 pskb;

	if (!s || !(s->skb & 1) || s->pid_tgid != bpf_get_current_pid_tgid())
		return 0;
	if (!bpf_get_func_arg(ctx, 1, &pskb)) {
		/* A failed copy leaves the original skb in the same slot. */
		bpf_probe_read_kernel(&skb, sizeof(skb), (void *)pskb);
		__sync_val_compare_and_swap(&s->skb, pskb | 1, (__u64)skb);
	}
	return 0;
}

static __always_inline int end_bridge_rx(void)
{
	struct bridge_rx_sample *s = bpf_map_lookup_elem(&bridge_rx_map, &zero);

	/* A nested receive can finish and free its skb before the outer TCX
	 * runs. Discard the slot when its receive invocation returns.
	 */
	if (s)
		s->skb = 0;
	return 0;
}

/* The core itself can be a compiler-generated .constprop symbol. Its two
 * callers bound nested single and batch receives; every skb in a batch
 * starts a new sample in netif_receive_skb.
 */
SEC("fexit/__netif_receive_skb_one_core")
int BPF_PROG(bridge_rx_exit)
{
	return end_bridge_rx();
}

SEC("fexit/__netif_receive_skb_list_core")
int BPF_PROG(bridge_list_exit)
{
	return end_bridge_rx();
}

char LICENSE[] SEC("license") = "GPL";
