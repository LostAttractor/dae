/* SPDX-License-Identifier: AGPL-3.0-only */

#ifndef DAE_BRIDGE_H
#define DAE_BRIDGE_H

#include "bridge_rx.h"

const volatile __u8 bridge_rx_enabled = 1;

/* These optional types are absent from some of our minimal vmlinux headers.
 * Use CO-RE flavors, including the enum value, rather than kernel offsets.
 */
enum skb_ext_id___dae_bridge {
	SKB_EXT_BRIDGE_NF___dae_bridge,
};

struct skb_ext___dae_bridge {
	__u8 offset[1];
} __attribute__((preserve_access_index));

struct sk_buff___dae_bridge {
	__u8 active_extensions;
	struct skb_ext___dae_bridge *extensions;
} __attribute__((preserve_access_index));

struct nf_bridge_info___dae_bridge {
	int physinif;
};

/* br_netfilter saves the bridge member before skb_iif becomes the bridge. */
static __always_inline __u32 skb_nf_physinif(struct __sk_buff *ctx)
{
	struct sk_buff___dae_bridge *skb;
	struct skb_ext___dae_bridge *ext;
	struct nf_bridge_info___dae_bridge *bridge;
	__u8 offset;
	int physinif = 0;

	if (!bpf_core_enum_value_exists(enum skb_ext_id___dae_bridge,
					SKB_EXT_BRIDGE_NF___dae_bridge) ||
	    !bpf_core_field_exists(struct sk_buff___dae_bridge, active_extensions) ||
	    !bpf_core_field_exists(struct sk_buff___dae_bridge, extensions) ||
	    !bpf_core_field_exists(struct skb_ext___dae_bridge, offset) ||
	    !bpf_core_field_exists(struct nf_bridge_info___dae_bridge, physinif))
		return 0;
	__u32 id = bpf_core_enum_value(enum skb_ext_id___dae_bridge,
				      SKB_EXT_BRIDGE_NF___dae_bridge);

	if (id >= 8)
		return 0;
	skb = bpf_cast_to_kern_ctx(ctx);
	/* Typed pointers allow verifier-checked CO-RE loads without probe helpers. */
	if (!(skb->active_extensions & (1U << id)))
		return 0;
	ext = skb->extensions;
	if (!ext)
		return 0;
	offset = ext->offset[id];
	if (!offset)
		return 0;
	/* skb_ext offsets are in eight-byte units. The variable-offset payload
	 * needs a probe read: unlike the typed fields above, it is not a BTF pointer.
	 */
	bridge = (void *)ext + ((__u32)offset << 3);
	if (bpf_core_read(&physinif, sizeof(physinif), &bridge->physinif))
		return 0;
	return physinif > 0 ? physinif : 0;
}

static __noinline __u32 skb_bridge_physinif(struct __sk_buff *ctx)
{
	__u32 member = skb_nf_physinif(ctx);
	struct sk_buff *skb;
	struct net_device *dev;
	struct bridge_rx_sample *sample;
	const __u32 key = 0;

	if (member || !bridge_rx_enabled)
		return member;
	skb = bpf_cast_to_kern_ctx(ctx);
	dev = __builtin_preserve_access_index(skb->dev);
	if (!dev || !(BPF_CORE_READ_BITFIELD(dev, priv_flags) & IFF_EBRIDGE))
		return 0;
	sample = bpf_map_lookup_elem(&bridge_rx_map, &key);
	if (!sample || sample->dev != (__u64)dev ||
	    sample->pid_tgid != bpf_get_current_pid_tgid())
		return 0;
	member = sample->member;
	/* Check the published skb last in case a nested receive invalidated it. */
	barrier();
	return sample->skb == (__u64)skb ? member : 0;
}

#endif /* DAE_BRIDGE_H */
