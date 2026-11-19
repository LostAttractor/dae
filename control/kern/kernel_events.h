/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef DAE_KERNEL_EVENTS_H
#define DAE_KERNEL_EVENTS_H

struct kernel_event_loss_counter {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 1);
};

static __always_inline void *reserve_kernel_event(void *ring, __u64 size,
						  void *loss_counter)
{
	void *event = bpf_ringbuf_reserve(ring, size, 0);

	if (!event) {
		__u64 *losses = bpf_map_lookup_elem(loss_counter, &zero_key);

		if (losses)
			__sync_fetch_and_add(losses, 1);
	}
	return event;
}

#endif /* DAE_KERNEL_EVENTS_H */
