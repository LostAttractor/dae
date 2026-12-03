/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef DAE_DIRECT_SNI_H
#define DAE_DIRECT_SNI_H

#define SNI_HELLO_MAX 4096
#define SNI_MAX_SEGMENTS 4
#define SNI_EXTENSIONS_MAX 64
#define SNI_NAME_MAX 253

/* Only successfully published OPENs can arm a sampler. The unpinned table
 * detaches previous program generations from their pinned flow records.
 * Verify the tuple too, because the cookie contains only eight generation bits. */
struct sni_admission {
	struct tuples_key tuple;
	__u64 busy;
	__u64 opened_ns;
	__u32 generation;
	__be32 syn_seq;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct sni_admission);
} sni_admissions SEC(".maps");

struct sni_prefix {
	__u32 used;
	__u32 segments;
	/* Variable-length skb loads have independent offset and size bounds in
	 * the verifier. Only the first SNI_HELLO_MAX bytes can be populated. */
	union {
		__u8 data[SNI_HELLO_MAX * 2];
		struct {
			__u8 hello[SNI_HELLO_MAX];
			__u8 name[256];
		};
	};
};

/* Allocate an LRU entry only for a recognizable, split ClientHello. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 128);
	__type(key, __u64);
	__type(value, struct sni_prefix);
} sni_partials SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct sni_prefix);
} sni_scratch SEC(".maps");

static const struct sni_prefix empty_sni_prefix;

static __always_inline void discard_direct_sni(struct tcp_flow_state *flow)
{
	if (!flow->sni_pending)
		return;
	__u64 cookie = flow->flow_id;

	flow->sni_pending = 0;
	bpf_map_delete_elem(&sni_partials, &cookie);
	bpf_map_delete_elem(&sni_admissions, &cookie);
}

static __noinline void arm_direct_sni(struct tuples_key *key, __be32 syn_seq, __u64 cookie)
{
	struct tcp_flow_state *flow = bpf_map_lookup_elem(&tcp_flow_map, key);

	if (!flow || flow->syn_seq != syn_seq || flow->flow_id != cookie)
		return;
	struct sni_admission sample = {
		.tuple = *key,
		.opened_ns = bpf_ktime_get_ns(),
		.generation = routing_generation,
		.syn_seq = syn_seq,
	};

	if (bpf_map_update_elem(&sni_admissions, &cookie, &sample, BPF_ANY))
		return;
	flow->sni_pending = 1;
}

static __always_inline __u32 sni_u16(const __u8 *p)
{
	return ((__u32)p[0] << 8) | p[1];
}

/* Parse only the declared ClientHello. Both TLS and handshake lengths must
 * agree; bytes of a later handshake, record or application are never copied. */
static __noinline int append_sni_segment(struct __sk_buff *skb, struct sni_prefix *prefix,
					 __u32 offset, __u32 bytes)
{
	__u64 used = prefix->used;

	if (used >= SNI_HELLO_MAX || ++prefix->segments > SNI_MAX_SEGMENTS)
		return -1;
	if (used < 9) {
		/* Probe on the stack. Plaintext on port 443 must never enter a map.
		 * Independent verifier bounds are 8 bytes of offset and 9 of input. */
		__u8 header[17] = {};
		__u64 n = 9 - used;

		if (used)
			__builtin_memcpy(header, prefix->data, 9);

		if (n > bytes)
			n = bytes;
		barrier_var(n);
		if (!n || n > 9 || bpf_skb_load_bytes(skb, offset, header + used, n))
			return -1;
		used += n;
		offset += n;
		bytes -= n;
		if (header[0] != 22 || (used >= 2 && header[1] != 3) ||
		    (used >= 3 && (header[2] < 1 || header[2] > 3)) ||
		    (used >= 5 && (sni_u16(header + 3) < 47 ||
				   sni_u16(header + 3) > SNI_HELLO_MAX - 5)) ||
		    (used >= 6 && header[5] != 1) || (used >= 7 && header[6]) ||
		    (used == 9 && sni_u16(header + 7) + 4 != sni_u16(header + 3)))
			return -1;
		__builtin_memcpy(prefix->data, header, 9);
		prefix->used = used;
		if (used < 9)
			return 0;
	}
	__u64 total = 9 + sni_u16(prefix->data + 7);

	if (total > SNI_HELLO_MAX || used > total || used >= SNI_HELLO_MAX)
		return -1;
	__u64 n = total - used;

	if (n > bytes)
		n = bytes;
	barrier_var(n);
	if (n >= SNI_HELLO_MAX || (n && bpf_skb_load_bytes(skb, offset, prefix->data + used, n)))
		return -1;
	prefix->used = used + n;
	return prefix->used == total;
}

struct sni_extensions {
	const struct sni_prefix *prefix;
	__u32 pos;
	__u32 end;
	__u32 name;
};

static long visit_sni_extension(__u64 index, struct sni_extensions *scan)
{
	const __u8 *p = scan->prefix->data;
	__u32 pos = scan->pos;
	__u32 end = scan->end;

	if (pos == end)
		return 1;
	if (pos > SNI_HELLO_MAX - 4 || pos + 4 > end)
		goto invalid;
	__u32 type = sni_u16(p + pos);
	__u32 size = sni_u16(p + pos + 2);

	pos += 4;
	if (pos + size > end)
		goto invalid;
	if (!type) {
		if (scan->name || size < 6 || pos > SNI_HELLO_MAX - 5 ||
		    sni_u16(p + pos) != size - 2 || p[pos + 2] != 0)
			goto invalid;
		__u32 length = sni_u16(p + pos + 3);

		if (!length || length > SNI_NAME_MAX || length != size - 5)
			goto invalid;
		scan->name = ((pos + 5) << 16) | length;
	}
	scan->pos = pos + size;
	return scan->pos == end;
invalid:
	scan->name = 0;
	return 1;
}

/* Return a packed name offset/length only after the entire extension list
 * has been checked. RFC 6066 permits just one host_name in ServerNameList. */
static __noinline __u32 find_sni_name(const struct sni_prefix *prefix)
{
	__u32 end = prefix->used;
	const __u8 *p = prefix->data;

	if (end < 52 || end > SNI_HELLO_MAX || p[9] != 3 || p[10] < 1 ||
	    p[10] > 3 || p[43] > 32)
		return 0;
	__u32 pos = 44 + p[43];

	if (pos + 2 > end)
		return 0;
	__u32 ciphers = sni_u16(p + pos);

	if (!ciphers || (ciphers & 1) || pos + 2 + ciphers >= end)
		return 0;
	pos += 2 + ciphers;
	if (pos >= SNI_HELLO_MAX)
		return 0;
	__u32 compression = p[pos];

	pos += 1 + compression;
	if (!compression || pos + 2 > end || pos + 2 > SNI_HELLO_MAX)
		return 0;
	__u32 extensions = sni_u16(p + pos);

	pos += 2;
	if (extensions != end - pos)
		return 0;
	struct sni_extensions scan = { .prefix = prefix, .pos = pos, .end = end };

	bpf_loop(SNI_EXTENSIONS_MAX, visit_sni_extension, &scan, 0);
	return scan.pos == end ? scan.name : 0;
}

struct sni_hostname {
	struct sni_prefix *prefix;
	__u32 offset;
	__u32 label;
	__u32 octet;
	__u32 dots;
	bool ipv4;
	__u8 last;
};

static long copy_sni_char(__u64 i, struct sni_hostname *host)
{
	__u64 pos = host->offset + i;

	if (i >= SNI_NAME_MAX || pos >= SNI_HELLO_MAX)
		goto invalid;
	__u8 c = host->prefix->data[pos];

	if (c == '.') {
		if (!host->label || host->last == '-')
			goto invalid;
		host->label = 0;
		host->dots++;
		host->octet = 0;
	} else {
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || (c == '-' && host->label)) ||
		    ++host->label > 63)
			goto invalid;
		if (host->ipv4) {
			host->octet = host->octet * 10 + (c - '0');
			host->ipv4 = c >= '0' && c <= '9' && host->octet <= 255;
		}
	}
	host->prefix->name[i] = c;
	host->last = c;
	return 0;
invalid:
	host->label = 0;
	return 1;
}

static __noinline void publish_sni(struct sni_prefix *prefix, __u32 name,
				   __u64 cookie, __u32 generation, bool telemetry)
{
	__u32 offset = name >> 16;
	__u32 length = name & 0xffff;

	if (!length || length > SNI_NAME_MAX || offset + length > SNI_HELLO_MAX)
		return;
	struct sni_hostname host = { .prefix = prefix, .offset = offset, .ipv4 = true };

	__builtin_memset(prefix->name, 0, sizeof(prefix->name));
	bpf_loop(length, copy_sni_char, &host, 0);
	if (!host.label || host.last == '-' || (host.ipv4 && host.dots == 3))
		return;
	struct kernel_sni_event *event = reserve_kernel_event(&flow_events, sizeof(*event),
							      &flow_event_losses);

	if (!event)
		return;
	__builtin_memcpy(event->hostname, prefix->name, sizeof(event->hostname));
	event->cookie = cookie;
	event->generation = generation;
	event->event_type = FLOW_EVENT_SNI;
	event->telemetry = telemetry;
	event->name_len = length;
	bpf_ringbuf_submit(event, 0);
}

__noinline int sample_direct_sni(struct __sk_buff *skb __arg_ctx, struct tuples_key *key,
				 struct tcp_flow_state *flow, __u32 seq, __u64 payload)
{
	if (!key || !flow)
		return 0;
	__u64 cookie = flow->flow_id;
	struct sni_admission *admitted = bpf_map_lookup_elem(&sni_admissions, &cookie);

	if (!admitted || admitted->syn_seq != flow->syn_seq ||
	    __builtin_memcmp(&admitted->tuple, key, sizeof(*key))) {
		flow->sni_pending = 0;
		return 0;
	}
	if (__sync_val_compare_and_swap(&admitted->busy, 0, 1) != 0)
		return 0;
	bool partial = flow->sni_pending == 2;

	flow->sni_pending = 0;
	__u32 generation = admitted->generation;

	if (!(observe_flags & OBSERVE_FLOW_EVENTS) || admitted->opened_ns < observe_flow_since_ns ||
	    generation != routing_generation ||
	    bpf_ktime_get_ns() - admitted->opened_ns > 5 * NSEC_PER_SEC)
		goto done;
	__u32 start_seq = bpf_ntohl(flow->syn_seq) + 1;
	struct sni_prefix *prefix;

	if (partial) {
		prefix = bpf_map_lookup_elem(&sni_partials, &cookie);
		if (!prefix)
			goto done;
	} else {
		if (seq != start_seq)
			goto done;
		prefix = bpf_map_lookup_elem(&sni_scratch, &zero_key);
		if (!prefix)
			goto done;
		prefix->used = 0;
		prefix->segments = 0;
	}
	__u32 expected = start_seq + prefix->used;

	if (seq != expected) {
		/* A fully repeated segment adds no bytes. A gap or overlap ends capture. */
		if ((__u32)(seq - start_seq) < prefix->used &&
		    (__u32)payload <= expected - seq)
			goto more;
		goto done;
	}
	int status = append_sni_segment(skb, prefix, payload >> 32, (__u32)payload);

	bool keep = !status && prefix->segments < SNI_MAX_SEGMENTS &&
		    (partial || !bpf_map_update_elem(&sni_partials, &cookie, prefix, BPF_ANY));
	if (status > 0) {
		__u32 name = find_sni_name(prefix);

		if (name)
			publish_sni(prefix, name, cookie, generation, !!flow->flow_id);
	}
	if (!partial && prefix->used)
		bpf_map_update_elem(&sni_scratch, &zero_key, &empty_sni_prefix, BPF_ANY);
	if (keep)
		goto more;
done:
	if (partial)
		bpf_map_delete_elem(&sni_partials, &cookie);
	bpf_map_delete_elem(&sni_admissions, &cookie);
	return 0;
more:
	flow->sni_pending = 2;
	__sync_val_compare_and_swap(&admitted->busy, 1, 0);
	return 0;
}

#endif /* DAE_DIRECT_SNI_H */
