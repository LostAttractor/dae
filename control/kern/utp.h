/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org> */

#ifndef DAE_UTP_H
#define DAE_UTP_H

#define UTP_MAX_EXTENSIONS 4
#define UTP_SYN_MAX_LEN 128

#define UTP_TYPE_DATA 0
#define UTP_TYPE_FIN 1
#define UTP_TYPE_STATE 2
#define UTP_TYPE_RESET 3
#define UTP_TYPE_SYN 4
#define UTP_VERSION_1 1
#define UTP_SYN_TYPE_VERSION ((UTP_TYPE_SYN << 4) | UTP_VERSION_1)

#define UTP_EXT_NONE 0
#define UTP_EXT_SACK 1
#define UTP_EXT_EXT_BITS 2
#define UTP_EXT_CLOSE_REASON 3
#define UTP_EXT_BITS_LEN 8

#define UTP_SYN_MIN_WND_SIZE 1024U
#define UTP_SYN_MAX_WND_SIZE (64U << 20)

#define STUN_MAGIC_COOKIE 0x2112A442U

struct utp_header {
	__u8 type_version;
	__u8 extension;
	__be16 connection_id;
	__be32 timestamp_microseconds;
	__be32 timestamp_difference_microseconds;
	__be32 wnd_size;
	__be16 seq_nr;
	__be16 ack_nr;
};

_Static_assert(sizeof(struct utp_header) == 20, "uTP wire header size");

/* BEP 29 uTP v1 connection-initiation (ST_SYN) classifier.
 * Only works for the first outbound UDP packet of a new connection:
 * - Rejects DNS port 53 (avoids RFC 1035 non-EDNS0 zero NSCOUNT/ARCOUNT collisions).
 * - Requires complete payload in [20, UTP_SYN_MAX_LEN] bytes.
 * - Requires ST_SYN v1 (0x41), timestamp_diff == 0, ack_nr == 0,
 *   timestamp_us != 0 && != STUN magic cookie, and wnd_size == 0 (libtorrent 2.0
 *   initial ST_SYN) or in [1 KiB, 64 MiB].
 * - Rejects RFC 5766 TURN ChannelData (0x41xx) wrapping DTLS 1.0/1.2 records
 *   (including 20-byte records whose DTLS seq=0 overlaps wnd_size == 0).
 * - Enforces exact zero application payload after the extension chain:
 *   extension == 0 => exact 20-byte datagram (eliminates TURN ChannelData 0x4100 +
 *   DTLS 1.2, QUIC 1-RTT 0x41, and Telegram reflector/media packets);
 *   otherwise only legacy ext_bits (type 2, len 8) chained to 0 with offset == datagram_end.
 */
static __noinline bool
is_utp(const struct __sk_buff *skb, const struct parsed_pkt *pkt)
{
	if (pkt->l4h.udph.dest == bpf_htons(53) ||
	    pkt->l4h.udph.source == bpf_htons(53))
		return false;

	__u32 offset = pkt->offset;
	__u32 udp_len = bpf_ntohs(pkt->l4h.udph.len);

	if (udp_len < sizeof(struct udphdr) + sizeof(struct utp_header))
		return false;
	__u32 payload_len = udp_len - sizeof(struct udphdr);

	if (payload_len > UTP_SYN_MAX_LEN)
		return false;
	if (offset > pkt->packet_end || pkt->packet_end - offset < payload_len)
		return false;
	__u32 datagram_end = offset + payload_len;
	struct utp_header header;

	if (bpf_skb_load_bytes(skb, offset, &header, sizeof(header)))
		return false;
	if (header.type_version != UTP_SYN_TYPE_VERSION ||
	    header.timestamp_difference_microseconds != 0 ||
	    header.ack_nr != 0 ||
	    header.timestamp_microseconds == 0 ||
	    header.timestamp_microseconds == bpf_htonl(STUN_MAGIC_COOKIE))
		return false;

	__u32 wnd_size = bpf_ntohl(header.wnd_size);

	if ((wnd_size != 0 && wnd_size < UTP_SYN_MIN_WND_SIZE) ||
	    wnd_size > UTP_SYN_MAX_WND_SIZE)
		return false;

	/* Reject RFC 5766 TURN ChannelData encapsulating DTLS 1.0/1.2 (bytes 2..3
	 * match TURN payload length and bytes 4..6 match DTLS content_type + version).
	 */
	__u32 turn_len = bpf_ntohs(header.connection_id);
	__u32 turn_payload = payload_len - 4;
	__u32 ts = bpf_ntohl(header.timestamp_microseconds);
	__u8 dtls_type = ts >> 24;
	__u32 dtls_ver = (ts >> 8) & 0xFFFFU;

	if ((turn_len == turn_payload ||
	     (turn_len <= turn_payload && ((turn_len + 3) & ~3U) == turn_payload)) &&
	    dtls_type >= 20 && dtls_type <= 23 &&
	    (dtls_ver == 0xFEFDU || dtls_ver == 0xFEFFU))
		return false;

	__u8 extension = header.extension;

	offset += sizeof(header);
	if (extension == UTP_EXT_NONE)
		return offset == datagram_end;

	for (int i = 0; i < UTP_MAX_EXTENSIONS; i++) {
		__u8 ext_header[2];

		if (extension == UTP_EXT_NONE)
			return offset == datagram_end;
		/* On ST_SYN, only legacy extension-bits (type 2, 8-byte payload) is valid.
		 * SACK (1) requires prior peer packets; close_reason (3) is FIN/RESET only.
		 */
		if (extension != UTP_EXT_EXT_BITS)
			return false;
		if (datagram_end - offset < sizeof(ext_header))
			return false;
		if (bpf_skb_load_bytes(skb, offset, ext_header, sizeof(ext_header)))
			return false;
		if (ext_header[1] != UTP_EXT_BITS_LEN)
			return false;
		__u32 extension_len = UTP_EXT_BITS_LEN + sizeof(ext_header);

		if (extension_len > datagram_end - offset)
			return false;
		extension = ext_header[0];
		offset += extension_len;
	}
	return extension == UTP_EXT_NONE && offset == datagram_end;
}

#endif /* DAE_UTP_H */
