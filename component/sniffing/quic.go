/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"encoding/binary"
	"errors"
	"io/fs"

	"github.com/daeuniverse/dae/component/sniffing/internal/quicutils"
	"github.com/daeuniverse/dae/pkg/outbound/pool"
	"golang.org/x/crypto/cryptobyte"
)

const (
	QuicFlag_PacketNumberLength = iota
	QuicFlag_PacketNumberLength1
	QuicFlag_Reserved
	QuicFlag_Reserved1
	QuicFlag_LongPacketType
	QuicFlag_LongPacketType1
	QuicFlag_FixedBit
	QuicFlag_HeaderForm
)
const (
	QuicFlag_HeaderForm_LongHeader    = 1
	QuicFlag_LongPacketType_InitialV1 = 0
	QuicFlag_LongPacketType_InitialV2 = 1
)

type quicLongPacketKind uint8

const (
	quicPacketInvalid quicLongPacketKind = iota
	quicPacketInitial
	quicPacketOtherLong // 0-RTT or Handshake (has Length varint)
	quicPacketRetry     // spans remainder of datagram
)

func (s *Sniffer) SniffQuic() (d string, err error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	return s.sniffQuicLocked()
}

// sniffQuicLocked requires s.readMu to be held.
func (s *Sniffer) sniffQuicLocked() (d string, err error) {
	packets := s.data[s.packetRead:]
	if s.stream {
		packets = [][]byte{s.buf.Bytes()[s.quicNextRead:]}
	}
	for _, packet := range packets {
		if len(packet) > 0 {
			remaining := packet
			parsedInitial := false
			sawNonInitialQuic := false
			for len(remaining) > 0 {
				kind, version, destConnId, headerEnd, packetEnd := parseQuicLongHeaderWithGreased(remaining, s.quicNextRead > 0)
				switch kind {
				case quicPacketInitial:
					var next []byte
					s.quicKeys, s.quicCryptos, next, err = sniffQuicInitialBlock(s.quicKeys, s.quicCryptos, version, destConnId, headerEnd, packetEnd, remaining)
					if err == nil {
						parsedInitial = true
						remaining = next
						continue
					}
					if errors.Is(err, ErrNotApplicable) && parsedInitial {
						remaining = nil
						continue // Ignore trailing padding after a valid Initial.
					}
					if errors.Is(err, fs.ErrClosed) {
						return "", ErrNotFound
					}
					return "", err
				case quicPacketOtherLong:
					// Coalesced 0-RTT or Handshake packet: skip via its Length
					// field so a following coalesced Initial is still inspected.
					sawNonInitialQuic = true
					remaining = remaining[packetEnd:]
					continue
				case quicPacketRetry:
					sawNonInitialQuic = true
					remaining = nil
					continue
				default:
					if parsedInitial {
						remaining = nil
						continue // Trailing padding or Short Header after a valid Initial.
					}
					// An active QUIC sniffing session may see an interleaved
					// Short Header (1-RTT) packet between fragmented Initials
					// (with Fixed Bit either 1 or greased 0 per RFC 9287).
					if s.quicNextRead > 0 && (remaining[0]&0x80) == 0 {
						sawNonInitialQuic = true
						remaining = nil
						continue
					}
					if s.quicNextRead > 0 && sawNonInitialQuic {
						remaining = nil
						continue
					}
					return "", ErrNotApplicable
				}
			}
			if parsedInitial {
				s.quicNextRead += len(packet)
			} else if s.quicNextRead == 0 {
				return "", ErrNotApplicable
			}
		}
		if !s.stream {
			s.packetRead++
		}
	}
	if s.quicNextRead == 0 {
		return "", ErrNotApplicable
	}
	// Resolve holes once, before parsing SNI or ALPN from contiguous ClientHello bytes.
	hello, definitive, err := s.quicCryptos.ClientHelloBytes()
	var extensions []byte
	if err == nil {
		extensions, err = clientHelloExtensionsQUIC(hello)
	}
	completeHello := err == nil
	var sni string
	if err == nil {
		s.quicHTTP3 = hasHTTP3ALPN(extensions)
		sni, err = findSniExtension(extensions)
	}
	if err != nil {
		if !completeHello && !definitive && !s.quicCryptos.WindowComplete() {
			s.needMore = true
		}
		return "", ErrNotFound
	}
	return sni, nil
}

func hasHTTP3ALPN(extensions []byte) bool {
	data, err := findTLSExtension(extensions, 16) // ALPN
	if err != nil {
		return false
	}
	var protocols cryptobyte.String
	if !data.ReadUint16LengthPrefixed(&protocols) || !data.Empty() || protocols.Empty() {
		return false
	}
	found := false
	for !protocols.Empty() {
		var protocol cryptobyte.String
		if !protocols.ReadUint8LengthPrefixed(&protocol) || protocol.Empty() {
			return false
		}
		found = found || string(protocol) == "h3"
	}
	return found
}

// parseQuicLongHeader parses an RFC 9000 / RFC 9369 / RFC 9287 Long Header
// packet enough to either decrypt an Initial or skip a coalesced 0-RTT/Handshake packet.
func parseQuicLongHeader(buf []byte) (kind quicLongPacketKind, version quicutils.Version, destConnId []byte, headerEnd, packetEnd int) {
	return parseQuicLongHeaderWithGreased(buf, false)
}

func parseQuicLongHeaderWithGreased(buf []byte, allowGreasedNonInitial bool) (kind quicLongPacketKind, version quicutils.Version, destConnId []byte, headerEnd, packetEnd int) {
	const dstConnIdPos = 6
	if len(buf) < dstConnIdPos {
		return quicPacketInvalid, 0, nil, 0, 0
	}

	protectedFlag := buf[0]
	// RFC 9000 §17.2: Long Header requires Header Form (bit 7) = 1.
	if (protectedFlag & 0x80) == 0 {
		return quicPacketInvalid, 0, nil, 0, 0
	}
	fixedBit := (protectedFlag & 0x40) != 0

	var err error
	version, err = quicutils.ParseVersion(binary.BigEndian.Uint32(buf[1:5]))
	if err != nil {
		return quicPacketInvalid, 0, nil, 0, 0
	}

	packetType := (protectedFlag >> QuicFlag_LongPacketType) & 0b11
	zeroRTTType := byte(1)
	if version == quicutils.Version_V2 {
		// RFC 9369 §3.2: Retry=0, Initial=1, 0-RTT=2, Handshake=3.
		zeroRTTType = 2
		switch packetType {
		case 0:
			kind = quicPacketRetry
		case 1:
			kind = quicPacketInitial
		default:
			kind = quicPacketOtherLong
		}
	} else {
		// RFC 9000 §17.2: Initial=0, 0-RTT=1, Handshake=2, Retry=3.
		switch packetType {
		case 0:
			kind = quicPacketInitial
		case 3:
			kind = quicPacketRetry
		default:
			kind = quicPacketOtherLong
		}
	}

	if !fixedBit {
		// RFC 9287 §3.1 permits clearing the bit on 0-RTT sent with a
		// token-bearing Initial. Skipping it still requires a decryptable Initial.
		if version != quicutils.Version_V1 && version != quicutils.Version_V2 {
			return quicPacketInvalid, 0, nil, 0, 0
		}
		if kind != quicPacketInitial && packetType != zeroRTTType && !allowGreasedNonInitial {
			return quicPacketInvalid, 0, nil, 0, 0
		}
	}

	cursor := dstConnIdPos
	destConnIdLength := int(buf[cursor-1])
	if (version == quicutils.Version_V1 || version == quicutils.Version_V2) && destConnIdLength > quicutils.MaxConnectionIDLen {
		return quicPacketInvalid, 0, nil, 0, 0
	}
	if destConnIdLength > len(buf)-cursor {
		return quicPacketInvalid, 0, nil, 0, 0
	}
	destConnId = buf[cursor : cursor+destConnIdLength]
	cursor += destConnIdLength

	if cursor >= len(buf) {
		return quicPacketInvalid, 0, nil, 0, 0
	}
	srcConnIdLength := int(buf[cursor])
	cursor++
	if (version == quicutils.Version_V1 || version == quicutils.Version_V2) && srcConnIdLength > quicutils.MaxConnectionIDLen {
		return quicPacketInvalid, 0, nil, 0, 0
	}
	if srcConnIdLength > len(buf)-cursor {
		return quicPacketInvalid, 0, nil, 0, 0
	}
	cursor += srcConnIdLength

	if kind == quicPacketRetry {
		return quicPacketRetry, version, destConnId, cursor, len(buf)
	}

	if kind == quicPacketInitial {
		tokenLength, n, err := quicutils.BigEndianUvarint(buf[cursor:])
		if err != nil {
			return quicPacketInvalid, 0, nil, 0, 0
		}
		if !fixedBit && tokenLength == 0 {
			return quicPacketInvalid, 0, nil, 0, 0
		}
		cursor += n
		if tokenLength > uint64(len(buf)-cursor) {
			return quicPacketInvalid, 0, nil, 0, 0
		}
		cursor += int(tokenLength)
	}

	length, n, err := quicutils.BigEndianUvarint(buf[cursor:])
	if err != nil {
		return quicPacketInvalid, 0, nil, 0, 0
	}
	cursor += n
	if length > uint64(len(buf)-cursor) {
		return quicPacketInvalid, 0, nil, 0, 0
	}
	if kind == quicPacketInitial {
		minLen := uint64(quicutils.MaxPacketNumberLength)
		if !fixedBit {
			minLen += quicutils.SampleSize
		}
		if length < minLen {
			return quicPacketInvalid, 0, nil, 0, 0
		}
	}
	packetEnd = cursor + int(length)
	headerEnd = cursor + quicutils.MaxPacketNumberLength
	return kind, version, destConnId, headerEnd, packetEnd
}

// parseQuicInitialHeader parses the unprotected portion of a QUIC Initial.
func parseQuicInitialHeader(buf []byte) (destConnId []byte, headerEnd, packetEnd int, ok bool) {
	kind, _, dcid, hEnd, pEnd := parseQuicLongHeader(buf)
	if kind != quicPacketInitial {
		return nil, 0, 0, false
	}
	return dcid, hEnd, pEnd, true
}

func sniffQuicInitialBlock(
	cachedKeys *quicutils.Keys,
	cryptos *quicutils.CryptoReassembler,
	version quicutils.Version,
	destConnId []byte,
	headerEnd, packetEnd int,
	buf []byte,
) (keys *quicutils.Keys, nextCryptos *quicutils.CryptoReassembler, next []byte, err error) {
	header := buf[:headerEnd]
	originalFirstByte := header[0]
	var originalPacketNumber [quicutils.MaxPacketNumberLength]byte
	copy(originalPacketNumber[:], header[headerEnd-quicutils.MaxPacketNumberLength:])
	defer func() {
		header[0] = originalFirstByte
		copy(header[headerEnd-quicutils.MaxPacketNumberLength:], originalPacketNumber[:])
	}()

	keys = cachedKeys
	var derived *quicutils.Keys
	if !keys.Matches(version, destConnId) {
		derived, err = quicutils.NewKeys(destConnId, version, nil)
		if err != nil {
			return cachedKeys, cryptos, nil, ErrNotApplicable
		}
		keys = derived
	}

	plaintextBuffer := pool.GetBuffer(packetEnd - headerEnd)
	defer pool.PutBuffer(plaintextBuffer)
	plaintext, err := keys.DecryptQuic_(plaintextBuffer[:0], header, packetEnd)
	if err != nil {
		if derived != nil {
			_ = derived.Close()
		}
		return cachedKeys, cryptos, nil, ErrNotApplicable
	}

	// If this valid Initial switched DCID/version (e.g. post-Retry with Token),
	// discard previous handshake state so CRYPTO offsets never collide.
	if derived != nil {
		if cachedKeys != nil {
			_ = cachedKeys.Close()
			quicutils.ReleaseCryptoReassembler(cryptos)
			cryptos = nil
		}
		cachedKeys = derived
	}

	// Reassembly copies retained CRYPTO bytes before plaintextBuffer is returned.
	if nextCryptos, err = quicutils.ReassembleCryptos(cryptos, plaintext); err != nil {
		if errors.Is(err, fs.ErrClosed) {
			return cachedKeys, cryptos, nil, err
		}
		return cachedKeys, cryptos, buf[packetEnd:], ErrNotApplicable
	}
	return cachedKeys, nextCryptos, buf[packetEnd:], nil
}

func sniffQuicBlock(cryptos *quicutils.CryptoReassembler, buf []byte) (new *quicutils.CryptoReassembler, next []byte, err error) {
	kind, version, destConnId, headerEnd, packetEnd := parseQuicLongHeader(buf)
	if kind != quicPacketInitial {
		return cryptos, nil, ErrNotApplicable
	}
	keys, nextCryptos, next, err := sniffQuicInitialBlock(nil, cryptos, version, destConnId, headerEnd, packetEnd, buf)
	if keys != nil {
		_ = keys.Close()
	}
	return nextCryptos, next, err
}
