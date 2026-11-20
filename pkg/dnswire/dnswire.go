// SPDX-License-Identifier: AGPL-3.0-only

// Package dnswire provides strict DNS wire unpacking, sizing, and response validation.
package dnswire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	dnsmessage "github.com/miekg/dns"
)

var (
	ErrBadDnsAns      = errors.New("bad dns answer")
	ErrBadDnsResponse = errors.New("bad dns response")
)

func CheckMessageSize(size int) error {
	if size > math.MaxUint16 {
		return fmt.Errorf("DNS message exceeds 65535-byte limit: %d", size)
	}
	return nil
}

func UnpackMessage(payload []byte, msg *dnsmessage.Msg) error {
	if len(payload) < 12 {
		return fmt.Errorf("%w: DNS header is truncated", ErrBadDnsResponse)
	}
	offset := 12
	questions := int(binary.BigEndian.Uint16(payload[4:6]))
	records := int(binary.BigEndian.Uint16(payload[6:8])) +
		int(binary.BigEndian.Uint16(payload[8:10])) +
		int(binary.BigEndian.Uint16(payload[10:12]))
	for range questions {
		next, err := skipWireName(payload, offset)
		if err != nil || next+4 > len(payload) {
			return fmt.Errorf("%w: malformed DNS question", ErrBadDnsResponse)
		}
		offset = next + 4
	}
	for range records {
		next, err := skipWireName(payload, offset)
		if err != nil || next+10 > len(payload) {
			return fmt.Errorf("%w: malformed DNS resource record", ErrBadDnsResponse)
		}
		rdataLength := int(binary.BigEndian.Uint16(payload[next+8 : next+10]))
		offset = next + 10 + rdataLength
		if offset > len(payload) {
			return fmt.Errorf("%w: truncated DNS resource record", ErrBadDnsResponse)
		}
	}
	if offset != len(payload) {
		return fmt.Errorf("%w: %d trailing bytes after DNS message", ErrBadDnsResponse, len(payload)-offset)
	}
	return msg.Unpack(payload)
}

func skipWireName(payload []byte, offset int) (int, error) {
	for {
		if offset >= len(payload) {
			return 0, io.ErrUnexpectedEOF
		}
		length := payload[offset]
		switch length & 0xc0 {
		case 0:
			offset++
			if length == 0 {
				return offset, nil
			}
			if offset+int(length) > len(payload) {
				return 0, io.ErrUnexpectedEOF
			}
			offset += int(length)
		case 0xc0:
			if offset+1 >= len(payload) {
				return 0, io.ErrUnexpectedEOF
			}
			pointer := int(length&0x3f)<<8 | int(payload[offset+1])
			if pointer >= offset {
				return 0, errors.New("DNS compression pointer does not point backward")
			}
			return offset + 2, nil
		default:
			return 0, errors.New("invalid DNS label encoding")
		}
	}
}

// ValidateResponse validates a response against the query sent on the wire.
func ValidateResponse(query, response *dnsmessage.Msg, expectedID uint16) error {
	return validateResponse(query, response, expectedID, false)
}

// ValidateResponseAllowEmptyQuestion validates a response while permitting
// negative responses to omit the question section (restoring query.Question).
func ValidateResponseAllowEmptyQuestion(query, response *dnsmessage.Msg, expectedID uint16) error {
	return validateResponse(query, response, expectedID, true)
}

func validateResponse(query, response *dnsmessage.Msg, expectedID uint16, allowEmptyQuestion bool) error {
	if !response.Response {
		return fmt.Errorf("%w: QR bit is not set", ErrBadDnsResponse)
	}
	if response.Id != expectedID {
		return fmt.Errorf("%w: transaction ID %d, want %d", ErrBadDnsResponse, response.Id, expectedID)
	}
	if response.Opcode != query.Opcode {
		return fmt.Errorf("%w: opcode %d, want %d", ErrBadDnsResponse, response.Opcode, query.Opcode)
	}
	if len(response.Question) == 0 {
		if !allowEmptyQuestion || response.Rcode == dnsmessage.RcodeSuccess {
			return fmt.Errorf("%w: response has no question", ErrBadDnsResponse)
		}
		response.Question = append([]dnsmessage.Question(nil), query.Question...)
		return nil
	}
	if len(response.Question) != len(query.Question) {
		return fmt.Errorf("%w: question count %d, want %d", ErrBadDnsResponse, len(response.Question), len(query.Question))
	}
	for i := range query.Question {
		got, want := response.Question[i], query.Question[i]
		if dnsmessage.CanonicalName(got.Name) != dnsmessage.CanonicalName(want.Name) ||
			got.Qtype != want.Qtype || got.Qclass != want.Qclass {
			return fmt.Errorf("%w: question %v, want %v", ErrBadDnsResponse, got, want)
		}
	}
	return nil
}
