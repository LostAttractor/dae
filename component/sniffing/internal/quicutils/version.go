/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package quicutils

import "fmt"

type Version int

const (
	Version_Draft = iota
	Version_V1
	Version_V2
)

func ParseVersion(version uint32) (Version, error) {
	switch version {
	case 0x6b3343cf:
		return Version_V2, nil
	case 1:
		return Version_V1, nil
	default:
		if (version & 0xff000000) == 0xff000000 {
			return Version_Draft, nil
		}
		return 0, fmt.Errorf("unknown version")
	}
}

var (
	initialSaltDraft = []byte{0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99}
	initialSaltV1    = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	initialSaltV2    = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}

	labelHpV1  = []byte("quic hp")
	labelHpV2  = []byte("quicv2 hp")
	labelKeyV1 = []byte("quic key")
	labelKeyV2 = []byte("quicv2 key")
	labelIvV1  = []byte("quic iv")
	labelIvV2  = []byte("quicv2 iv")
)

func (v Version) InitialSalt() []byte {
	switch v {
	case Version_Draft:
		return initialSaltDraft
	case Version_V1:
		return initialSaltV1
	case Version_V2:
		return initialSaltV2
	default:
		panic("unsupported quic version")
	}
}

func (v Version) HpLabel() []byte {
	switch v {
	case Version_Draft, Version_V1:
		return labelHpV1
	case Version_V2:
		return labelHpV2
	default:
		panic("unsupported quic version")
	}
}

func (v Version) KeyLabel() []byte {
	switch v {
	case Version_Draft, Version_V1:
		return labelKeyV1
	case Version_V2:
		return labelKeyV2
	default:
		panic("unsupported quic version")
	}
}

func (v Version) IvLabel() []byte {
	switch v {
	case Version_Draft, Version_V1:
		return labelIvV1
	case Version_V2:
		return labelIvV2
	default:
		panic("unsupported quic version")
	}
}
