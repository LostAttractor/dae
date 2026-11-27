/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

// Modified from https://github.com/quic-go/quic-go/blob/58cedf7a4f/internal/handshake/hkdf.go

package quicutils

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"io"
	"sync"

	"github.com/daeuniverse/dae/pkg/outbound/pool"
	"golang.org/x/crypto/hkdf"
)

type hmacScratch struct {
	h        hash.Hash
	keyBlock [sha256.BlockSize]byte
	ipad     [sha256.BlockSize]byte
	opad     [sha256.BlockSize]byte
	inner    [sha256.Size]byte
	full     [sha256.Size]byte
	initial  [sha256.Size]byte
	info     [64]byte
}

var hmacScratchPool = sync.Pool{
	New: func() any { return &hmacScratch{h: sha256.New()} },
}

// hmac computes HMAC-SHA256(key, msg) into s.full with zero heap allocations
// because all buffers live inside the pooled hmacScratch.
func (s *hmacScratch) hmac(key, msg []byte) []byte {
	clear(s.keyBlock[:])
	if len(key) > sha256.BlockSize {
		s.h.Reset()
		_, _ = s.h.Write(key)
		s.h.Sum(s.keyBlock[:0])
	} else {
		copy(s.keyBlock[:], key)
	}

	for i := range sha256.BlockSize {
		s.ipad[i] = s.keyBlock[i] ^ 0x36
		s.opad[i] = s.keyBlock[i] ^ 0x5c
	}

	s.h.Reset()
	_, _ = s.h.Write(s.ipad[:])
	_, _ = s.h.Write(msg)
	s.h.Sum(s.inner[:0])

	s.h.Reset()
	_, _ = s.h.Write(s.opad[:])
	_, _ = s.h.Write(s.inner[:])
	return s.h.Sum(s.full[:0])
}

// expandLabel computes TLS 1.3 HKDF-Expand-Label (len(dst) <= 32, empty context)
// into dst with zero heap allocations.
func (s *hmacScratch) expandLabel(dst, secret, label []byte) {
	binary.BigEndian.PutUint16(s.info[0:2], uint16(len(dst)))
	s.info[2] = uint8(6 + len(label))
	copy(s.info[3:], "tls13 ")
	copy(s.info[9:], label)
	s.info[9+len(label)] = 0 // empty context
	s.info[10+len(label)] = 1
	out := s.hmac(secret, s.info[:11+len(label)])
	copy(dst, out[:len(dst)])
}

func deriveInitialKeysSHA256(k *Keys, dcid []byte) {
	s := hmacScratchPool.Get().(*hmacScratch)
	defer hmacScratchPool.Put(s)

	// RFC 9001 §5.2: initial_secret = HKDF-Extract(initial_salt, dcid)
	initialSecret := s.hmac(k.version.InitialSalt(), dcid)
	copy(s.initial[:], initialSecret)

	// client_initial_secret = HKDF-Expand-Label(initial_secret, "client in", "", 32)
	s.expandLabel(k.clientInitialBuf[:], s.initial[:], InitialClientLabel)
	k.clientInitialSecret = k.clientInitialBuf[:]

	// key, iv, hp
	s.expandLabel(k.keyBuf[:], k.clientInitialSecret, k.version.KeyLabel())
	k.key = k.keyBuf[:]
	s.expandLabel(k.ivBuf[:], k.clientInitialSecret, k.version.IvLabel())
	k.iv = k.ivBuf[:]
	s.expandLabel(k.hpKeyBuf[:], k.clientInitialSecret, k.version.HpLabel())
	k.headerProtectionKey = k.hpKeyBuf[:]
}

// HkdfExpandLabelFromPool HKDF expands a label.
// Since this implementation avoids using a cryptobyte.Builder, it is about 15% faster than the
// hkdfExpandLabel in the standard library.
func HkdfExpandLabelFromPool(h func() hash.Hash, secret, label []byte, context []byte, length int) ([]byte, error) {
	b := pool.GetBuffer(3 + 6 + len(label) + 1 + len(context))
	defer pool.PutBuffer(b)
	binary.BigEndian.PutUint16(b, uint16(length))
	b[2] = uint8(6 + len(label))
	copy(b[3:], "tls13 ")
	copy(b[9:], label)
	b[9+len(label)] = uint8(len(context))
	copy(b[10+len(label):], context)

	out := pool.GetBuffer(length)
	if _, err := io.ReadFull(hkdf.Expand(h, secret, b), out); err != nil {
		return nil, err
	}
	return out, nil
}
