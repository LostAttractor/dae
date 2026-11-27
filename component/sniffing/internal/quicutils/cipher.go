/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package quicutils

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

const (
	MaxVarintLen64 = 8

	MaxPacketNumberLength = 4
	SampleSize            = 16
	MaxConnectionIDLen    = 20
)

var (
	InitialClientLabel = []byte("client in")
	ErrReservedBits    = errors.New("non-zero QUIC reserved bits")
)

type Keys struct {
	version             Version
	dcidBuf             [MaxConnectionIDLen]byte
	dcidLen             uint8
	dcidOverflow        []byte
	clientInitialBuf    [sha256.Size]byte
	keyBuf              [16]byte
	ivBuf               [12]byte
	hpKeyBuf            [16]byte
	maskBuf             [aes.BlockSize]byte
	nonceBuf            [12]byte
	clientInitialSecret []byte
	key                 []byte
	iv                  []byte
	headerProtectionKey []byte
	newAead             func(key []byte) (cipher.AEAD, error)
	hpBlock             cipher.Block
	aead                cipher.AEAD
}

var keysPool = sync.Pool{
	New: func() any { return new(Keys) },
}

func (k *Keys) Close() error {
	if k == nil {
		return nil
	}
	*k = Keys{}
	keysPool.Put(k)
	return nil
}

// Matches reports whether k was derived for the same QUIC version and DCID.
func (k *Keys) Matches(version Version, destConnId []byte) bool {
	if k == nil || k.version != version {
		return false
	}
	if k.dcidOverflow != nil {
		return bytes.Equal(k.dcidOverflow, destConnId)
	}
	return len(destConnId) == int(k.dcidLen) && bytes.Equal(k.dcidBuf[:k.dcidLen], destConnId)
}

func NewKeys(clientDstConnectionId []byte, version Version, newAead func(key []byte) (cipher.AEAD, error)) (keys *Keys, err error) {
	// https://datatracker.ietf.org/doc/html/rfc9001#name-keys
	if newAead == nil {
		newAead = newGCM
	}
	keys = keysPool.Get().(*Keys)
	keys.version = version
	keys.newAead = newAead
	if len(clientDstConnectionId) <= len(keys.dcidBuf) {
		copy(keys.dcidBuf[:], clientDstConnectionId)
		keys.dcidLen = uint8(len(clientDstConnectionId))
		keys.dcidOverflow = nil
	} else {
		keys.dcidLen = 0
		keys.dcidOverflow = bytes.Clone(clientDstConnectionId)
	}

	deriveInitialKeysSHA256(keys, clientDstConnectionId)
	if err = keys.initCiphers(); err != nil {
		_ = keys.Close()
		return nil, err
	}
	return keys, nil
}

func (k *Keys) initCiphers() (err error) {
	k.hpBlock, err = aes.NewCipher(k.headerProtectionKey)
	if err != nil {
		return err
	}
	k.aead, err = k.newAead(k.key)
	return err
}

// HeaderProtection_ encrypt/decrypt firstByte and packetNumber in place.
func (k *Keys) HeaderProtection_(sample []byte, longHeader bool, firstByte *byte, potentialPacketNumber []byte) (packetNumber []byte, err error) {
	block := k.hpBlock
	if block == nil {
		block, err = aes.NewCipher(k.headerProtectionKey)
		if err != nil {
			return nil, err
		}
		k.hpBlock = block
	}
	block.Encrypt(k.maskBuf[:], sample)
	// Encrypt/decrypt first byte.
	if longHeader {
		// Long header: 4 bits masked
		// High 4 bits are not protected.
		*firstByte ^= k.maskBuf[0] & 0x0f
	} else {
		// Short header: 5 bits masked
		// High 3 bits are not protected.
		*firstByte ^= k.maskBuf[0] & 0x1f
	}
	// The length of the Packet Number field is the value of this field plus one.
	packetNumberLength := int((*firstByte & 0b11) + 1)
	packetNumber = potentialPacketNumber[:packetNumberLength]

	// Encrypt/decrypt packet number.
	for i := range packetNumber {
		packetNumber[i] ^= k.maskBuf[1+i]
	}
	return packetNumber, nil
}

func (k *Keys) PayloadDecrypt(dst, ciphertext []byte, packetNumber []byte, header []byte) (plaintext []byte, err error) {
	// https://datatracker.ietf.org/doc/html/rfc9001#name-initial-secrets
	aead := k.aead
	if aead == nil {
		aead, err = k.newAead(k.key)
		if err != nil {
			return nil, err
		}
		k.aead = aead
	}
	// Keep k.iv immutable so derived Keys can be reused across multi-packet Initials.
	copy(k.nonceBuf[:], k.iv)
	for i := range packetNumber {
		k.nonceBuf[len(k.nonceBuf)-len(packetNumber)+i] ^= packetNumber[i]
	}
	plaintext, err = aead.Open(dst, k.nonceBuf[:], ciphertext, header)
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

// DecryptQuicWithKeys removes header protection and decrypts a QUIC Initial
// packet using pre-derived Keys.
func (k *Keys) DecryptQuic_(dst, header []byte, blockEnd int) (plaintext []byte, err error) {
	if blockEnd-len(header) < SampleSize {
		return nil, io.ErrUnexpectedEOF
	}
	// Sample 16B
	sample := header[len(header) : len(header)+SampleSize]

	// Decrypt header flag and packet number.
	packetNumber, err := k.HeaderProtection_(sample, true, &header[0], header[len(header)-MaxPacketNumberLength:])
	if err != nil {
		return nil, err
	}
	// RFC 9000 §17.2: reserved bits in Long Header MUST be 0 after unprotection.
	if header[0]&0x0c != 0 {
		return nil, ErrReservedBits
	}
	header = header[:len(header)-MaxPacketNumberLength+len(packetNumber)] // Correct header
	payload := header[len(header):blockEnd]                               // Correct payload

	return k.PayloadDecrypt(dst, payload, packetNumber, header)
}

func DecryptQuic_(dst, header []byte, blockEnd int, destConnId []byte) (plaintext []byte, err error) {
	_version := binary.BigEndian.Uint32(header[1:])
	version, err := ParseVersion(_version)
	if err != nil {
		return nil, err
	}
	keys, err := NewKeys(destConnId, version, newGCM)
	if err != nil {
		return nil, err
	}
	defer keys.Close()
	return keys.DecryptQuic_(dst, header, blockEnd)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
