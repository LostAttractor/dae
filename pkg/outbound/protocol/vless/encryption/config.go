// Package encryption implements the client side of Xray VLESS Encryption.
// Wire reference: https://github.com/XTLS/Xray-core/tree/v26.11.9/proxy/vless/encryption
package encryption

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"lukechampine.com/blake3"
)

type relay struct {
	x     *ecdh.PublicKey
	kem   *mlkem.EncapsulationKey768
	bytes []byte
	hash  [32]byte
}

type ticket struct {
	id    [16]byte
	pfs   [64]byte
	until time.Time
}

// Client belongs to one node. Only its current resumption ticket is shared by connections.
type Client struct {
	keys    []relay
	mode    string
	resume  bool
	padding []paddingStep
	ticket  atomic.Pointer[ticket]
}

type paddingStep struct{ chance, low, high int }

func (p paddingStep) sample() int {
	if rand.IntN(100) >= p.chance {
		return 0
	}
	return p.low + rand.IntN(1+p.high-p.low)
}

func Parse(raw string) (*Client, error) {
	if raw == "" || raw == "none" {
		return nil, nil
	}
	// Bound subscription-controlled key setup, hello allocation, and padding delays.
	if len(raw) > 32<<10 {
		return nil, errors.New("VLESS encryption config too long")
	}
	fields := strings.SplitN(raw, ".", 3+16+32+1)
	if len(fields) < 4 || fields[0] != "mlkem768x25519plus" {
		return nil, errors.New("unsupported VLESS encryption")
	}
	c := &Client{mode: fields[1], resume: fields[2] == "0rtt"}
	if c.mode != "native" && c.mode != "xorpub" && c.mode != "random" {
		return nil, errors.New("invalid VLESS encryption mode")
	}
	if !c.resume && fields[2] != "1rtt" {
		return nil, errors.New("invalid VLESS encryption handshake mode")
	}
	var total, delay int
	for _, field := range fields[3:] {
		if len(field) < 20 {
			parts := strings.Split(field, "-")
			if len(c.keys) != 0 || len(c.padding) >= 32 || len(parts) != 3 {
				return nil, errors.New("invalid VLESS encryption padding")
			}
			p, e1 := strconv.Atoi(parts[0])
			lo, e2 := strconv.Atoi(parts[1])
			hi, e3 := strconv.Atoi(parts[2])
			if e1 != nil || e2 != nil || e3 != nil || p < 0 || p > 100 || lo < 0 || hi < lo || hi > 65553 ||
				(len(c.padding) == 0 && (p != 100 || lo < 35)) {
				return nil, errors.New("invalid VLESS encryption padding range")
			}
			if len(c.padding)%2 == 0 {
				total += hi
			} else {
				delay += hi
			}
			if total > 65553 || delay > 60000 {
				return nil, errors.New("VLESS encryption padding exceeds limit")
			}
			c.padding = append(c.padding, paddingStep{p, lo, hi})
			continue
		}
		if len(c.keys) >= 16 {
			return nil, errors.New("too many VLESS encryption relay keys")
		}
		key, err := base64.RawURLEncoding.Strict().DecodeString(field)
		if err != nil {
			return nil, errors.New("invalid VLESS encryption public key encoding")
		}
		r := relay{bytes: key, hash: blake3.Sum256(key)}
		switch len(key) {
		case 32:
			r.x, err = ecdh.X25519().NewPublicKey(key)
		case mlkem.EncapsulationKeySize768:
			r.kem, err = mlkem.NewEncapsulationKey768(key)
		default:
			return nil, errors.New("invalid VLESS encryption public key length")
		}
		if err != nil {
			return nil, err
		}
		c.keys = append(c.keys, r)
	}
	if len(c.keys) == 0 {
		return nil, errors.New("VLESS encryption requires a public key")
	}
	if c.padding == nil {
		c.padding = []paddingStep{{100, 111, 1111}, {75, 0, 111}, {50, 0, 3333}}
	}
	return c, nil
}
