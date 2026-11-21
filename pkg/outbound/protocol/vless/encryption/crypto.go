package encryption

import (
	"crypto/aes"
	"crypto/cipher"

	"github.com/daeuniverse/dae/pkg/outbound/ciphers"
	"github.com/daeuniverse/dae/pkg/outbound/common"
	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

type sequence struct {
	cipher.AEAD
	nonce [12]byte
}

var maxNonce = [12]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

const aes256GCM = "AES-256-GCM"

// RecordCipherName identifies the native record cipher selected on this device.
func RecordCipherName() string {
	if ciphers.HasAESGCMHardwareSupport {
		return aes256GCM
	}
	return "ChaCha20-Poly1305"
}

func newSequence(context, secret []byte) *sequence {
	var key [32]byte
	blake3.DeriveKey(key[:], string(context), secret)
	var a cipher.AEAD
	if RecordCipherName() == aes256GCM {
		block, _ := aes.NewCipher(key[:])
		a, _ = cipher.NewGCM(block)
	} else {
		a, _ = chacha20poly1305.New(key[:])
	}
	return &sequence{AEAD: a}
}

func (s *sequence) next() []byte {
	common.BytesIncBigEndian(s.nonce[:])
	return s.nonce[:]
}

func newMask(secret, iv []byte) cipher.Stream {
	var key [32]byte
	blake3.DeriveKey(key[:], "VLESS", secret)
	b, _ := aes.NewCipher(key[:])
	return cipher.NewCTR(b, iv)
}
