package v2ray

import (
	"fmt"

	"github.com/daeuniverse/dae/pkg/outbound/ciphers"
	"github.com/daeuniverse/dae/pkg/outbound/dialer"
)

var hasAESGCMHardwareSupport = ciphers.HasAESGCMHardwareSupport

func getAutoCipher() string {
	if hasAESGCMHardwareSupport {
		return "aes-128-gcm"
	}
	return "chacha20-poly1305"
}

// AEAD request headers (alterID=0) and body encryption are separate choices.
// This client implements the two AEAD body ciphers, not none/zero bodies.
func (s *V2Ray) dataCipher() (string, error) {
	if s.Protocol == "vless" {
		if s.Encryption != "" && s.Encryption != "none" {
			return "", fmt.Errorf("%w: unsupported VLESS encryption %q", dialer.UnexpectedFieldErr, s.Encryption)
		}
		return "", nil
	}
	if s.Aid != "" && s.Aid != "0" {
		return "", fmt.Errorf("%w: VMess alterID must be 0 for AEAD request headers", dialer.UnexpectedFieldErr)
	}
	switch s.Cipher {
	case "", "auto":
		return getAutoCipher(), nil
	case "aes-128-gcm", "chacha20-poly1305":
		return s.Cipher, nil
	default:
		return "", fmt.Errorf("%w: unsupported VMess cipher %q", dialer.UnexpectedFieldErr, s.Cipher)
	}
}
