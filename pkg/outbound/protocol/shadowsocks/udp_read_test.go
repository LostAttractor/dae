package shadowsocks

import (
	"bytes"
	"testing"

	"github.com/daeuniverse/dae/pkg/outbound/ciphers"
)

func TestUDPDecryptErasesPlaintext(t *testing.T) {
	conf := ciphers.AeadCiphersConf["aes-128-gcm"]
	key := bytes.Repeat([]byte{0x11}, conf.KeyLen)
	salt := bytes.Repeat([]byte{0x22}, conf.SaltLen)
	conn := &UdpConn{masterKey: key, cipherConf: conf}
	aead, err := CreateCipher(key, salt, conf)
	if err != nil {
		t.Fatal(err)
	}
	plain := append([]byte{1, 192, 0, 2, 1, 0, 53}, []byte("reply")...)
	for _, tc := range []struct {
		name    string
		plain   []byte
		dstSize int
		wantErr bool
		badTag  bool
	}{
		{name: "complete", plain: plain, dstSize: 5},
		{name: "short output", plain: plain, dstSize: 2, wantErr: true},
		{name: "invalid address", plain: []byte{0xff, 1, 2, 3}, wantErr: true},
		{name: "invalid tag", plain: plain, wantErr: true, badTag: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := aead.Seal(bytes.Clone(salt), make([]byte, aead.NonceSize()), tc.plain, nil)
			if tc.badTag {
				wire[len(wire)-1] ^= 1
			}
			// The receive pool commonly supplies spare capacity after the datagram.
			storage := append(wire, 0xab)
			dst := make([]byte, tc.dstSize)
			_, _, err := conn.decryptPacket(dst, storage[:len(wire)])
			if (err != nil) != tc.wantErr {
				t.Fatalf("decryptPacket error = %v", err)
			}
			if !bytes.Equal(storage[conf.SaltLen:conf.SaltLen+len(tc.plain)], make([]byte, len(tc.plain))) {
				t.Fatal("packet storage retained plaintext")
			}
			if storage[len(wire)] != 0xab {
				t.Fatal("modified bytes beyond the datagram")
			}
		})
	}
}
