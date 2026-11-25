// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
)

func TestLegacyFlows(t *testing.T) {
	for _, profile := range []string{"ss", "ss-stream", "ssr", "vmess"} {
		for _, download := range []bool{false, true} {
			direction := "encrypt"
			if download {
				direction = "decrypt"
			}
			t.Run(profile+"/"+direction, func(t *testing.T) {
				run, closeFlow, err := NewLegacyFlow(profile, download)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(closeFlow)
				blocks := 2
				if profile == "vmess" && !download {
					blocks += legacyVMessBlocksPerSession
				}
				for range blocks {
					if n, err := run(t.Context()); err != nil || n != legacyBlockSize {
						t.Fatalf("copied %d bytes, %v", n, err)
					}
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if n, err := run(ctx); n != 0 || !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled flow copied %d bytes, %v", n, err)
				}
				closeFlow()
				if n, err := run(t.Context()); n != 0 || !errors.Is(err, net.ErrClosed) {
					t.Fatalf("closed flow copied %d bytes, %v", n, err)
				}
			})
		}
	}
}

func TestLegacyAuthenticatedReplayRejectsCorruption(t *testing.T) {
	for _, profile := range []string{"ss", "ssr", "vmess"} {
		t.Run(profile, func(t *testing.T) {
			session, err := newLegacySession(profile)
			if err != nil {
				t.Fatal(err)
			}
			payload := bytes.Repeat([]byte{1, 2, 3}, legacyCopySize)
			scratch := make([]byte, legacyCopySize)
			wire, err := legacyFixture(session, payload, scratch)
			if err != nil {
				t.Fatal(err)
			}
			index := len(wire) - 1
			if profile == "vmess" {
				// VMess may end with padding outside the authenticated ciphertext.
				index = 2
			}
			wire[index] ^= 1
			reader, err := session(&memoryConn{Reader: bytes.NewReader(wire), Writer: io.Discard})
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			if _, err := copyLegacy(io.Discard, reader, scratch); err == nil {
				t.Fatal("invalid authenticated record was accepted")
			}
		})
	}
}
