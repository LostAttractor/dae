// SPDX-License-Identifier: AGPL-3.0-only

package benchfixture

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/url"
	"sync"
	"testing"

	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/internal/testutil"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/shadowsocks_2022/ss2022test"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/socks5"
	"github.com/daeuniverse/dae/pkg/outbound/transport/singmux"
	"github.com/daeuniverse/dae/pkg/outbound/transport/singmux/smuxtest"
)

// SS2022TCP serves one allowed benchmark destination with the SS2022 test peer.
func SS2022TCP(t testing.TB, target string) outbound.NodeDescriptor {
	t.Helper()
	key := bytes.Repeat([]byte{7}, ss2022test.KeySize)
	address := testutil.ServeTCP(t, "127.0.0.1", func(raw net.Conn) {
		conn, requested, err := ss2022test.Accept(raw, key)
		if err != nil {
			return
		}
		switch requested {
		case target:
			relayTCP(t.Context(), conn, target)
		case "sp.mux.sing-box.arpa:444":
			serveSS2022Smux(t.Context(), conn, target)
		}
	})
	link := url.URL{
		Scheme: "ss",
		User:   url.UserPassword(ss2022test.Method, base64.StdEncoding.EncodeToString(key)),
		Host:   address,
	}
	return outbound.NodeDescriptor{Link: link.String()}
}

func relayTCP(ctx context.Context, conn net.Conn, target string) {
	var d net.Dialer
	upstream, err := d.DialContext(ctx, "tcp4", target)
	if err != nil {
		return
	}
	var sender sync.WaitGroup
	sender.Go(func() {
		_, _ = io.Copy(upstream, conn)
		_ = upstream.Close()
	})
	_, _ = io.Copy(conn, upstream)
	_ = conn.Close()
	_ = upstream.Close()
	sender.Wait()
}

func serveSS2022Smux(ctx context.Context, conn net.Conn, target string) {
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil ||
		header != [2]byte{singmux.Version0, byte(singmux.ProtocolSmux)} {
		return
	}
	session := smuxtest.Server(conn)
	var workers sync.WaitGroup
	defer func() { _ = session.Close(); workers.Wait() }()
	for {
		stream, err := session.Accept()
		if err != nil {
			return
		}
		workers.Go(func() {
			defer stream.Close()
			var flags uint16
			if err := binary.Read(stream, binary.BigEndian, &flags); err != nil || flags != 0 {
				return
			}
			addr, err := socks5.ReadAddr(stream)
			if err != nil || addr.String() != target {
				return
			}
			if _, err := stream.Write([]byte{0}); err == nil {
				relayTCP(ctx, stream, target)
			}
		})
	}
}
