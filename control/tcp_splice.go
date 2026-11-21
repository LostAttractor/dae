// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"fmt"
	"net"

	"github.com/daeuniverse/dae/component/sniffing"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

// Enable both directions together, before either worker consumes data.
func (p *tcpCopyPair) enableSplice(activity func()) {
	left, ok := unwrapSniffer(p.endpoints[0].conn).(*net.TCPConn)
	right := netproxy.NativeTCPConn(p.endpoints[1].conn)
	if !ok || right == nil {
		return
	}
	upload, err := tcpWriteCounter(right)
	if err != nil {
		return
	}
	download, err := tcpWriteCounter(left)
	if err != nil {
		return
	}
	p.native = [2]*net.TCPConn{left, right}
	p.progress.directions[0].read = upload
	p.progress.directions[1].read = download
	p.progress.activity = activity // Native copies bypass the activity sniffer.
}

func copyNativeTCP(dst, src *net.TCPConn, original net.Conn) (uint64, error) {
	var prefix int64
	if sniffer, ok := original.(sniffing.ConnSnifferInterface); ok {
		var err error
		prefix, err = sniffer.WriteBufferedTo(dst)
		if err != nil {
			return uint64(prefix), err
		}
	}
	// TCPConn.ReadFrom enters splice directly for TCP-to-TCP copies.
	n, err := dst.ReadFrom(src)
	return uint64(prefix + n), err
}

// nativeCopyFailure attributes a plain closed-socket error to local cleanup when
// an owner abort or our own close caused it.
func (p *tcpCopyPair) nativeCopyFailure(err error, index int) error {
	if err == nil {
		return nil
	}
	origin := netproxy.FailureOrigin("")
	if plainClosedError(err) && (p.endpoints[0].closed.Load() || p.endpoints[1].closed.Load() || p.abortCause() != nil) {
		origin = netproxy.OriginLocalCleanup
	}
	direction := "upload"
	if index == 1 {
		direction = "download"
	}
	return netproxy.WrapFailure(fmt.Errorf("TCP %s: %w", direction, err), netproxy.Failure{Origin: origin, Scope: netproxy.ScopeOperation})
}
