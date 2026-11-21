// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// tcpWriteCounter is probed before relay writes and retired before CloseWrite.
// RawConn keeps the descriptor alive for the duration of each sample.
func tcpWriteCounter(conn *net.TCPConn) (func() (uint64, error), error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var baseline uint64
	var probeErr error
	err = raw.Control(func(fd uintptr) { baseline, probeErr = tcpWriteBaseline(int(fd)) })
	if err := cmp.Or(err, probeErr); err != nil {
		return nil, err
	}

	return func() (uint64, error) {
		var count uint64
		var sampleErr error
		err := raw.Control(func(fd uintptr) { count, sampleErr = tcpPayloadWritten(int(fd), baseline) })
		return count, cmp.Or(err, sampleErr)
	}, nil
}

func tcpHasPendingWrites(info *unix.TCPInfo) bool {
	return info.Unacked != 0 || info.Notsent_bytes != 0
}

func tcpWriteBaseline(fd int) (uint64, error) {
	protocol, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
	if err != nil {
		return 0, err
	}
	if protocol != unix.IPPROTO_TCP {
		return 0, errors.New("payload counter requires native TCP")
	}
	info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil {
		return 0, err
	}
	// A deferred Fast Open socket can have an empty queue before its SYN.
	if info.State != unix.BPF_TCP_ESTABLISHED && info.State != unix.BPF_TCP_CLOSE_WAIT {
		return 0, errors.New("TCP write half must be established")
	}
	queued, err := unix.IoctlGetInt(fd, unix.SIOCOUTQ)
	if err != nil {
		return 0, err
	}
	// The queue can drain after TCP_INFO. Its ACK count is a baseline only
	// if writes were already settled in that snapshot.
	if tcpHasPendingWrites(info) || queued != 0 {
		return 0, errors.New("TCP socket already has pending writes")
	}
	return info.Bytes_acked, nil
}

func tcpPayloadWritten(fd int, baseline uint64) (uint64, error) {
	info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil {
		return 0, err
	}
	if info.Bytes_acked < baseline {
		return 0, fmt.Errorf("TCP acknowledged bytes %d below baseline %d", info.Bytes_acked, baseline)
	}
	acked := info.Bytes_acked - baseline
	if !tcpHasPendingWrites(info) {
		return acked, nil
	}
	// An ACK between reads can undercount, but cannot count a byte twice.
	queued, err := unix.IoctlGetInt(fd, unix.SIOCOUTQ)
	if err != nil {
		return 0, err
	}
	if int32(queued) < 0 { // Linux returns a signed 32-bit queue length.
		return 0, fmt.Errorf("invalid TCP write queue length %d", int32(queued))
	}
	return acked + uint64(queued), nil
}
