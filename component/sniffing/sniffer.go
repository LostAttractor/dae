/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/daeuniverse/dae/component/sniffing/internal/quicutils"
	"github.com/daeuniverse/dae/pkg/outbound/pool"
)

const (
	streamSniffingMaxBytes         = 64 * 1024
	streamSniffReadChunk           = 4096
	packetSniffingMaxBufferedBytes = 64 * 1024
	packetSniffingMaxPackets       = 32
)

var closedDataReady = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

type Sniffer struct {
	// Stream
	stream  bool
	r       io.Reader
	ctx     context.Context
	cancel  func()
	pending <-chan streamReadResult
	tcpTLS  bool

	// Common
	sniffed   string
	buf       *bytes.Buffer
	dataReady chan struct{}
	dataError error
	readMu    sync.Mutex

	// Packet
	inlineData   [4][]byte
	data         [][]byte
	needMore     bool
	packetBytes  int
	packetCount  int
	packetRead   int
	packetLimit  bool
	quicNextRead int
	quicKeys     *quicutils.Keys
	quicCryptos  *quicutils.CryptoReassembler
	quicHTTP3    bool
}

// IsTLS reports whether TCP sniffing parsed a complete TLS ClientHello with
// either a valid SNI or no server name. Incomplete or malformed hellos do not
// establish a TLS identity for IP-scoped interception.
func (s *Sniffer) IsTLS() bool {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	return s.tcpTLS
}

// IsHTTP3 reports whether a complete QUIC ClientHello advertised the h3 ALPN.
// QUIC alone is not enough to identify HTTP: other applications share UDP ports.
func (s *Sniffer) IsHTTP3() bool {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	return s.quicHTTP3
}

type streamReadResult struct {
	data []byte
	err  error
}

func NewStreamSniffer(r io.Reader, timeout time.Duration) *Sniffer {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	buffer := pool.GetBytesBuffer()
	buffer.Grow(AssumedTlsClientHelloMaxLength)
	buffer.Reset()
	return &Sniffer{
		stream:    true,
		r:         r,
		buf:       buffer,
		dataReady: make(chan struct{}),
		ctx:       ctx,
		cancel:    cancel,
	}
}

func NewPacketSniffer(data []byte) *Sniffer {
	buffer := pool.GetBytesBuffer()
	if len(data) != 0 {
		buffer.Write(data)
	}
	s := &Sniffer{
		buf:       buffer,
		dataReady: closedDataReady,
	}
	s.inlineData[0] = buffer.Bytes()
	s.data = s.inlineData[:1]
	if len(data) != 0 {
		s.packetBytes = len(data)
		s.packetCount = 1
		s.packetLimit = len(data) > packetSniffingMaxBufferedBytes
	}
	return s
}

func (s *Sniffer) closeDataReadyLocked() {
	select {
	case <-s.dataReady:
	default:
		close(s.dataReady)
	}
}

type sniff func() (d string, err error)

func sniffGroup(sniffs ...sniff) (d string, err error) {
	for _, sniffer := range sniffs {
		d, err = sniffer()
		if err == nil {
			if d = NormalizeDomain(d); d == "" {
				return "", ErrNotFound
			}
			return d, nil
		}
		if err != ErrNotApplicable {
			return "", err
		}
	}
	return "", ErrNotApplicable
}

func (s *Sniffer) readStreamOnce(conn net.Conn, buf []byte) error {
	if s.dataError != nil {
		return s.dataError
	}
	if conn != nil {
		return s.readConnOnce(conn, buf)
	}

	if s.pending == nil {
		result := make(chan streamReadResult, 1)
		s.pending = result
		go func() {
			readBuf := make([]byte, streamSniffReadChunk)
			n, err := s.r.Read(readBuf)
			result <- streamReadResult{data: readBuf[:n], err: err}
		}()
	}
	select {
	case read := <-s.pending:
		s.pending = nil
		if len(read.data) > 0 {
			s.buf.Write(read.data)
		}
		s.dataError = read.err
		if read.err != nil && len(read.data) == 0 {
			return read.err
		}
		return nil
	case <-s.ctx.Done():
		return fmt.Errorf("%w: %w", ErrNotApplicable, context.DeadlineExceeded)
	}
}

func (s *Sniffer) readConnOnce(conn net.Conn, buf []byte) error {
	if err := s.ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrNotApplicable, context.DeadlineExceeded)
	}
	n, err := conn.Read(buf)
	if n > 0 {
		s.buf.Write(buf[:n])
	}
	if err != nil {
		if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
			if n > 0 {
				return nil
			}
			return fmt.Errorf("%w: %w", ErrNotApplicable, context.DeadlineExceeded)
		}
		s.dataError = err
		if n > 0 {
			return nil
		}
	}
	return err
}

func (s *Sniffer) SniffTcp() (d string, err error) {
	if s.sniffed != "" {
		return s.sniffed, nil
	}
	defer func() {
		if err == nil {
			s.sniffed = d
		}
	}()
	s.readMu.Lock()
	defer s.readMu.Unlock()
	defer s.closeDataReadyLocked()

	var conn net.Conn
	var readBuf []byte
	if s.stream {
		if c, ok := s.r.(net.Conn); ok {
			if err := s.ctx.Err(); err != nil {
				return "", fmt.Errorf("%w: %w", ErrNotApplicable, context.DeadlineExceeded)
			}
			deadline, _ := s.ctx.Deadline()
			if err := c.SetReadDeadline(deadline); err != nil {
				return "", fmt.Errorf("%w: set read deadline: %v", ErrNotApplicable, err)
			}
			defer func() {
				// The sniffing deadline must not affect normal reads or direct handoff.
				_ = c.SetReadDeadline(time.Time{})
			}()
			conn = c
			readBuf = pool.GetBuffer(streamSniffReadChunk)
			defer pool.PutBuffer(readBuf)
		}
	}

	var oerr error
	defer func() {
		if err != nil && oerr != nil {
			err = fmt.Errorf("%w: %w", oerr, err)
		}
	}()
	for {
		if s.stream {
			if err := s.readStreamOnce(conn, readBuf); err != nil {
				return "", err
			}
		}

		if s.buf.Len() == 0 {
			return "", ErrNotApplicable
		}

		d, err = sniffGroup(
			// Most sniffable traffic is TLS, thus we sniff it first.
			s.sniffTlsLocked,
			s.SniffHttp,
		)
		if errors.Is(err, ErrNeedMore) {
			if !s.stream || s.buf.Len() >= streamSniffingMaxBytes {
				return "", ErrNotFound
			}
			oerr = err
			continue
		}
		return d, err
	}
}

func (s *Sniffer) SniffUdp() (d string, isQuic bool, err error) {
	if s.sniffed != "" {
		return s.sniffed, s.quicNextRead != 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()

	s.closeDataReadyLocked()

	if s.packetBytes == 0 || s.packetLimit {
		return "", s.quicNextRead != 0, ErrNotApplicable
	}
	d, err = sniffGroup(s.sniffQuicLocked)
	if err == nil {
		s.sniffed = d
	}
	return d, s.quicNextRead != 0, err
}

func (s *Sniffer) AppendData(data []byte) {
	ori := s.buf.Len()
	s.buf.Write(data)
	s.AppendBorrowedData(s.buf.Bytes()[ori:])
}

// AppendBorrowedData retains data without copying. The caller lends exclusive
// access until sniffing and replay finish; Close does not release borrowed data.
func (s *Sniffer) AppendBorrowedData(data []byte) {
	s.needMore = false
	if !s.stream && (s.packetCount >= packetSniffingMaxPackets || s.packetBytes+len(data) > packetSniffingMaxBufferedBytes) {
		// Retain the triggering datagram so the caller can process it normally
		// after replaying earlier packets, then stop this sniffing session.
		s.packetLimit = true
	}
	s.data = append(s.data, data)
	s.packetBytes += len(data)
	s.packetCount++
}

func (s *Sniffer) Data() [][]byte {
	return s.data
}

func (s *Sniffer) NeedMore() bool {
	return s.needMore
}

func (s *Sniffer) Read(p []byte) (n int, err error) {
	<-s.dataReady

	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.pending != nil {
		read := <-s.pending
		s.pending = nil
		if len(read.data) > 0 {
			s.buf.Write(read.data)
		}
		s.dataError = read.err
	}

	if s.buf != nil {
		if s.buf.Len() > 0 {
			n, _ = s.buf.Read(p)
			if s.buf.Len() > 0 {
				return n, nil
			}
		}
		// Stream replay owns the buffer only until its last byte is read.
		// Packet Data still aliases it, so packet sniffers retain ownership.
		if s.stream {
			pool.PutBytesBuffer(s.buf)
			s.buf = nil
		}
		if n > 0 {
			return n, s.dataError
		}
	}
	if s.dataError != nil {
		return 0, s.dataError
	}
	if !s.stream {
		return 0, io.EOF
	}
	return s.r.Read(p)
}

func (s *Sniffer) Close() error {
	if s.cancel != nil {
		s.cancel()
	}
	conn, isConn := s.r.(net.Conn)
	if isConn {
		_ = conn.SetReadDeadline(time.Now())
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if isConn {
		_ = conn.SetReadDeadline(time.Time{})
	}
	// Packet replay only aliases buf; QUIC keys and reassembly are private to the sniffer.
	if s.quicKeys != nil {
		_ = s.quicKeys.Close()
		s.quicKeys = nil
	}
	quicutils.ReleaseCryptoReassembler(s.quicCryptos)
	s.quicCryptos = nil
	if s.pending == nil && s.buf != nil && s.buf.Len() == 0 {
		pool.PutBytesBuffer(s.buf)
		s.buf = nil
	}
	return nil
}
