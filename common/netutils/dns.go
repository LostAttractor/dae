/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package netutils

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/dnswire"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/pool"
	dnsmessage "github.com/miekg/dns"
)

var (
	ErrBadDnsAns      = dnswire.ErrBadDnsAns
	ErrBadDnsResponse = dnswire.ErrBadDnsResponse
)

func CheckDnsMessageSize(size int) error {
	return dnswire.CheckMessageSize(size)
}

func UnpackDnsMessage(payload []byte, msg *dnsmessage.Msg) error {
	return dnswire.UnpackMessage(payload, msg)
}

// ValidateDnsResponse validates a response against the query sent on the wire.
// Error responses are allowed to omit the question section; restore it so
// response routing can still identify the original lookup.
func ValidateDnsResponse(query, response *dnsmessage.Msg, expectedId uint16) error {
	return dnswire.ValidateResponse(query, response, expectedId)
}

func ValidateDnsResponseAllowEmptyQuestion(query, response *dnsmessage.Msg, expectedId uint16) error {
	return dnswire.ValidateResponseAllowEmptyQuestion(query, response, expectedId)
}

func closeConnAsync(conn net.Conn) {
	if conn != nil {
		go func() { _ = conn.Close() }()
	}
}

func ResolveStream(stream io.ReadWriter, msg *dnsmessage.Msg) error {
	return resolveStream(stream, msg, false)
}

// ResolveStreamFiltered ignores malformed or unrelated complete frames until a
// matching response arrives. The caller owns cancellation and closes the stream.
func ResolveStreamFiltered(stream io.ReadWriter, msg *dnsmessage.Msg) error {
	return resolveStream(stream, msg, true)
}

func resolveStream(stream io.ReadWriter, msg *dnsmessage.Msg, skipInvalid bool) error {
	query := msg.Copy()
	data, err := msg.Pack()
	if err != nil {
		return fmt.Errorf("pack DNS packet: %w", err)
	}
	if err := CheckDnsMessageSize(len(data)); err != nil {
		return err
	}
	if err := WriteDNSFrame(stream, data); err != nil {
		return fmt.Errorf("failed to write DNS req: %w", err)
	}

	for {
		wire, err := readDNSFrame(stream, pool.GetBuffer)
		if err != nil {
			pool.PutBuffer(wire)
			return err
		}
		var response dnsmessage.Msg
		err = UnpackDnsMessage(wire, &response)
		pool.PutBuffer(wire)
		if err == nil {
			err = ValidateDnsResponseAllowEmptyQuestion(query, &response, query.Id)
		}
		if err != nil {
			if skipInvalid {
				continue
			}
			return err
		}
		*msg = response
		return nil
	}
}

func ResolveUDP(ctx context.Context, conn net.Conn, msg *dnsmessage.Msg) error {
	return resolveUDP(ctx, conn, msg, consts.DefaultDNSRetryInterval, consts.DefaultDNSTimeout)
}

func resolveUDP(ctx context.Context, conn net.Conn, msg *dnsmessage.Msg, retryInterval, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		closeConnAsync(conn)
		return err
	}
	query := msg.Copy()
	data, err := msg.Pack()
	if err != nil {
		return fmt.Errorf("pack DNS packet: %w", err)
	}
	if err := CheckDnsMessageSize(len(data)); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	success := false
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		stopClose()
		if !success {
			closeConnAsync(conn)
		}
	}()
	recvCh := make(chan error, 1)
	var response dnsmessage.Msg
	// The read goroutine owns the buffer and returns it only after Read exits.
	// On cancellation the caller may return before a blocking Close completes.
	respBuf := pool.GetBuffer(consts.MaxDnsMessageSize + 1)
	go func() {
		defer pool.PutBuffer(respBuf)
		for {
			n, err := conn.Read(respBuf)
			if err != nil {
				recvCh <- err
				return
			}
			if n > consts.MaxDnsMessageSize {
				continue
			}
			var resp dnsmessage.Msg
			if err := UnpackDnsMessage(respBuf[:n], &resp); err != nil {
				continue
			}
			if err := ValidateDnsResponse(query, &resp, query.Id); err != nil {
				continue
			}
			response = resp
			recvCh <- nil
			return
		}
	}()
	commitResult := func(err error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err != nil {
			return err
		}
		*msg = response
		success = true
		return nil
	}
	pollResult := func() (bool, error) {
		select {
		case err := <-recvCh:
			return true, commitResult(err)
		default:
			return false, nil
		}
	}
	attempts := consts.DefaultDNSRetryCount
	if msg.Opcode != dnsmessage.OpcodeQuery && msg.Opcode != dnsmessage.OpcodeNotify {
		attempts = 1
	}
	for i := 0; i < attempts; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := conn.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// A previous retry may already have produced a valid response.
			// Commit it instead of losing it to a later write failure.
			if received, resultErr := pollResult(); received {
				return resultErr
			}
			return err
		}
		// Prefer an already validated response over a retry timer that is also ready.
		if received, err := pollResult(); received {
			return err
		}

		wait := retryInterval
		if attempts == 1 {
			wait = timeout
		}
		select {
		case err := <-recvCh:
			return commitResult(err)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
			// The response send may have raced with timer delivery.
			if received, err := pollResult(); received {
				return err
			}
		}
	}
	// Give a response concurrent with the final timer one last chance to win.
	if received, err := pollResult(); received {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fmt.Errorf("DNS query timed out after %d attempts: %w", attempts, context.DeadlineExceeded)
}

// ResolveNetipContext resolves address records with caller-controlled cancellation.
// DNS response codes other than NOERROR and NXDOMAIN are returned as errors.
// Canceling ctx also closes an established DNS connection, so a health-check
// goroutine cannot remain stuck in a TCP/UDP read while its dialer is closing.
func ResolveNetipContext(ctx context.Context, d netproxy.Dialer, dns netip.AddrPort, host string, typ uint16, network string) (addrs []netip.Addr, err error) {
	resources, err := resolveContext(ctx, d, dns, host, typ, network)
	if err != nil {
		return nil, err
	}
	for _, ans := range resources {
		if ans.Header().Rrtype != typ {
			continue
		}
		var (
			ip  netip.Addr
			okk bool
		)
		switch typ {
		case dnsmessage.TypeA:
			a, ok := ans.(*dnsmessage.A)
			if !ok {
				return nil, ErrBadDnsAns
			}
			ip, okk = netip.AddrFromSlice(a.A)
		case dnsmessage.TypeAAAA:
			a, ok := ans.(*dnsmessage.AAAA)
			if !ok {
				return nil, ErrBadDnsAns
			}
			ip, okk = netip.AddrFromSlice(a.AAAA)
		}
		if !okk {
			continue
		}
		addrs = append(addrs, ip)
	}
	return addrs, nil
}

func resolveContext(ctx context.Context, dialer netproxy.Dialer, server netip.AddrPort, host string, typ uint16, network string) (ans []dnsmessage.RR, err error) {
	var msg dnsmessage.Msg
	msg.SetQuestion(dnsmessage.CanonicalName(host), typ)

	conn, err := dialer.DialContext(ctx, network, server.String())
	if err != nil {
		return nil, err
	}
	var closeOnce sync.Once
	closeConn := func() { closeOnce.Do(func() { closeConnAsync(conn) }) }
	defer closeConn()
	stopClose := context.AfterFunc(ctx, closeConn)
	defer stopClose()

	result := make(chan error, 1)
	request := msg.Copy()
	go func() {
		if network == "tcp" {
			result <- ResolveStream(conn, request)
		} else {
			result <- ResolveUDP(ctx, conn, request)
		}
	}()
	select {
	case err = <-result:
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if err != nil {
			return nil, err
		}
		msg = *request
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	switch msg.Rcode {
	case dnsmessage.RcodeSuccess, dnsmessage.RcodeNameError:
	default:
		return nil, fmt.Errorf("dns rcode %s (%d)", cmp.Or(dnsmessage.RcodeToString[msg.Rcode], "unknown"), msg.Rcode)
	}
	return msg.Answer, nil
}
