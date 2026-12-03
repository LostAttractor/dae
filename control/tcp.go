/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/sniffing"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/protocol"
)

// prepareTCPRelay owns connection setup through sniffing, routing, and dialing.
// A non-nil result transfers connection ownership to tcpRelay.run.
func (c *ControlPlane) prepareTCPRelay(setupCtx context.Context, lConn net.Conn, routingResult *routingResult) (relay *tcpRelay, err error) {
	// Runtime has consumed the handoff and selected its owning generation.
	src, dst := lConn.RemoteAddr().(*net.TCPAddr).AddrPort(), lConn.LocalAddr().(*net.TCPAddr).AddrPort()
	src = common.ConvergeAddrPort(src)
	dst = common.ConvergeAddrPort(dst)
	if dst.Port() == 53 && routingResult.Must == 0 {
		dst = scopedDNSDestination(dst, routingResult.Ifindex, true)
		c.domainActivity().observe(dst.Addr(), "", time.Now())
		observe := c.domainActivity().connection(dst.Addr(), "")
		lConn = &activityConn{lConn, observe}
		return &tcpRelay{
			lConn: sniffing.NewConnSniffer(lConn, 0), dst: dst,
			custom: func() error { return c.serveDNSTCP(lConn, src, dst, *routingResult) },
		}, nil
	}

	routeLease, err := c.deviceRoutes.acquire(routingResult)
	if err != nil {
		setTCPResetOnClose(lConn)
		_ = lConn.Close()
		return nil, err
	}
	setupCtx, cancelSetup := context.WithCancel(setupCtx)
	defer cancelSetup()
	stopRoute := watchAbort(nil, nil, routeLease, func() {
		setTCPResetOnClose(lConn)
		cancelSetup()
		_ = lConn.Close()
	})
	defer stopRoute()

	// Cancellation owns the accepted connection until setup hands it to the relay.
	sniffingTimeout := c.sniffingTimeout
	if sniffingTimeout <= 0 && routingResult.CaptureFlags&captureHTTP != 0 {
		sniffingTimeout = time.Second
	}
	sniffer := sniffing.NewConnSniffer(lConn, sniffingTimeout)
	stopClose := context.AfterFunc(setupCtx, func() { _ = lConn.Close() })
	defer func() {
		if relay == nil {
			stopClose()
			_ = sniffer.Close()
		} else if !stopClose() {
			_ = sniffer.Close()
			closeInBackground(relay.rConn)
			relay.mitm.Release()
			if relay.observeHub != nil && relay.observeFlowID != 0 {
				relay.observeHub.CloseUserspaceFlow(relay.observeFlowID, relay.prefix, 0, "error")
			}
			relay = nil
			err = setupCtx.Err()
		}
	}()

	domain, err := sniffer.SniffTcp()
	observedAt := time.Now()
	// EOF before the first payload only closes the upload. Keep it for the
	// relay to forward after selecting a route without a sniffed hostname.
	if err != nil && !errors.Is(err, io.EOF) && !sniffing.IsSniffingError(err) {
		c.domainActivity().observe(dst.Addr(), domain, observedAt)
		// We ignore lConn errors or temporary network errors
		if _, ok := errors.AsType[net.Error](err); ok {
			return nil, nil
		}
		return nil, fmt.Errorf("sniff TCP destination: %w", err)
	}
	observe := c.domainActivity().connection(dst.Addr(), domain)
	sniffer = &activitySniffer{sniffer, observe}

	host := domain
	if host == "" && sniffer.IsTLS() {
		host = dst.Addr().String()
	}

	// Select the route and any MITM plan using the sniffed identity.
	networkType := common.NetworkType{
		L4Proto:   consts.L4ProtoStr_TCP,
		IpVersion: consts.IpVersionStrFromAddr(dst.Addr()),
	}
	param := &RouteParam{routingResult: routingResult, networkType: networkType, Domain: domain, Src: src, Dest: dst}
	dialOption, intercepted, err := c.prepareHTTPRoute(setupCtx, host, param)
	// Activity renews the destination's DNS evidence; failed attempts count.
	c.domainActivity().observe(dst.Addr(), domain, observedAt)
	if blocked, ok := errors.AsType[*routeBlocked](err); ok {
		c.logBlocked(src, dst, domain, networkType.String(), routingResult, blocked)
		hub := c.observeHub()
		if session := hub.currentFlowSession(); session != nil {
			flow := c.buildUserspaceFlowRecord("tcp", src, dst, domain, routingResult, nil, false, true)
			hub.openUserspaceFlow(flow, session)
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if intercepted != nil {
		var policyLease *netproxy.Lease
		if dialOption != nil {
			policyLease = dialOption.PolicyLease
		}
		hub := c.observeHub()
		var flowID uint64
		session := hub.currentFlowSession()
		if session != nil {
			flow := c.buildUserspaceFlowRecord("tcp", src, dst, host, routingResult, dialOption, true, false)
			if sniffer.IsTLS() && domain != "" {
				flow.SNI = domain
			}
			flowID = hub.openUserspaceFlow(flow, session)
			if dialOption != nil && dialOption.DialTarget != "" {
				hub.SetFlowDialTarget(flowID, dialOption.DialTarget)
			}
		}
		ingressID := flowID
		if ingressID == 0 {
			ingressID = hub.diagnosticFlowID()
		}
		return &tcpRelay{
			lConn: sniffer, src: src, dst: dst, domain: host,
			activity:       observe,
			mitm:           intercepted,
			deviceMAC:      routingResult.Mac,
			sourceOrigin:   routingResult.sourceOrigin(),
			routeLease:     routeLease,
			policyLease:    policyLease,
			observeHub:     hub,
			observeSession: session,
			observeFlowID:  flowID,
			ingressMeta:    c.buildIngressMeta(ingressID, routingResult),
		}, nil
	}

	// Ordinary relays establish their outbound before leaving the setup phase.
	statsPath, noConnectivityFallback := dialOption.trafficAttribution()
	upstream := newUpstreamDial(dialOption)
	upstream.route = routeLease
	upstream.abort = func() {
		setTCPResetOnClose(lConn)
		_ = lConn.Close()
	}
	c.logDial(src, dst, domain, dialOption, dialOption.NetworkType.String(), routingResult)
	var prefix uint64
	dialStarted := time.Now()
	rConn, err := upstream.establishUpstream(setupCtx, func(ctx context.Context) (net.Conn, error) {
		conn, err := dialOption.dialerForConnection().DialContext(ctx, "tcp", dialOption.DialTarget)
		if err != nil || dialOption.Direct {
			return conn, err
		}
		// Proxy protocols defer their request header to the first write.
		// Send the sniffed payload as that write before both copy directions
		// start, so an early upstream read cannot flush the header alone.
		err = protocol.Handshake(ctx, conn, func() error {
			n, err := sniffer.WriteBufferedTo(conn)
			prefix = uint64(n)
			return err
		})
		if err != nil {
			return nil, err
		}
		return conn, nil
	})
	dialMS := float64(time.Since(dialStarted)) / float64(time.Millisecond)
	if err != nil {
		if cause := connectionAbortCause(dialOption.PolicyLease, routeLease); cause != nil {
			return nil, cause
		}
		if !recordDataPlaneError(dialOption.Dialer, statsPath, err) {
			if ctxErr := setupCtx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return nil, nil
		}
		hub := c.observeHub()
		if session := hub.currentFlowSession(); session != nil {
			flow := c.buildUserspaceFlowRecord("tcp", src, dst, domain, routingResult, dialOption, false, false)
			if sniffer.IsTLS() && domain != "" {
				flow.SNI = domain
			}
			flow.DialMS = dialMS
			flow.DurationMS = int64(dialMS)
			flow.CloseReason = "error"
			flow.Error = redactObserveError(err)
			hub.recordFailedUserspaceFlow(flow, session)
		}
		return nil, fmt.Errorf("connect TCP outbound %q via %q for %q: %w", dialOption.Outbound.Name, dialOption.Dialer.Name, domain, err)
	}

	hub := c.observeHub()
	var flowID uint64
	session := hub.currentFlowSession()
	if session != nil {
		flow := c.buildUserspaceFlowRecord("tcp", src, dst, domain, routingResult, dialOption, false, false)
		if sniffer.IsTLS() && domain != "" {
			flow.SNI = domain
		}
		flow.DialMS = dialMS
		flow.UploadBytes = prefix
		flowID = hub.openUserspaceFlow(flow, session)
		if dialOption != nil && dialOption.DialTarget != "" {
			hub.SetFlowDialTarget(flowID, dialOption.DialTarget)
		}
	}
	relay = &tcpRelay{
		activity:       observe,
		lConn:          sniffer,
		rConn:          rConn,
		dialer:         dialOption.Dialer,
		statsPath:      statsPath,
		deviceMAC:      routingResult.Mac,
		fallback:       noConnectivityFallback,
		policyLease:    dialOption.PolicyLease,
		routeLease:     routeLease,
		dst:            dst,
		domain:         domain,
		prefix:         prefix,
		observeHub:     hub,
		observeSession: session,
		observeFlowID:  flowID,
	}
	if prefix > 0 {
		observe()
	}
	if dialOption.Direct {
		relay.outboundOrigin = netproxy.OriginTarget
	}
	relay.direct = dialOption.Direct
	if c.core.bpf.Runtime != nil {
		relay.monitor = &c.core.bpf.tcpMonitor
	}
	return relay, nil
}
