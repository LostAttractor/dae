// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
)

// DialPacketContext opens an upstream packet connection using the selected
// outbound and returns its destination address. The host owns the returned
// connection. Implementations must honor ctx and preserve datagram boundaries.
type DialPacketContext func(context.Context, string) (net.PacketConn, net.Addr, error)

// ServePacketConn serves HTTP/3 connections on an intercepted UDP association.
// Both original flow addresses are required. conn must exclusively carry packets
// from flow.Source to flow.Destination; cross-association migration is not supported.
// The caller expires idle
// associations by closing conn. Intercepted requests use HTTP/3 upstream;
// auxiliary plugin HTTP requests use their TCP planner, with no implicit UDP-to-TCP fallback.
func (h *Host) ServePacketConn(conn net.PacketConn, flow plugin.Flow, plan UpstreamPlanner, packetPlan UpstreamPlanner) error {
	return h.ServePacketConnContext(context.Background(), conn, flow, plan, packetPlan)
}

func (h *Host) ServePacketConnContext(ctx context.Context, conn net.PacketConn, flow plugin.Flow, plan UpstreamPlanner, packetPlan UpstreamPlanner) error {
	admission, err := h.Admit()
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer admission.Release()
	return admission.ServePacketConnContext(ctx, conn, flow, plan, packetPlan)
}

func (a *Admission) ServePacketConn(conn net.PacketConn, flow plugin.Flow, plan UpstreamPlanner, packetPlan UpstreamPlanner) error {
	return a.ServePacketConnContext(context.Background(), conn, flow, plan, packetPlan)
}

func (a *Admission) ServePacketConnContext(parentCtx context.Context, conn net.PacketConn, flow plugin.Flow, plan UpstreamPlanner, packetPlan UpstreamPlanner) error {
	h := a.host
	if h == nil {
		_ = conn.Close()
		return net.ErrClosed
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if err := h.track(conn); err != nil {
		_ = conn.Close()
		return err
	}
	defer h.untrack(conn)
	if h.options.Authority == nil {
		return errors.New("mitm: HTTP/3 requires a CA")
	}
	if packetPlan == nil || plan == nil {
		return errors.New("mitm: HTTP/3 requires TCP and packet planners")
	}
	if !flow.Source.IsValid() || !flow.Destination.IsValid() {
		return errors.New("mitm: HTTP/3 requires the original source and destination")
	}
	ingress, hasIngress := IngressMetaFromContext(parentCtx)
	cfg := h.interceptionTLSConfigForMeta(flow, keylog.ConnMeta{
		FlowID: ingress.FlowID,
		Host:   flow.Host,
		Peer:   flow.Source.String(),
	})
	cfg.MinVersion = tls.VersionTLS13
	cfg.NextProtos = []string{http3.NextProtoH3}
	transport := &quic.Transport{
		Conn: conn,
		ConnContext: func(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
			peer, err := netip.ParseAddrPort(info.RemoteAddr.String())
			if err != nil || peer.Addr().Unmap() != flow.Source.Addr().Unmap() || peer.Port() != flow.Source.Port() {
				return nil, errors.New("mitm: QUIC peer differs from intercepted source")
			}
			if hasIngress {
				ctx = WithIngressMeta(ctx, ingress)
			}
			return plugin.WithIDs(ctx, strconv.FormatUint(serial.Add(1), 10), ""), nil
		},
	}
	defer transport.Close()
	listener, err := transport.Listen(cfg, &quic.Config{
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIdleTimeout:       90 * time.Second,
		MaxIncomingStreams:   64,
		Allow0RTT:            false,
	})
	if err != nil {
		return fmt.Errorf("mitm QUIC listener: %w", err)
	}
	defer listener.Close()
	var connections sync.WaitGroup
	defer connections.Wait()
	// ReverseProxy uses net/http's server context to decide whether a body
	// copy failure must panic with ErrAbortHandler. quic-go supplies its own
	// server key only; without this compatibility context ReverseProxy takes
	// its legacy non-server path and returns a truncated response normally.
	base := new(http.Server)
	server := &http3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Context().Value(http3HandlerKey{}).(http.Handler).ServeHTTP(w, r)
		}),
		MaxHeaderBytes: 1 << 20,
		IdleTimeout:    90 * time.Second,
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			ctx = context.WithValue(ctx, http3ConnectionKey{}, conn)
			connID, _ := plugin.IDs(ctx)
			upstream := h.connectionTransportWithKeyLog("https", flow, packetPlan, true, keylog.ConnMeta{
				FlowID: ingress.FlowID,
				ConnID: connID,
				Host:   flow.Host,
				Peer:   flow.Destination.String(),
			})
			auxiliary := h.plannedTransport(plan, false)
			handler := h.handlerForFlow("https", flow, upstream, &http.Client{Transport: auxiliary})
			connections.Go(func() {
				<-conn.Context().Done()
				upstream.close()
				auxiliary.close()
			})
			ctx = context.WithValue(ctx, http.ServerContextKey, base)
			return context.WithValue(ctx, http3HandlerKey{}, handler)
		},
	}
	if err := h.attach(conn, server.Shutdown); err != nil {
		return err
	}
	err = server.ServeListener(listener)
	_ = listener.Close()
	// ServeListener returns when GOAWAY stops Accept, before active streams
	// finish. Wait for them before closing the association or its transports.
	_ = server.Shutdown(h.forceContext)
	if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type http3HandlerKey struct{}
