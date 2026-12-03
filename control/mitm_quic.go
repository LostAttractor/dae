// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"net"

	"github.com/daeuniverse/dae/common/resource"
	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	log "github.com/sirupsen/logrus"
)

// The endpoint owns the intercepted association, while each final HTTP request
// owns its upstream policy and accounting. Auxiliary requests use TCP rules.
// This constructor takes ownership of route, including on admission failure.
func (c *ControlPlane) newMITMQUIC(ctx context.Context, budget *netproxy.PacketBudget, p *RouteParam, route *mitmRoute, routeLease *netproxy.Lease) (net.PacketConn, error) {
	return c.newMITMQUICForEndpoint(ctx, budget, p, route, routeLease, nil, 0)
}

func (c *ControlPlane) newMITMQUICForEndpoint(ctx context.Context, budget *netproxy.PacketBudget, p *RouteParam, route *mitmRoute, routeLease *netproxy.Lease, endpoint *UdpEndpoint, flowID uint64) (net.PacketConn, error) {
	conn, err := budget.Open(ctx, "", func(context.Context, string) (net.PacketConn, error) {
		ingress, server := newMITMPacketPair(p.Src, p.Dest, routeLease)
		lease := netproxy.DependencyOf(ingress)
		stop := watchAbort(lease, nil, nil, func() {
			_ = server.Close()
		})
		packetPlan := mitmPlannerWithLease(route.planner, lease)
		plan := c.mitmUpstreamPlanner("tcp", p.Domain, p.Src, p.Dest, *p.routingResult, nil)
		plan = mitmPlannerWithLease(plan, lease)
		flow := plugin.Flow{Host: p.Domain, Port: p.Dest.Port(), Source: p.Src, Destination: p.Dest, SourceMAC: p.routingResult.Mac, SourceOrigin: p.routingResult.sourceOrigin()}
		meta := c.buildIngressMeta(flowID, p.routingResult)
		if endpoint != nil {
			meta.RequestFlowID = func() uint64 {
				if state := endpoint.observeDatagram(c.udpEndpoints, flow.Source); state != nil {
					return state.record(flow.Destination, 0, 0)
				}
				return flowID
			}
		}
		ingressCtx := mitm.WithIngressMeta(context.Background(), meta)
		go func() {
			defer route.Release()
			defer stop()
			defer server.Close()
			err := route.admission.ServePacketConnContext(ingressCtx, server, flow, plan, packetPlan)
			if err != nil && !errors.Is(err, net.ErrClosed) {
				log.WithFields(log.Fields{"event": "http3_connection_failed", "host": flow.Host,
					"source": flow.Source, "destination": flow.Destination}).WithError(resource.RedactError(err)).Debug("MITM HTTP/3 connection failed")
			}
		}()
		return ingress, nil
	})
	if err != nil {
		route.Release()
	}
	return conn, err
}
