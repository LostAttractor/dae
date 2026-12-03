// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"iter"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/outbound/happyeyeballs"
)

func newMITMClient(c *ControlPlane, timeout time.Duration) (*http.Client, func()) {
	lifetime, cancel := context.WithCancel(context.Background())
	var dials sync.RWMutex
	dial := mitmClientDialContext(c)
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				dials.RLock()
				defer dials.RUnlock()
				if lifetime.Err() != nil {
					return nil, net.ErrClosed
				}
				ctx, cancelDial := context.WithCancel(ctx)
				stop := context.AfterFunc(lifetime, cancelDial)
				defer func() {
					stop()
					cancelDial()
				}()
				return dial(ctx, network, address)
			},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: timeout,
		},
		Timeout: timeout,
	}
	return client, func() {
		cancel()
		client.CloseIdleConnections()
		// Transport may outlive a canceled request. Join its dials before the
		// constructor installs the final routing matcher.
		dials.Lock()
		dials.Unlock()
	}
}

// NewPreparationClient routes bounded resource downloads through this plane.
func (c *ControlPlane) NewPreparationClient() (*http.Client, func()) {
	return newMITMClient(c, 30*time.Second)
}

// NewWorkerClient belongs to the daemon. Every request selects the
// current plane, so unchanged plugin workers do not capture a retired plane.
func (r *Runtime) NewWorkerClient() (*http.Client, func()) {
	client, closeClient := mitm.NewRoutedHTTPClient(func(request *http.Request) (mitm.UpstreamPlan, error) {
		plane := request.Context().Value(workerPlaneKey{}).(*ControlPlane)
		planner := &httpRoutePlanner{plane: plane, network: "tcp", identity: daemonProcessIdentity()}
		return planner.plan(request)
	})
	client.Transport = &workerTransport{runtime: r, next: client.Transport}
	return client, closeClient
}

type workerPlaneKey struct{}

type workerTransport struct {
	runtime *Runtime
	next    http.RoundTripper
}

var (
	_ plugin.PolicyTransport   = (*workerTransport)(nil)
	_ plugin.InsecureTransport = (*workerTransport)(nil)
)

func (t *workerTransport) RoundTripPolicy(request *http.Request, policy string) (*http.Response, error) {
	return t.roundTrip(request.WithContext(plugin.WithHTTPPolicy(request.Context(), policy)), plugin.HTTPInsecure(request.Context()))
}

func (t *workerTransport) RoundTripInsecure(request *http.Request) (*http.Response, error) {
	return t.roundTrip(request, true)
}

// admitWorkerPlane shares the retirement lock; callers must release workerRoundTrips when done.
func (r *Runtime) admitWorkerPlane() *ControlPlane {
	r.mu.Lock()
	defer r.mu.Unlock()
	plane := r.current
	if plane != nil {
		plane.workerRoundTrips.Add(1)
	}
	return plane
}

func (t *workerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return t.roundTrip(request, false)
}

func (t *workerTransport) roundTrip(request *http.Request, insecure bool) (*http.Response, error) {
	plane := t.runtime.admitWorkerPlane()
	if plane == nil {
		if request.Body != nil {
			_ = request.Body.Close()
		}
		if err := request.Context().Err(); err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
	// Routing and connection establishment need the plane. After headers, the
	// response owns its transport connection and its existing resource leases.
	defer plane.workerRoundTrips.Done()
	request = request.WithContext(context.WithValue(request.Context(), workerPlaneKey{}, plane))
	if insecure {
		transport, ok := t.next.(plugin.InsecureTransport)
		if !ok {
			if request.Body != nil {
				_ = request.Body.Close()
			}
			return nil, errors.ErrUnsupported
		}
		return transport.RoundTripInsecure(request)
	}
	return t.next.RoundTrip(request)
}

// Downloads originate in the daemon, before any client socket exists. Match
// its process name and an unspecified source, never a fabricated LAN device.
func mitmClientDialContext(c *ControlPlane) mitm.DialContext {
	process := c.daemonIdentity()
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		target, err := parseHTTPTarget(address)
		if err != nil {
			return nil, err
		}
		return happyeyeballs.Race(ctx, func(ctx context.Context) iter.Seq2[*DialOption, error] {
			return c.httpRouteCandidates(ctx, network, target, netip.AddrPort{}, process)
		}, func(ctx context.Context, option *DialOption) (net.Conn, error) {
			conn, err := dialHTTPUpstream(ctx, option)
			logHTTPDial(ctx, netip.AddrPort{}, target.host, option, err)
			return conn, err
		}, func(conn net.Conn) { _ = conn.Close() })
	}
}
