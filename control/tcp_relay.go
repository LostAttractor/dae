package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common/stats"
	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

const observeByteFlushInterval = 2 * time.Second

type observeCountingConn struct {
	net.Conn
	hub       *ObserveHub
	session   *time.Time
	flowID    uint64
	up        atomic.Uint64
	down      atomic.Uint64
	lastFlush atomic.Int64
}

func (c *observeCountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.hub.currentFlowSession() == c.session {
		up := c.up.Add(uint64(n))
		c.maybeFlush(up, c.down.Load())
	}
	return n, err
}

func (c *observeCountingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.hub.currentFlowSession() == c.session {
		down := c.down.Add(uint64(n))
		c.maybeFlush(c.up.Load(), down)
	}
	return n, err
}

func (c *observeCountingConn) CloseWrite() error { return netproxy.CloseWrite(c.Conn) }

func (c *observeCountingConn) maybeFlush(up, down uint64) {
	if c.hub == nil || c.flowID == 0 {
		return
	}
	now := time.Now().UnixNano()
	prev := c.lastFlush.Load()
	if now-prev < int64(observeByteFlushInterval) {
		return
	}
	if c.lastFlush.CompareAndSwap(prev, now) {
		c.hub.UpdateUserspaceFlow(c.flowID, up, down, nil)
	}
}

type tcpRelay struct {
	lConn  net.Conn
	rConn  net.Conn
	src    netip.AddrPort
	dst    netip.AddrPort
	domain string

	// Ordinary relay dependencies and accounting.
	monitor        *tcpRelayMonitor
	direct         bool
	dialer         *dialer.Dialer
	outboundOrigin netproxy.FailureOrigin
	statsPath      stats.Path
	deviceMAC      [6]byte
	sourceOrigin   plugin.SourceOrigin
	fallback       bool
	routeLease     *netproxy.Lease
	policyLease    *netproxy.Lease
	ownerLease     *netproxy.Lease
	activity       func()
	prefix         uint64 // sniffed bytes setup sent as the first upstream write

	// DNS and MITM take over the accepted connection instead of copying bytes.
	custom         func() error
	mitm           *mitmRoute
	observeHub     *ObserveHub
	observeSession *time.Time
	observeFlowID  uint64
	ingressMeta    mitm.IngressMeta
}

func (r *tcpRelay) run() (err error) {
	defer r.mitm.Release()
	if r.rConn != nil {
		defer r.rConn.Close()
	}
	defer r.lConn.Close()
	if r.custom != nil {
		return r.custom()
	}
	if r.mitm != nil {
		conn := r.lConn
		var obsConn *observeCountingConn
		if r.observeFlowID != 0 && r.observeHub.currentFlowSession() == r.observeSession {
			obsConn = &observeCountingConn{
				Conn:    r.lConn,
				hub:     r.observeHub,
				session: r.observeSession,
				flowID:  r.observeFlowID,
			}
			obsConn.lastFlush.Store(time.Now().UnixNano())
			conn = obsConn
		}
		err = r.runMITM(conn)
		if r.observeFlowID != 0 && r.observeHub.currentFlowSession() == r.observeSession {
			reason := "fin"
			var errMsg string
			if err != nil {
				reason = "error"
				errMsg = redactObserveError(err)
			}
			var up, down uint64
			if obsConn != nil {
				up, down = obsConn.up.Load(), obsConn.down.Load()
			}
			r.observeHub.CloseUserspaceFlowWithError(r.observeFlowID, up, down, reason, errMsg)
		}
		return err
	}
	traffic := stats.DefaultStore.OpenDeviceConnection(r.statsPath, r.fallback, r.deviceMAC)
	defer func() { err = errors.Join(err, traffic.Close()) }()

	var upBytes, downBytes uint64
	err, upBytes, downBytes = r.copyTCPWithTotals(traffic, netproxy.UnsupportedHalfCloseGrace)
	if r.observeFlowID != 0 && r.observeHub.currentFlowSession() == r.observeSession {
		reason := "fin"
		var errMsg string
		if err != nil {
			reason = "error"
			errMsg = redactObserveError(err)
		}
		r.observeHub.CloseUserspaceFlowWithError(r.observeFlowID, upBytes, downBytes, reason, errMsg)
	}
	reporter := r.dialer
	if r.direct {
		// Native copying retains errno and direction but cannot reliably say
		// which peer failed. A direct connection must not recover a proxy node.
		reporter = nil
	}
	if recordDataPlaneError(reporter, r.statsPath, err) {
		return err
	}
	return nil
}

func (r *tcpRelay) runMITM(conn net.Conn) error {
	lease := netproxy.NewLease(netproxy.NewResourceRef())
	defer lease.Invalidate(net.ErrClosed)
	stop := watchAbort(lease, r.policyLease, r.routeLease, func() {
		lease.Abort(connectionAbortCause(lease, r.policyLease, r.routeLease))
		setTCPResetOnClose(r.lConn)
		_ = r.lConn.Close()
	})
	defer stop()
	ctx := context.Background()
	if r.ingressMeta.FlowID != 0 || r.ingressMeta.Generation != 0 {
		ctx = mitm.WithIngressMeta(ctx, r.ingressMeta)
	}
	return r.mitm.admission.ServeConnContext(ctx, conn, plugin.Flow{Host: r.domain, Port: r.dst.Port(), Source: r.src, Destination: r.dst, SourceMAC: r.deviceMAC, SourceOrigin: r.sourceOrigin}, mitmPlannerWithLease(r.mitm.planner, lease))
}

// copyTCP coordinates the two copy workers independently of their copy method.
// EOF half-closes the destination; failures and owner aborts close both endpoints.
func (r *tcpRelay) copyTCP(traffic *stats.Connection, drainTimeout time.Duration) error {
	err, _, _ := r.copyTCPWithTotals(traffic, drainTimeout)
	return err
}

func (r *tcpRelay) copyTCPWithTotals(traffic *stats.Connection, drainTimeout time.Duration) (error, uint64, uint64) {
	pair := newTCPCopyPair(r, traffic)
	pair.progress.observeHub = r.observeHub
	pair.progress.observeSession = r.observeSession
	pair.progress.observeFlowID = r.observeFlowID
	if r.prefix > 0 {
		pair.progress.record(0, r.prefix)
	}
	var leaseDone [len(pair.leases)]<-chan struct{}
	for i, lease := range pair.leases {
		leaseDone[i] = lease.Done()
	}
	if !r.monitor.register(pair.progress) {
		pair.close()
		return net.ErrClosed, pair.progress.uploadBytes.Load(), pair.progress.downloadBytes.Load()
	}
	results := make(chan tcpCopyResult, 2)
	go func() { results <- pair.copy(1) }()
	go func() { results <- pair.copy(0) }()

	remaining := 2
	var timeout <-chan time.Time
	var err error
	stopping := false
	for remaining > 0 && !stopping && pair.abortCause() == nil {
		select {
		case <-leaseDone[0]:
			leaseDone[0] = nil
		case <-leaseDone[1]:
			leaseDone[1] = nil
		case <-leaseDone[2]:
			leaseDone[2] = nil
		case <-leaseDone[3]:
			leaseDone[3] = nil
		case outcome := <-results:
			remaining--
			err = outcome.err
			stopping = err != nil
			if outcome.needsDrain && remaining > 0 {
				// The peer cannot receive a FIN. Bound the reverse copy.
				timeout = time.After(drainTimeout)
			}
		case <-pair.progress.idle:
			stopping = r.monitor.confirmIdle(pair.progress)
		case <-timeout:
			stopping = true
		}
	}
	// Wait for any in-flight sample before closing FDs.
	r.monitor.remove(pair.progress)
	// An abort may arrive during sampling or alongside EOF. Retirement lets the relay finish.
	if cause := pair.abortCause(); cause != nil {
		setTCPResetOnClose(r.lConn)
		err = errors.Join(err, cause)
		stopping = true
	}
	if stopping {
		pair.close()
		// Workers still settle their exact totals after sampling stops.
		for range remaining {
			err = errors.Join(err, (<-results).err)
		}
	}
	return withoutCleanupErrors(err), pair.progress.uploadBytes.Load(), pair.progress.downloadBytes.Load()
}
