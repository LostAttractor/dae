package control

import (
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/daeuniverse/dae/common/stats"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

const observeByteFlushInterval = 2 * time.Second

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
	custom func() error
	mitm   *mitmRoute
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
		return r.runMITM()
	}
	traffic := stats.DefaultStore.OpenDeviceConnection(r.statsPath, r.fallback, r.deviceMAC)
	defer func() { err = errors.Join(err, traffic.Close()) }()

	err = r.copyTCP(traffic, netproxy.UnsupportedHalfCloseGrace)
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

func (r *tcpRelay) runMITM() error {
	lease := netproxy.NewLease(netproxy.NewResourceRef())
	defer lease.Invalidate(net.ErrClosed)
	stop := watchAbort(lease, r.policyLease, r.routeLease, func() {
		lease.Abort(connectionAbortCause(lease, r.policyLease, r.routeLease))
		setTCPResetOnClose(r.lConn)
		_ = r.lConn.Close()
	})
	defer stop()
	return r.mitm.admission.ServeConn(r.lConn, plugin.Flow{Host: r.domain, Port: r.dst.Port(), Source: r.src, Destination: r.dst, SourceMAC: r.deviceMAC, SourceOrigin: r.sourceOrigin}, mitmPlannerWithLease(r.mitm.planner, lease))
}

// copyTCP coordinates the two copy workers independently of their copy method.
// EOF half-closes the destination; failures and owner aborts close both endpoints.
func (r *tcpRelay) copyTCP(traffic *stats.Connection, drainTimeout time.Duration) error {
	pair := newTCPCopyPair(r, traffic)
	if r.prefix > 0 {
		pair.progress.record(0, r.prefix)
	}
	var leaseDone [len(pair.leases)]<-chan struct{}
	for i, lease := range pair.leases {
		leaseDone[i] = lease.Done()
	}
	if !r.monitor.register(pair.progress) {
		pair.close()
		return net.ErrClosed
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
	return withoutCleanupErrors(err)
}
