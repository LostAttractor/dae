package common

import (
	"net"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/quic-go"
)

type safeStreamConn struct {
	*quic.Stream
	lock  sync.Mutex
	lAddr net.Addr
	rAddr net.Addr

	closeOnce  sync.Once
	closeState StreamCloseState
	lease      *netproxy.Lease
	fail       func(error)
}

// StreamCloseState tracks whether a graceful write-side close has queued the FIN.
type StreamCloseState struct {
	wroteFIN atomic.Bool
}

func (s *StreamCloseState) CloseWrite(stream *quic.Stream) error {
	err := stream.Close()
	if err == nil {
		s.wroteFIN.Store(true)
	}
	return err
}

func (s *StreamCloseState) Close(stream *quic.Stream, lease *netproxy.Lease) {
	if lease != nil {
		lease.Invalidate(netproxy.WrapFailure(net.ErrClosed, netproxy.Failure{
			Resource: lease.Resource(), Stream: lease.Stream(), Scope: netproxy.ScopeStream,
			Layer: netproxy.LayerQUIC, Phase: netproxy.OpClose, Origin: netproxy.OriginLocalCleanup,
			Reason: netproxy.ReasonClosed,
		}))
	}
	CloseStream(stream, s.wroteFIN.Load())
}

// CloseStream resets an unfinished upload to unblock writers. After FIN, leave
// the send side open for retransmission until the peer receives all the data.
func CloseStream(stream *quic.Stream, wroteFIN bool) {
	stream.CancelRead(0)
	if !wroteFIN {
		stream.CancelWrite(0)
	}
}

func (q *safeStreamConn) BindRecovery(lease *netproxy.Lease, fail func(error)) {
	q.lease, q.fail = lease, fail
}
func (q *safeStreamConn) DependencyLease() *netproxy.Lease { return q.lease }
func (q *safeStreamConn) wrap(err error, op netproxy.Operation) error {
	if q.lease == nil {
		return err
	}
	return WrapQUICError(err, q.lease.Resource(), q.lease, op, q.fail)
}
func (q *safeStreamConn) Read(p []byte) (int, error) {
	n, err := q.Stream.Read(p)
	return n, q.wrap(err, netproxy.OpRead)
}

func (q *safeStreamConn) Write(p []byte) (n int, err error) {
	q.lock.Lock()
	defer q.lock.Unlock()
	n, err = q.Stream.Write(p)
	return n, q.wrap(err, netproxy.OpWrite)
}

func (q *safeStreamConn) Close() error {
	q.closeOnce.Do(func() {
		q.closeState.Close(q.Stream, q.lease)
	})
	return nil
}

func (s *safeStreamConn) CloseWrite() error {
	s.lock.Lock()
	defer s.lock.Unlock()

	return s.wrap(s.closeState.CloseWrite(s.Stream), netproxy.OpCloseWrite)
}

func (q *safeStreamConn) LocalAddr() net.Addr {
	return q.lAddr
}

func (q *safeStreamConn) RemoteAddr() net.Addr {
	return q.rAddr
}

func NewSafeStreamConn(stream *quic.Stream, lAddr, rAddr net.Addr) *safeStreamConn {
	return &safeStreamConn{Stream: stream, lAddr: lAddr, rAddr: rAddr}
}
