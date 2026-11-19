// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
)

// ReverseProxy joins both copies on a successful half-close, but closes both
// endpoints on any error. Preserve its normal path for capable transports.
type upgradeTunnel struct {
	io.ReadWriteCloser
	ctx        context.Context
	downloaded chan struct{}
}

func (u *upgradeTunnel) WriteTo(dst io.Writer) (int64, error) {
	// The last client write, not the last upstream read, completes the drain.
	defer close(u.downloaded)
	return io.Copy(dst, u.ReadWriteCloser)
}

func (u *upgradeTunnel) CloseWrite() error {
	if writer, ok := u.ReadWriteCloser.(netproxy.CloseWriter); ok {
		if err := writer.CloseWrite(); err != errors.ErrUnsupported {
			return err
		}
	}
	select {
	case <-u.downloaded:
		return nil
	case <-u.ctx.Done():
		return u.ctx.Err()
	case <-time.After(netproxy.UnsupportedHalfCloseGrace):
		return errors.ErrUnsupported
	}
}
