// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"errors"
	"io"

	"github.com/daeuniverse/dae/pkg/outbound/pool"
)

const (
	relayBufferSmall = 8 << 10
	relayBufferLarge = 32 << 10
)

// BenchmarkCopy forwards a finite input through the production userspace relay
// and returns the payload bytes accepted by the supplied writer.
func BenchmarkCopy(dst io.Writer, src io.Reader) (int64, error) {
	var transferred int64
	err := copyRelay(relayBufferLarge, dst, src, func(n uint64) { transferred += int64(n) })
	return transferred, err
}

// copyRelay keeps quiet directions small and grows for sustained full reads.
// Sustained small reads return the large buffer before the next blocking read.
// It does not change deadlines or wait to fill a buffer before forwarding data.
func copyRelay(bulkSize int, dst io.Writer, src io.Reader, add func(uint64)) error {
	buf := pool.GetBuffer(relayBufferSmall)
	defer func() { pool.PutBuffer(buf) }()
	fullReads, smallReads := 0, 0
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			written, err := dst.Write(buf[:n])
			if written < 0 || written > n {
				if err != nil {
					return err
				}
				return errors.New("invalid write result")
			}
			if written > 0 && add != nil {
				add(uint64(written))
			}
			if err != nil {
				return err
			}
			if written != n {
				return io.ErrShortWrite
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				return nil
			}
			return readErr
		}
		if n == 0 {
			continue
		}
		size := len(buf)
		if size == relayBufferSmall {
			if n == size {
				fullReads++
			} else {
				fullReads = 0
			}
			if fullReads == 2 {
				size = bulkSize
			}
		} else {
			if n < relayBufferSmall {
				smallReads++
			} else {
				smallReads = 0
			}
			if smallReads == 4 {
				size = relayBufferSmall
			}
		}
		if size != len(buf) {
			pool.PutBuffer(buf)
			buf = pool.GetBuffer(size)
			fullReads, smallReads = 0, 0
		}
	}
}
