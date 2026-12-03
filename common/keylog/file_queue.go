// SPDX-License-Identifier: AGPL-3.0-only

package keylog

import (
	"bytes"
	"errors"
	"time"
)

const fileQueueLines = 1024

type fileJob struct {
	sink  *secureRotatingSink
	line  []byte
	after func() error
	done  chan error
}

func (m *Manager) enqueueFileLocked(line []byte) {
	if m.sink == nil {
		return
	}
	// The extra slot is reserved for a configuration or flush barrier. Both
	// enqueuers hold m.mu, and only the worker removes entries.
	if len(m.fileQueue) >= fileQueueLines {
		m.fileDropped++
		m.setFileErrorLocked("keylog: file queue full; line dropped")
		return
	}
	m.fileQueue <- fileJob{sink: m.sink, line: bytes.Clone(line)}
}

// updateFileSinkLocked publishes the destination for subsequent writes. The
// worker drains old writes before changing or retiring the underlying sink.
// The caller holds configMu through completion and releases mu before waiting.
func (m *Manager) updateFileSinkLocked(next *secureRotatingSink, cfg Config) <-chan error {
	previous := m.sink
	if previous == nil && next == nil {
		return nil
	}
	if m.fileQueue == nil {
		queue := make(chan fileJob, fileQueueLines+1)
		done := make(chan struct{})
		m.fileQueue, m.fileWorkerDone = queue, done
		go m.runFileQueue(queue, done)
	}
	m.sink = next
	return m.fileBarrierLocked(func() error {
		var err error
		if previous != nil && previous != next {
			err = previous.Close()
		}
		if next != nil {
			err = errors.Join(err, next.configure(cfg))
		}
		return err
	})
}

func (m *Manager) fileBarrierLocked(after func() error) <-chan error {
	done := make(chan error, 1)
	m.fileQueue <- fileJob{after: after, done: done}
	return done
}

func (m *Manager) runFileQueue(queue <-chan fileJob, done chan<- struct{}) {
	defer close(done)
	var lastWriteError error
	for job := range queue {
		var err error
		if job.sink != nil {
			_, err = job.sink.Write(job.line)
			clear(job.line)
			if err != nil {
				lastWriteError = err
			}
		} else if job.after != nil {
			err = job.after()
		}
		if err != nil {
			m.mu.Lock()
			m.fileErrors++
			m.setFileErrorLocked(err.Error())
			m.mu.Unlock()
		}
		if job.done != nil {
			job.done <- errors.Join(lastWriteError, err)
			lastWriteError = nil
		}
	}
}

func (m *Manager) setFileErrorLocked(message string) {
	if m.lastError != message {
		m.lastError = message
		m.broadcastStatusLocked(time.Now())
	}
}

// Flush waits for accepted file writes and returns the most recent write error
// since the last file barrier. Status reports cumulative errors and drops.
// Like the writer itself, Flush does not fsync.
func (m *Manager) Flush() error {
	if m == nil {
		return nil
	}
	m.configMu.Lock()
	defer m.configMu.Unlock()
	m.mu.Lock()
	var done <-chan error
	if m.fileQueue != nil {
		done = m.fileBarrierLocked(nil)
	}
	m.mu.Unlock()
	if done != nil {
		return <-done
	}
	return nil
}
