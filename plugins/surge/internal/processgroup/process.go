//go:build linux

// SPDX-License-Identifier: AGPL-3.0-only

package processgroup

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"

	"github.com/containerd/cgroups/v3/cgroup2"
)

// ErrPlacementUnsupported reports that kernel placement was unavailable and
// startup rolled back the new worker cgroup.
var ErrPlacementUnsupported = errors.New("worker cgroup placement unsupported")

// Process owns the worker's pipes, process and optional cgroup. Close joins
// concurrent callers; OOMKilled and Cmd.ProcessState may be read after it returns.
type Process struct {
	Cmd           *exec.Cmd
	Group         *Group
	Input, Output *os.File
	Close         func() error
	OOMKilled     bool
}

// Start takes ownership of cmd's stdin/stdout and starts it in a new worker
// group. Failed cleanup remains owned by the pool and blocks new work.
func (g *Group) Start(cmd *exec.Cmd, limit int64) (*Process, error) {
	if err := g.Check(); err != nil {
		return nil, err
	}
	group, err := create(g.Path, rand.Text()[:12], limit, g.root())
	if err != nil {
		return nil, err
	}
	return startProcess(cmd, group)
}

// StartProcess uses the caller's cgroup. Close signals its separate process group.
func StartProcess(cmd *exec.Cmd) (*Process, error) {
	return startProcess(cmd, nil)
}

func startProcess(cmd *exec.Cmd, group *Group) (_ *Process, err error) {
	p := &Process{Cmd: cmd, Group: group}
	placementUnsupported := false
	defer func() {
		if err == nil {
			return
		}
		for _, pipe := range []*os.File{p.Input, p.Output} {
			if pipe != nil {
				if closeErr := pipe.Close(); closeErr != nil {
					err = errors.Join(err, fmt.Errorf("%w: close worker pipe: %w", ErrCleanup, closeErr))
				}
			}
		}
		if group != nil {
			err = errors.Join(err, group.rollback())
		}
		if placementUnsupported && !errors.Is(err, ErrCleanup) {
			err = fmt.Errorf("%w: %w", ErrPlacementUnsupported, err)
		}
	}()
	input, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	p.Input = writer
	defer input.Close()
	reader, output, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	p.Output = reader
	defer output.Close()
	cmd.Stdin, cmd.Stdout = input, output
	// A surviving descendant can keep stderr open after a failed group kill.
	cmd.WaitDelay = cleanupWait
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: group == nil}
	location := cmd.Path
	if group != nil {
		location = group.Path
		file, err := os.Open(group.Path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		cmd.SysProcAttr.UseCgroupFD = true
		cmd.SysProcAttr.CgroupFD = int(file.Fd())
	}
	if err := cmd.Start(); err != nil {
		placementUnsupported = group != nil && errors.Is(err, syscall.ENOSYS)
		return nil, err
	}
	p.Close = sync.OnceValue(func() error {
		var result error
		record := func(operation string, err error) {
			if err != nil {
				result = errors.Join(result, fmt.Errorf("%w: %s %s: %w", ErrCleanup, operation, location, err))
			}
		}
		var killErr error
		if group != nil {
			killErr = group.Kill()
		} else {
			// The leader's PID cannot be reused before Wait reaps it.
			killErr = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			if errors.Is(killErr, syscall.ESRCH) {
				killErr = nil
			}
		}
		if killErr != nil {
			record("kill group", killErr)
			if err := cmd.Process.Kill(); !errors.Is(err, os.ErrProcessDone) {
				record("kill process", err)
			}
		}
		record("close input", p.Input.Close())
		record("close output", p.Output.Close())
		if err := cmd.Wait(); err != nil {
			if _, exited := errors.AsType[*exec.ExitError](err); !exited {
				record("wait process", err)
			}
		}
		if group == nil {
			return result
		}
		stats, err := group.StatFiltered(cgroup2.StatMemoryEvents)
		record("read memory events", err)
		if err == nil && stats.MemoryEvents != nil {
			p.OOMKilled = stats.MemoryEvents.OomKill != 0
		}
		if result != nil {
			group.remember(result)
		}
		return errors.Join(result, group.Delete())
	})
	return p, nil
}
