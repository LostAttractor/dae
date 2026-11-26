//go:build linux && surge_nodejs

// SPDX-License-Identifier: AGPL-3.0-only

package nodejs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/daeuniverse/dae/plugins/surge/internal/processgroup"
)

// RunOptions holds the inputs for a single combined context+bootstrap+eval invocation.
type RunOptions struct {
	InputJSON    []byte
	RequestBody  []byte
	ResponseBody []byte
	Source       string
}

// VM is a single invocation's lease. Script operations use one goroutine;
// cancellation and pool shutdown may terminate the process concurrently.
// Close joins the cancellation callback before returning the worker for reuse.
type VM struct {
	pool         *Pool
	worker       *worker
	ctx          context.Context
	host         func([]string) (any, error)
	binHost      func([]string, []byte) (any, error)
	failed       bool
	doneMarked   bool
	contextReset bool
	stop         func() bool
	interrupted  chan struct{}
}

func (vm *VM) command(c command) (err error) {
	if int64(max(len(c.Text), len(c.InputJSON))) > vm.pool.memoryLimit {
		return fmt.Errorf("nodejs: %s data exceeds memory limit", c.Op)
	}
	if int64(len(c.RequestBody))+int64(len(c.ResponseBody)) > vm.pool.memoryLimit {
		return fmt.Errorf("nodejs: %s binary body exceeds memory limit", c.Op)
	}
	defer func() {
		if vm.ctx.Err() != nil {
			err = vm.ctx.Err()
		}
		if err == nil {
			return
		}
		vm.failed = true
		cleanupErr := vm.pool.closeWorker(vm.worker)
		if ctxErr := vm.ctx.Err(); ctxErr != nil {
			err = ctxErr
			return
		}
		if diagnostic := strings.TrimSpace(string(vm.worker.stderr.data)); diagnostic != "" {
			err = fmt.Errorf("%w (%s)", err, diagnostic)
		}
		if vm.worker.OOMKilled {
			err = fmt.Errorf("%w: %w", processgroup.ErrOOMKilled, err)
		}
		err = errors.Join(err, cleanupErr)
	}()
	if err := vm.ctx.Err(); err != nil {
		return err
	}
	if err := vm.worker.write(c); err != nil {
		return fmt.Errorf("nodejs: send command: %w", err)
	}
	for {
		response, err := vm.worker.read()
		if err != nil {
			return fmt.Errorf("nodejs: receive worker response: %w", err)
		}
		switch response.Kind {
		case "ok":
			if vm.doneMarked {
				vm.contextReset = true
			}
			return nil
		case "error":
			return fmt.Errorf("nodejs: %s", response.Error)
		case "host", "host_bin":
			var value any
			var callErr error
			if response.Kind == "host_bin" {
				value, callErr = vm.binHostCall(response.Args, response.Bin)
			} else {
				value, callErr = vm.hostCall(response.Args)
			}
			reply := vm.buildReply(value, callErr)
			if err := vm.worker.write(reply); err != nil {
				return fmt.Errorf("nodejs: reply to host call: %w", err)
			}
		default:
			return errors.New("nodejs: invalid worker response")
		}
	}
}

func (vm *VM) buildReply(value any, err error) command {
	if err != nil {
		return command{Op: "reply", Error: err.Error(), Done: vm.doneMarked}
	}
	switch v := value.(type) {
	case nil:
		return command{Op: "reply", RawReply: true, Done: vm.doneMarked}
	case string:
		return command{Op: "reply", RawReply: true, RawReplyStr: true, Text: v, Done: vm.doneMarked}
	case []byte:
		return command{Op: "reply", RawReply: true, RawReplyBin: true, RawBytes: v, Done: vm.doneMarked}
	default:
		return command{Op: "reply", Value: value, Done: vm.doneMarked}
	}
}

func (vm *VM) hostCall(args []string) (any, error) {
	var size int64
	for _, arg := range args {
		size += int64(len(arg))
	}
	if size > vm.pool.memoryLimit {
		return nil, errors.New("nodejs: host arguments exceed memory limit")
	}
	if vm.host == nil {
		return nil, errors.New("nodejs: host callback not installed")
	}
	value, err := vm.host(args)
	if s, ok := value.(string); ok && int64(len(s)) > vm.pool.memoryLimit {
		return nil, errors.New("nodejs: host string exceeds memory limit")
	}
	return value, err
}

func (vm *VM) binHostCall(args []string, bin []byte) (any, error) {
	size := int64(len(bin))
	for _, arg := range args {
		size += int64(len(arg))
	}
	if size > vm.pool.memoryLimit {
		return nil, errors.New("nodejs: host arguments exceed memory limit")
	}
	if vm.binHost == nil {
		return nil, errors.New("nodejs: binary host callback not installed")
	}
	value, err := vm.binHost(args, bin)
	switch v := value.(type) {
	case string:
		if int64(len(v)) > vm.pool.memoryLimit {
			return nil, errors.New("nodejs: host string exceeds memory limit")
		}
	case []byte:
		if int64(len(v)) > vm.pool.memoryLimit {
			return nil, errors.New("nodejs: host bytes exceed memory limit")
		}
	}
	return value, err
}

func (vm *VM) SetHostFunc(host func([]string) (any, error)) error {
	vm.host = host
	return nil
}

func (vm *VM) SetBinaryHostFunc(host func([]string, []byte) (any, error)) error {
	vm.binHost = host
	return nil
}

// MarkDone signals that the script has called $done() so the worker can clear
// its VM context before returning ok, avoiding a separate reset round-trip.
func (vm *VM) MarkDone() {
	vm.doneMarked = true
}

func (vm *VM) SetInputJSON(data []byte) error {
	vm.contextReset = false
	return vm.command(command{Op: "context", InputJSON: data})
}

func (vm *VM) Bootstrap() error { return vm.command(command{Op: "bootstrap"}) }

func (vm *VM) Eval(source string) error {
	return vm.command(command{Op: "eval", Text: source})
}

// Run combines context creation, core bootstrap, and script evaluation into a
// single IPC round-trip, reusing cached vm.Script objects per worker.
func (vm *VM) Run(opts RunOptions) error {
	vm.contextReset = false
	return vm.command(command{
		Op:           "run",
		Text:         opts.Source,
		InputJSON:    opts.InputJSON,
		RequestBody:  opts.RequestBody,
		ResponseBody: opts.ResponseBody,
	})
}

func (vm *VM) Dispatch(id int, data string) error {
	return vm.command(command{Op: "dispatch", ID: id, Text: data})
}

// Node drains the context's microtask queue after every evaluation/dispatch.
func (vm *VM) ExecutePendingJobs() error { return vm.ctx.Err() }

func (vm *VM) Close() {
	if vm.worker == nil {
		return
	}
	if !vm.failed && !vm.contextReset {
		_ = vm.command(command{Op: "reset"})
	}
	if !vm.stop() {
		<-vm.interrupted
	}
	p, w := vm.pool, vm.worker
	p.mu.Lock()
	if vm.failed || vm.ctx.Err() != nil || p.closed {
		w.retiring = true
		p.mu.Unlock()
		p.closeWorker(w)
		p.mu.Lock()
		delete(p.workers, w)
		if !p.closed {
			p.stats.Discarded++
			p.sampleCgroupLocked()
		}
	} else {
		w.idleSince = time.Now()
		p.idle = append(p.idle, w)
	}
	p.notifyLocked()
	p.mu.Unlock()
	vm.worker, vm.host, vm.binHost = nil, nil, nil
	<-p.slots
}
