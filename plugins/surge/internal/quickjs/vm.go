//go:build cgo && linux && !surge_nodejs

// SPDX-License-Identifier: AGPL-3.0-only

// Package quickjs applies Surge's execution limits to buke/quickjs-go. A VM
// stays on one locked OS thread from construction through Close; Interrupt
// only updates a Go atomic and is the sole concurrent operation.
package quickjs

import (
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	qjs "github.com/buke/quickjs-go"
)

// VM owns an isolated runtime and a context without std/os, module loading,
// timers, or networking. Host callbacks must not reenter VM methods.
type VM struct {
	runtime          *qjs.Runtime
	context          *qjs.Context
	hostInstalled    bool
	binHostInstalled bool
	loaderInstalled  bool
	memoryLimit      uint64
	interrupted      atomic.Bool
	timer            *time.Timer
}

// NewVM requires a locked OS thread. The native stack limit is capped to the
// current pthread's available stack, retaining space for callbacks and unwind.
func NewVM(memoryLimit, stackBytes uint64) (*VM, error) {
	if memoryLimit == 0 || stackBytes == 0 || uint64(uintptr(memoryLimit)) != memoryLimit || uint64(uintptr(stackBytes)) != stackBytes {
		return nil, errors.New("quickjs: nonzero memory and stack limits must fit size_t")
	}
	stackLimit, err := nativeStackLimit(stackBytes)
	if err != nil {
		return nil, err
	}
	// Avoid mid-request GC cycles on short-lived single-invocation VMs while
	// staying proportional to smaller configured memory limits.
	gcThreshold := min(int64(memoryLimit/4), 4<<20)
	vm := &VM{memoryLimit: memoryLimit}
	vm.runtime = qjs.NewRuntime(
		qjs.WithMemoryLimit(memoryLimit),
		qjs.WithLibcHandlers(false),
		qjs.WithGCThreshold(gcThreshold),
		qjs.WithMaxStackSize(stackLimit),
		qjs.WithCanBlock(false),
		qjs.WithModuleImport(false),
		// VM ownership is enforced on one locked OS thread from NewVM through Close.
		// Disabling per-call owner checks avoids runtime.Stack() on every C/Go call.
		qjs.WithOwnerGoroutineCheck(false),
		qjs.WithStrictOSThread(false),
	)
	vm.runtime.SetInterruptHandler(func() int {
		if vm.interrupted.Load() {
			return 1
		}
		return 0
	})
	vm.context = vm.runtime.NewBareContext()
	if vm.context == nil {
		vm.Close()
		return nil, errors.New("quickjs: cannot allocate context within memory limit")
	}
	return vm, nil
}

func (vm *VM) stopped() bool {
	return vm.interrupted.Load()
}

func (vm *VM) check() error {
	if vm == nil || vm.runtime == nil {
		return errors.New("quickjs: VM is closed")
	}
	if vm.stopped() {
		return errors.New("quickjs: execution interrupted")
	}
	return nil
}

// result consumes an owned result and checks cancellation even when a short
// script or a caught host error did not reach QuickJS's interrupt callback.
func (vm *VM) result(value *qjs.Value) error {
	if value != nil {
		defer value.Free()
	}
	if err := vm.check(); err != nil {
		return err
	}
	if value == nil {
		return errors.New("quickjs: no evaluation result")
	}
	if value.IsException() {
		return vm.exception()
	}
	return nil
}

func (vm *VM) exception() error {
	err := vm.context.Exception()
	// Error properties may invoke script getters while formatting the error.
	if stopped := vm.check(); stopped != nil {
		return stopped
	}
	if err == nil {
		err = errors.New("javascript exception")
	}
	return fmt.Errorf("quickjs: %w", err)
}

// SetHostFunc accepts string arguments and returns a string, bool, or nil.
// Reading arguments never invokes script getters or user-defined conversions.
func (vm *VM) SetHostFunc(callback func([]string) (any, error)) error {
	if err := vm.check(); err != nil {
		return err
	}
	if callback == nil {
		return errors.New("quickjs: nil host callback")
	}
	if vm.hostInstalled {
		return errors.New("quickjs: host callback already installed")
	}
	vm.hostInstalled = true
	function := vm.context.NewFunction(func(ctx *qjs.Context, _ *qjs.Value, values []*qjs.Value) (result *qjs.Value) {
		defer func() {
			if recover() != nil {
				result = ctx.ThrowTypeError("Go host callback panicked")
			}
			if vm.stopped() {
				if result != nil {
					result.Free()
				}
				result = ctx.ThrowInternalError("interrupted")
			}
		}()
		if vm.stopped() {
			return ctx.ThrowInternalError("interrupted")
		}
		args, err := vm.arguments(values, 0)
		if err != nil {
			return vm.hostError(err)
		}
		output, err := callback(args)
		if err != nil {
			return vm.hostError(err)
		}
		return vm.hostReturn(ctx, output)
	})
	// Set transfers ownership of the function to the global object.
	vm.context.Globals().Set("__daeHost", function)
	if vm.context.HasException() {
		return vm.exception()
	}
	return vm.check()
}

// SetBinaryHostFunc installs __daeHostBin(binOrNull, ...stringArgs) for zero-base64
// binary transfers between bootstrap wrappers and Go. It is captured and deleted
// from globalThis before user code runs.
func (vm *VM) SetBinaryHostFunc(callback func([]string, []byte) (any, error)) error {
	if err := vm.check(); err != nil {
		return err
	}
	if callback == nil {
		return errors.New("quickjs: nil binary host callback")
	}
	if vm.binHostInstalled {
		return errors.New("quickjs: binary host callback already installed")
	}
	vm.binHostInstalled = true
	function := vm.context.NewFunction(func(ctx *qjs.Context, _ *qjs.Value, values []*qjs.Value) (result *qjs.Value) {
		defer func() {
			if recover() != nil {
				result = ctx.ThrowTypeError("Go host callback panicked")
			}
			if vm.stopped() {
				if result != nil {
					result.Free()
				}
				result = ctx.ThrowInternalError("interrupted")
			}
		}()
		if vm.stopped() {
			return ctx.ThrowInternalError("interrupted")
		}
		if len(values) == 0 || len(values) > 6 {
			return vm.hostError(errors.New("binary host callback accepts 1 to 6 arguments"))
		}
		var bin []byte
		if !values[0].IsNull() && !values[0].IsUndefined() {
			if !values[0].IsUint8Array() && !values[0].IsUint8ClampedArray() {
				return vm.hostError(errors.New("binary host argument 1 must be a Uint8Array or null"))
			}
			n := values[0].ByteLen()
			if n < 0 || uint64(n) > vm.memoryLimit {
				return vm.hostError(errors.New("binary host argument exceeds memory limit"))
			}
			var err error
			bin, err = values[0].ToUint8Array()
			if err != nil {
				return vm.hostError(err)
			}
		}
		args, err := vm.arguments(values[1:], uint64(len(bin)))
		if err != nil {
			return vm.hostError(err)
		}
		output, err := callback(args, bin)
		if err != nil {
			return vm.hostError(err)
		}
		return vm.hostReturn(ctx, output)
	})
	vm.context.Globals().Set("__daeHostBin", function)
	if vm.context.HasException() {
		return vm.exception()
	}
	return vm.check()
}

// SetFeatureLoader installs __daeLoad(name) to evaluate precompiled trusted
// bootstrap feature chunks lazily on first access.
func (vm *VM) SetFeatureLoader(loader func(string) ([]byte, error)) error {
	if err := vm.check(); err != nil {
		return err
	}
	if loader == nil {
		return errors.New("quickjs: nil feature loader")
	}
	if vm.loaderInstalled {
		return errors.New("quickjs: feature loader already installed")
	}
	vm.loaderInstalled = true
	function := vm.context.NewFunction(func(ctx *qjs.Context, _ *qjs.Value, values []*qjs.Value) (result *qjs.Value) {
		defer func() {
			if recover() != nil {
				result = ctx.ThrowTypeError("feature loader panicked")
			}
			if vm.stopped() {
				if result != nil {
					result.Free()
				}
				result = ctx.ThrowInternalError("interrupted")
			}
		}()
		if vm.stopped() {
			return ctx.ThrowInternalError("interrupted")
		}
		if len(values) != 1 || !values[0].IsString() {
			return vm.hostError(errors.New("feature loader expects one string argument"))
		}
		name := values[0].ToString()
		bytecode, err := loader(name)
		if err != nil {
			return vm.hostError(err)
		}
		if uint64(len(bytecode)) > vm.memoryLimit {
			return vm.hostError(errors.New("quickjs: feature bytecode exceeds memory limit"))
		}
		res := ctx.EvalBytecode(bytecode)
		if res == nil {
			return vm.hostError(errors.New("quickjs: no evaluation result"))
		}
		return res
	})
	vm.context.Globals().Set("__daeLoad", function)
	if vm.context.HasException() {
		return vm.exception()
	}
	return vm.check()
}

func (vm *VM) hostReturn(ctx *qjs.Context, output any) *qjs.Value {
	switch output := output.(type) {
	case nil:
		return ctx.NewNull()
	case bool:
		return ctx.NewBool(output)
	case string:
		if uint64(len(output)) <= vm.memoryLimit {
			return ctx.NewString(output)
		}
		return vm.hostError(errors.New("host string exceeds memory limit"))
	case []byte:
		if uint64(len(output)) <= vm.memoryLimit {
			return ctx.NewUint8Array(output)
		}
		return vm.hostError(errors.New("host bytes exceed memory limit"))
	default:
		return vm.hostError(fmt.Errorf("unsupported host value %T", output))
	}
}

func (vm *VM) arguments(values []*qjs.Value, initialBytes uint64) ([]string, error) {
	if len(values) > 5 {
		return nil, errors.New("host callback accepts at most 5 arguments")
	}
	args := make([]string, len(values))
	totalBytes := initialBytes
	for i, value := range values {
		if !value.IsString() {
			return nil, fmt.Errorf("host argument %d must be a string", i+1)
		}
		// ToString uses a NUL-terminated C conversion. UTF-16 preserves
		// embedded NUL bytes and Unicode across the host boundary.
		units, err := value.ToStringUTF16()
		if err != nil {
			return nil, err
		}
		text, err := hostString(units, vm.memoryLimit-totalBytes)
		if err != nil {
			return nil, err
		}
		totalBytes += uint64(len(text))
		args[i] = text
	}
	return args, nil
}

func (vm *VM) hostError(err error) *qjs.Value {
	message := err.Error()
	if len(message) > 4095 {
		message = message[:4095]
	}
	return vm.context.ThrowTypeError("%s", message)
}

// SetEvalTimeout arms a monotonic deadline for the whole invocation. Expired
// or explicitly interrupted VMs cannot be revived by resetting the deadline.
func (vm *VM) SetEvalTimeout(timeout time.Duration) error {
	if err := vm.check(); err != nil {
		return err
	}
	if timeout <= 0 {
		return errors.New("quickjs: evaluation timeout must be positive")
	}
	if vm.timer != nil {
		vm.timer.Stop()
	}
	vm.timer = time.AfterFunc(timeout, vm.Interrupt)
	return nil
}

func (vm *VM) Eval(source string) error {
	if err := vm.check(); err != nil {
		return err
	}
	if uint64(len(source)) > vm.memoryLimit {
		return errors.New("quickjs: source exceeds memory limit")
	}
	return vm.result(vm.context.Eval(source, qjs.EvalFileName("surge.js")))
}

// Compile produces bytecode within this invocation's memory and time limits.
// Only these in-process results may be passed to EvalBytecode.
func (vm *VM) Compile(source string) ([]byte, error) {
	if err := vm.check(); err != nil {
		return nil, err
	}
	if uint64(len(source)) > vm.memoryLimit {
		return nil, errors.New("quickjs: source exceeds memory limit")
	}
	bytecode, err := vm.context.Compile(source, qjs.EvalFileName("surge.js"))
	if stopped := vm.check(); stopped != nil {
		return nil, stopped
	}
	return bytecode, err
}

// EvalBytecode accepts only trusted, locally compiled bytecode. QuickJS's
// deserializer does not validate hostile bytecode; no disk/network cache is used.
func (vm *VM) EvalBytecode(bytecode []byte) error {
	if err := vm.check(); err != nil {
		return err
	}
	if uint64(len(bytecode)) > vm.memoryLimit {
		return errors.New("quickjs: bytecode exceeds memory limit")
	}
	return vm.result(vm.context.EvalBytecode(bytecode))
}

// SetInputJSON installs invocation data without compiling the request/response
// body as a JavaScript literal alongside the bootstrap.
func (vm *VM) SetInputJSON(data []byte) error {
	if err := vm.check(); err != nil {
		return err
	}
	if uint64(len(data)) > vm.memoryLimit {
		return errors.New("quickjs: input data exceeds memory limit")
	}
	value := vm.context.ParseJSON(string(data))
	if value.IsException() {
		value.Free()
		return vm.exception()
	}
	// Set transfers ownership of the parsed value to the global object.
	vm.context.Globals().Set("__daeInput", value)
	if vm.context.HasException() {
		return vm.exception()
	}
	return vm.check()
}

// SetBinaryBodies injects binary request/response bodies directly as Uint8Arrays
// without base64 or JSON round-trips.
func (vm *VM) SetBinaryBodies(requestBody, responseBody []byte) error {
	if err := vm.check(); err != nil {
		return err
	}
	if uint64(len(requestBody))+uint64(len(responseBody)) > vm.memoryLimit {
		return errors.New("quickjs: binary body exceeds memory limit")
	}
	if len(requestBody) > 0 {
		v := vm.context.NewUint8Array(requestBody)
		if v.IsException() {
			v.Free()
			return vm.exception()
		}
		vm.context.Globals().Set("__daeRequestBody", v)
		if vm.context.HasException() {
			return vm.exception()
		}
	}
	if len(responseBody) > 0 {
		v := vm.context.NewUint8Array(responseBody)
		if v.IsException() {
			v.Free()
			return vm.exception()
		}
		vm.context.Globals().Set("__daeResponseBody", v)
		if vm.context.HasException() {
			return vm.exception()
		}
	}
	return vm.check()
}

// Dispatch delivers an HTTP/timer event to the bootstrap's __daeDispatch.
func (vm *VM) Dispatch(id int, data string) error {
	if err := vm.check(); err != nil {
		return err
	}
	if uint64(len(data)) > vm.memoryLimit {
		return errors.New("quickjs: event data exceeds memory limit")
	}
	eventID := vm.context.NewInt64(int64(id))
	defer eventID.Free()
	payload := vm.context.NewString(data)
	defer payload.Free()
	if payload.IsException() {
		return vm.exception()
	}
	return vm.result(vm.context.Globals().Call("__daeDispatch", eventID, payload))
}

// ExecutePendingJobs drains JS microtasks, checking the invocation deadline
// between every job, including short self-replenishing Promise chains.
func (vm *VM) ExecutePendingJobs() error {
	for {
		if err := vm.check(); err != nil {
			return err
		}
		ran, err := vm.runtime.ExecutePendingJob()
		if stopped := vm.check(); stopped != nil {
			return stopped
		}
		if err != nil {
			return fmt.Errorf("quickjs: %w", err)
		}
		if !ran {
			return nil
		}
	}
}

// Interrupt never touches native state and may run concurrently with Eval.
func (vm *VM) Interrupt() {
	if vm != nil {
		vm.interrupted.Store(true)
	}
}

// Close is idempotent and must run on the owning OS thread.
func (vm *VM) Close() {
	if vm == nil {
		return
	}
	if vm.timer != nil {
		vm.timer.Stop()
		vm.timer = nil
	}
	if vm.runtime == nil {
		return
	}
	vm.runtime.Close()
	vm.context = nil
	vm.runtime = nil
}
