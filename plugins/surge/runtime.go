// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/daeuniverse/dae/pkg/membuffer"
)

//go:embed runtime_bootstrap.js
var runtimeBootstrap string

//go:embed runtime_web.js
var runtimeWebBootstrap string

//go:embed runtime_fetch.js
var runtimeFetchBootstrap string

//go:embed runtime_crypto.js
var runtimeCryptoBootstrap string

// Runtime shares its persistent store and recent notifications. Every Run creates a fresh
// JavaScript context, so globals and callbacks never leak between requests.
type Runtime struct {
	opts          RuntimeOptions
	data          *runtimeStore
	environment   map[string]string
	notifications notificationHistory
	backend       *runtimeBackend
	sessionPrefix string
	sessionSeq    atomic.Uint64
}

// NewRuntime prepares storage and backend settings without starting workers.
// Warm starts a reusable worker; Run owns each invocation's context and deadline.
func NewRuntime(ctx context.Context, opts RuntimeOptions) (*Runtime, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultScriptTimeout
	}
	if opts.MemoryLimit <= 0 {
		opts.MemoryLimit = defaultMemoryLimit
	}
	if opts.NodeWorkers == 0 {
		opts.NodeWorkers = defaultMaxConcurrentScripts
	}
	if opts.MemoryLimit < 1<<20 {
		return nil, errors.New("script memory limit must be at least 1 MiB")
	}
	if uint64(opts.MemoryLimit) > uint64(^uintptr(0)) {
		return nil, errors.New("script memory limit exceeds the address space on this architecture")
	}
	data, err := openRuntimeStore(opts.StorePath)
	if err != nil {
		return nil, err
	}
	backend, err := newRuntimeBackend(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &Runtime{
		opts:          opts,
		data:          data,
		environment:   scriptEnvironment(),
		backend:       backend,
		sessionPrefix: rand.Text()[:8],
	}, nil
}

// Warm initializes one reusable worker without executing user scripts.
func (r *Runtime) Warm(ctx context.Context) error { return r.backend.Warm(ctx) }

func (r *Runtime) Close() error {
	if r != nil && r.backend != nil {
		return r.backend.Close()
	}
	return nil
}

type invocationJSON struct {
	Domain        string            `json:"domain"`
	CronExp       string            `json:"cronexp"`
	Trigger       string            `json:"trigger,omitempty"`
	Request       *messageJSON      `json:"request,omitempty"`
	Response      *messageJSON      `json:"response,omitempty"`
	Name          string            `json:"name"`
	Type          string            `json:"type"`
	Argument      string            `json:"argument"`
	ArgumentSet   bool              `json:"argumentSet"`
	Binary        bool              `json:"binary"`
	FullHeaders   bool              `json:"fullHeaders"`
	StartTime     float64           `json:"startTime"`
	SessionID     string            `json:"sessionID"`
	Environment   map[string]string `json:"environment"`
	AllowInsecure bool              `json:"allowInsecure"`
}

type messageJSON struct {
	URL        string  `json:"url"`
	Method     string  `json:"method"`
	ID         string  `json:"id"`
	Headers    any     `json:"headers"`
	Status     int     `json:"status"`
	Body       *string `json:"body,omitzero"`
	BodyBase64 []byte  `json:"bodyBase64,omitempty"`
	Trailers   any     `json:"trailers,omitempty"`
}

func scriptStoreKey(path string) string {
	sum := sha256.Sum256(unsafe.Slice(unsafe.StringData(path), len(path)))
	var buf [len("/script/") + 64]byte
	copy(buf[:], "/script/")
	hex.Encode(buf[len("/script/"):], sum[:])
	return string(buf[:])
}

// Run executes source with a wall-clock budget shared by synchronous code,
// promise jobs, timers, and HTTP requests. Scripts receive the Surge host bridge
// without Node globals, QuickJS std/os helpers, or native module loaders.
// The caller supplies a body budget and limit, and closes the returned Result.
func (r *Runtime) Run(parent context.Context, source string, in Invocation) (result *Result, err error) {
	started := time.Now()
	sessionID := r.sessionPrefix + strconv.FormatUint(r.sessionSeq.Add(1), 36)
	timeout := r.opts.Timeout
	if in.Timeout > 0 {
		timeout = in.Timeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if in.Scope.Kind == ScriptScopeDevice && in.Scope.valid() {
		if err := r.data.beginExecution(ctx, in.Scope.MAC); err != nil {
			return nil, err
		}
		defer r.data.endExecution(in.Scope.MAC)
	}
	vm, err := r.backend.newVM(ctx)
	if err != nil {
		return nil, err
	}
	path := in.ScriptPath
	if path == "" {
		path = source
	}
	execution := &scriptExecution{
		runtime: r, vm: vm, ctx: ctx, client: in.HTTPClient, timeout: timeout,
		sessionID:  sessionID,
		moduleName: in.ModuleName, scriptName: in.ScriptName, scriptType: in.ScriptType,
		bodyMemory: in.BodyMemory, bodyLimit: in.BodyLimit, scope: in.Scope,
		defaultStoreKey: scriptStoreKey(path),
	}
	defer func() {
		contextErr := ctx.Err()
		cancel()
		execution.httpWorkers.Wait()
		if contextErr != nil {
			result.Close()
			result, err = nil, contextErr
		}
		if result == nil {
			execution.result.Close()
			if errors.Is(execution.bodyError, membuffer.ErrBudgetExhausted) {
				err = execution.bodyError
			}
		}
	}()
	// Release the VM before cancellation so a healthy Node worker can be reused.
	defer vm.Close()
	if err := vm.SetHostFunc(execution.hostCall); err != nil {
		return nil, err
	}
	if err := vm.SetBinaryHostFunc(execution.hostCallBinary); err != nil {
		return nil, err
	}
	reqMsg, reqBin := runtimeMessage(in.Request, in.FullHeaderMode, in.BinaryBodyMode, in.BodyLimit)
	respMsg, respBin := runtimeMessage(in.Response, in.FullHeaderMode, in.BinaryBodyMode, in.BodyLimit)
	input, err := jsonv2.Marshal(invocationJSON{
		Domain: in.Domain, CronExp: in.CronExp, Trigger: in.Trigger,
		Request: reqMsg, Response: respMsg,
		Name: in.ScriptName, Type: in.ScriptType, Argument: in.Argument,
		ArgumentSet: in.ArgumentSet || in.Argument != "",
		Binary:      in.BinaryBodyMode, FullHeaders: in.FullHeaderMode,
		StartTime: float64(started.UnixMilli()) / 1000, SessionID: sessionID,
		Environment: r.environment, AllowInsecure: r.opts.AllowInsecure,
	}, jsontext.AllowInvalidUTF8(true))
	if err != nil {
		return nil, err
	}
	if err := vm.RunScript(vmRunInput{
		InputJSON:    input,
		RequestBody:  reqBin,
		ResponseBody: respBin,
		Source:       source,
		ScriptName:   in.ScriptName,
	}); err != nil {
		return nil, err
	}
	return execution.waitResult(vm)
}

func runtimeMessage(m *Message, fullHeaders, binaryMode bool, bodyLimit int64) (*messageJSON, []byte) {
	if m == nil {
		return nil, nil
	}
	msg := &messageJSON{
		URL:      m.URL,
		Method:   m.Method,
		ID:       m.ID,
		Headers:  runtimeHeaders(m.Headers, fullHeaders),
		Status:   m.Status,
		Trailers: runtimeTrailers(m.Trailers, fullHeaders),
	}
	if len(m.Body) == 0 {
		return msg, nil
	}
	if binaryMode {
		return msg, m.Body
	}
	if textBodyNeedsBase64(m.Body, bodyLimit) {
		msg.BodyBase64 = m.Body
		return msg, nil
	}
	text, _ := decodeUTF8Bytes(m.Body, false, false)
	msg.Body = &text
	return msg, nil
}

func populatedTrailers(trailers http.Header) http.Header {
	var out http.Header
	for k, values := range trailers {
		if len(values) == 0 {
			continue
		}
		if out == nil {
			out = make(http.Header, len(trailers))
		}
		out[k] = values
	}
	return out
}
