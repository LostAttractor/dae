// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"time"

	"github.com/daeuniverse/dae/common/resource"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/membuffer"
)

var noopRelease = func() {}

func (e *Engine) slotReleaser() func() {
	if e.releaseSlot != nil {
		return e.releaseSlot
	}
	return func() { <-e.slots }
}

func (e *Engine) acquire(ctx context.Context, kind string) (func(), error) {
	if slot, _ := ctx.Value(executionSlotKey{}).(*httpExecutionSlot); slot != nil && slot.slots == e.slots && slot.release != nil {
		return noopRelease, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case e.slots <- struct{}{}:
		e.metrics.observeWait(kind, 0)
		return e.slotReleaser(), nil
	default:
	}
	started := time.Now()
	select {
	case e.slots <- struct{}{}:
		e.metrics.observeWait(kind, time.Since(started).Seconds())
		return e.slotReleaser(), nil
	case <-ctx.Done():
		e.metrics.observeWait(kind, time.Since(started).Seconds())
		return nil, ctx.Err()
	}
}

func (e *Engine) scriptTimeout(s *Script) time.Duration {
	if s.Timeout > 0 {
		return s.Timeout
	}
	return e.options.ScriptTimeout
}

// Every script entry point uses the same declared metadata, body limits and
// source refresh behavior. Callers supply only their event-specific input.
func (e *Engine) runInvocation(ctx context.Context, module *Module, script *Script, invocation Invocation) (*Result, error) {
	defer func(started time.Time) {
		e.metrics.observeDuration(script.Type, time.Since(started).Seconds())
	}(time.Now())
	if script.Type == "http-request" || script.Type == "http-response" {
		invocation.Scope = e.requestScope(ctx, script)
	}
	invocation.ModuleName = module.Name
	invocation.ScriptName, invocation.ScriptType, invocation.ScriptPath = script.Name, script.Type, script.Path
	invocation.Argument, invocation.ArgumentSet = script.Argument, script.ArgumentSet
	invocation.BinaryBodyMode, invocation.FullHeaderMode = script.BinaryBodyMode, script.FullHeaderMode
	invocation.CronExp, invocation.Timeout = script.CronExp, e.scriptTimeout(script)
	invocation.BodyMemory, invocation.BodyLimit = e.options.BodyMemory, e.options.MaxBodySize
	source := script.Source
	if script.Debug {
		path := resource.Source{Location: script.Path}
		if !path.Remote() {
			result, err := resource.Read(ctx, nil, path, resource.ReadOptions{MaxBytes: MaxScriptBytes})
			if err != nil {
				return nil, err
			}
			source = string(result.Data)
		}
	}
	return e.options.Runtime.Run(ctx, source, invocation)
}

// CPU work shares one admission limit, including matching and decoding. Network
// body reads temporarily surrender the slot; neither network nor queue time is
// charged to a script's execution budget.
type executionSlotKey struct{}

type httpExecutionSlot struct {
	slots   chan struct{}
	kind    string
	release func()
}

func (e *Engine) beginHTTPProcessing(req *plugin.Request, kind string) (*regexBudget, func(*error), error) {
	r := req.Head
	ctx, budget := withRegexBudgetHandle(r.Context())
	release, err := e.acquire(ctx, kind)
	if err != nil {
		return nil, nil, err
	}
	slot := &httpExecutionSlot{slots: e.slots, kind: kind, release: release}
	req.WithContext(context.WithValue(ctx, executionSlotKey{}, slot))
	return budget, func(result *error) {
		defer func() {
			if slot.release != nil {
				slot.release()
				slot.release = nil
			}
		}()
		defer func() { req.WithContext(ctx) }()
		if budgetErr := r.Context().Err(); budgetErr != nil {
			e.metrics.skip(kind, traceErrorReason(budgetErr))
			*result = budgetErr
			return
		}
		if budgetErr := budget.currentErr(); budgetErr != nil {
			e.metrics.skip(kind, traceErrorReason(budgetErr))
			*result = budgetErr
		}
	}, nil
}

// snapshotHTTPBody retains the original representation for forwarding. Only
// request cancellation interrupts a network read; execution timeouts begin
// after this function returns. Memory and body-size limits still bound storage.
func (e *Engine) snapshotHTTPBody(ctx context.Context, body *plugin.Body, limit int64) (view *membuffer.View, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if slot, _ := ctx.Value(executionSlotKey{}).(*httpExecutionSlot); slot != nil && slot.slots == e.slots && slot.release != nil {
		slot.release()
		slot.release = nil
		defer func() {
			var admissionErr error
			slot.release, admissionErr = e.acquire(ctx, slot.kind)
			if admissionErr != nil {
				view.Close()
				view, err = nil, admissionErr
			}
		}()
	}
	return body.Snapshot(ctx, limit)
}
