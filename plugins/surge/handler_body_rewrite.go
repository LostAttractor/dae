// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/membuffer"
)

func (e *Engine) rewriteResponseBody(response *plugin.Response) error {
	r := response.Head
	if r.Request == nil || r.Request.URL == nil || !responseBodyReplaceable(r.Request.Method, r.StatusCode) {
		return nil
	}
	input := urlMatchInput{raw: r.Request.URL.String()}
	return e.rewriteResponseBodyWith(response, &input, regexBudgetFor(r.Request.Context()))
}

func (e *Engine) rewriteResponseBodyWith(response *plugin.Response, urlInput *urlMatchInput, budget *regexBudget) error {
	r := response.Head
	if r.Request == nil || r.Request.URL == nil || !responseBodyReplaceable(r.Request.Method, r.StatusCode) {
		return nil
	}
	rules := e.activeConnRules().respBodies
	if len(rules) == 0 {
		return nil
	}
	body, err := e.rewriteBodyWith("http-response", rules, r.Request, response.Body(), r.Header, r.ContentLength, urlInput, budget)
	defer body.Close()
	if body != nil {
		return response.Body().Replace(body)
	}
	return err
}

func (e *Engine) rewriteRequestBody(exchange *plugin.Exchange) error {
	r := exchange.Request.Head
	input := urlMatchInput{raw: r.URL.String()}
	return e.rewriteRequestBodyWith(exchange, &input, regexBudgetFor(r.Context()))
}

func (e *Engine) rewriteRequestBodyWith(exchange *plugin.Exchange, urlInput *urlMatchInput, budget *regexBudget) error {
	rules := e.activeConnRules().reqBodies
	if len(rules) == 0 {
		return nil
	}
	r := exchange.Request.Head
	body, err := e.rewriteBodyWith("http-request", rules, r, exchange.Request.Body(), r.Header, r.ContentLength, urlInput, budget)
	defer body.Close()
	if body != nil {
		return exchange.Request.Body().Replace(body)
	}
	return err
}

// Rewrites share one body snapshot and budget. Failed expressions keep the
// preceding value; response overflow replays the original, request overflow fails.
func (e *Engine) rewriteBodyWith(kind string, rules []connBodyRewrite, request *http.Request, source *plugin.Body, header http.Header, length int64, urlInput *urlMatchInput, budget *regexBudget) (*membuffer.View, error) {
	var matches []connBodyRewrite
	reqCtx := request.Context()
	for _, entry := range rules {
		if budget.matchInput(reqCtx, entry.rule.pattern, urlInput) {
			matches = append(matches, entry)
			e.traceRequest(request, "body_rewrite_match", "module", entry.module, "rule", entry.index, "phase", kind)
			e.metrics.match("body_rewrite")
		}
	}
	if err := reqCtx.Err(); err != nil {
		return nil, err
	}
	if err := budget.currentErr(); err != nil {
		return nil, err
	}
	if len(matches) == 0 {
		return nil, nil
	}
	isRequest := kind == "http-request"
	if isRequest && (len(request.TransferEncoding) != 0 || strings.EqualFold(header.Get("Expect"), "100-continue")) {
		e.traceRequest(request, "body_rewrite_skip", "reason", "request_framing")
		return nil, nil
	}
	limit := e.options.MaxBodySize
	if length > limit {
		if isRequest {
			return nil, membuffer.ErrTooLarge
		}
		e.metrics.skip("body_rewrite", "body_limit")
		e.traceRequest(request, "body_rewrite_skip", "reason", "body_limit")
		return nil, nil
	}
	raw, err := e.snapshotHTTPBody(reqCtx, source, limit)
	if err != nil {
		replay := errors.Is(err, membuffer.ErrBudgetExhausted) || !isRequest && errors.Is(err, membuffer.ErrTooLarge)
		if reqCtx.Err() != nil {
			err, replay = reqCtx.Err(), false
		}
		if !replay {
			e.metrics.skip("body_rewrite", "read_failed")
			e.traceRequest(request, "body_rewrite_skip", "reason", "read_failed")
			return nil, err
		}
		e.metrics.skip("body_rewrite", traceErrorReason(err))
		e.traceRequest(request, "body_rewrite_skip", "reason", traceErrorReason(err))
		e.logRequest(request, "Surge Body Rewrite skipped; forwarding original body", err)
		return nil, nil
	}
	defer raw.Close()
	release, err := e.acquire(reqCtx, "body_rewrite")
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(reqCtx, e.options.ScriptTimeout)
	defer cancel()
	body, err := decodeBodyView(ctx, raw, strings.Join(header.Values("Content-Encoding"), ","), limit)
	if err != nil {
		if err := reqCtx.Err(); err != nil {
			return nil, err
		}
		if isRequest && errors.Is(err, membuffer.ErrTooLarge) {
			return nil, err
		}
		reason := "decode_failed"
		if errors.Is(err, membuffer.ErrTooLarge) || errors.Is(err, membuffer.ErrBudgetExhausted) || errors.Is(err, context.DeadlineExceeded) {
			reason = traceErrorReason(err)
		}
		e.metrics.skip("body_rewrite", reason)
		e.traceRequest(request, "body_rewrite_skip", "reason", reason)
		e.logRequest(request, "Surge Body Rewrite skipped; forwarding original body", err)
		return nil, nil
	}
	decoded := body
	defer func() {
		if body != decoded {
			body.Close()
		}
	}()
	defer decoded.Close()
	for _, match := range matches {
		tracing := e.tracing()
		var started time.Time
		if tracing {
			started = time.Now()
		}
		output, err := match.rule.Apply(ctx, body.Bytes(), limit, e.options.BodyMemory)
		if err != nil {
			e.metrics.skip("body_rewrite", traceErrorReason(err))
			if tracing {
				e.traceRequest(request, "body_rewrite_end", "module", match.module, "rule", match.index, "outcome", "failed", "reason", traceErrorReason(err), "elapsed_ms", time.Since(started).Milliseconds())
			}
			e.logRequest(request, fmt.Sprintf("Surge Body Rewrite module=%q rule=%d failed; keeping previous body", match.module, match.index), err)
			if budget.currentErr() != nil || ctx.Err() != nil {
				break
			}
			continue
		}
		if tracing {
			outcome := "unchanged"
			if output != nil && !bytes.Equal(output.Bytes(), body.Bytes()) {
				outcome = "modified"
			}
			e.traceRequest(request, "body_rewrite_end", "module", match.module, "rule", match.index, "outcome", outcome, "elapsed_ms", time.Since(started).Milliseconds())
		}
		if output != nil {
			if body != decoded {
				body.Close()
			}
			body = output
		}
	}
	if body == decoded || bytes.Equal(body.Bytes(), decoded.Bytes()) {
		return nil, nil
	}
	return body.Clone(), nil
}
