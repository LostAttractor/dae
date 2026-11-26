// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/membuffer"
	"golang.org/x/net/http/httpguts"
)

var errScriptAbort = errors.New("request aborted by script")

func (e *Engine) matchScript(kind string, request *http.Request) (*Module, *Script) {
	input := urlMatchInput{raw: request.URL.String()}
	return e.matchScriptWith(kind, request, &input, regexBudgetFor(request.Context()))
}

func (e *Engine) matchScriptWith(kind string, request *http.Request, urlInput *urlMatchInput, budget *regexBudget) (*Module, *Script) {
	mods, flags := e.activeModuleRules()
	isReq := kind == "http-request"
	if isReq {
		if flags&hasReqScripts == 0 {
			return nil, nil
		}
	} else if kind == "http-response" {
		if flags&hasRespScripts == 0 {
			return nil, nil
		}
	} else {
		return nil, nil
	}
	var sni string
	if request.TLS != nil {
		sni = request.TLS.ServerName
	}
	var urlBuf [3]string
	urls := appendScriptMatchURLs(urlBuf[:0], request.URL, urlInput.raw, request.Host, sni)
	ctx := request.Context()
	if len(urls) == 1 {
		for _, mod := range mods {
			scripts := mod.respScripts
			if isReq {
				scripts = mod.reqScripts
			}
			for _, entry := range scripts {
				if budget.matchInput(ctx, entry.script.pattern, urlInput) {
					return entry.module, entry.script
				}
			}
		}
		return nil, nil
	}
	var inputs [3]urlMatchInput
	inputs[0] = *urlInput
	for i := 1; i < len(urls); i++ {
		inputs[i].raw = urls[i]
	}
	for _, mod := range mods {
		scripts := mod.respScripts
		if isReq {
			scripts = mod.reqScripts
		}
		for _, entry := range scripts {
			for i := range len(urls) {
				if budget.matchInput(ctx, entry.script.pattern, &inputs[i]) {
					return entry.module, entry.script
				}
			}
		}
	}
	return nil, nil
}

// Runtime matching and diagnostics use the same URL aliases. SNI carries no
// port, so its alias retains the request URL's explicit destination port.
func scriptMatchURLs(target *url.URL, host, sni string) []string {
	return appendScriptMatchURLs(make([]string, 0, 3), target, target.String(), host, sni)
}

func appendScriptMatchURLs(urls []string, target *url.URL, rawURL, host, sni string) []string {
	urls = append(urls, rawURL)
	var hostAlias string
	if host != "" && host != target.Host {
		hostAlias = host
		alias := target.Clone()
		alias.Host = hostAlias
		urls = append(urls, alias.String())
	}
	if sni != "" {
		sniHost := sni
		if port := target.Port(); port != "" {
			sniHost = net.JoinHostPort(sni, port)
		}
		if sniHost != target.Host && sniHost != hostAlias {
			alias := target.Clone()
			alias.Host = sniHost
			urls = append(urls, alias.String())
		}
	}
	return urls
}

func (e *Engine) processRequest(exchange *plugin.Exchange) (response *plugin.Response, err error) {
	r, client := exchange.Request.Head, exchange.Client
	budget, finish, err := e.beginHTTPProcessing(exchange.Request, "http-request")
	if err != nil {
		return nil, err
	}
	defer finish(&err)
	mods, flags := e.activeModuleRules()
	if flags&(hasReqHeaders|hasURLRewrites|hasMapLocals|hasReqBodies|hasReqScripts) == 0 {
		e.traceRequest(r, "script_skip", "phase", "http-request", "reason", "no_match")
		return nil, nil
	}
	urlInput := urlMatchInput{raw: r.URL.String()}
	if flags&hasReqHeaders != 0 {
		r.Header.Set("Host", r.Host)
		if err := e.rewriteHeadersWith("http-request", mods, r, r.Header, &urlInput, budget); err != nil {
			return nil, err
		}
		if host := r.Header.Get("Host"); host != "" {
			r.Host = host
			r.Header.Del("Host")
		}
	}
	if flags&hasURLRewrites != 0 {
		resp, rewritten, err := e.rewriteURLWith(r, mods, &urlInput, budget)
		if err != nil {
			return nil, err
		}
		if resp != nil {
			return exchange.NewResponse(resp), nil
		}
		if rewritten {
			urlInput = urlMatchInput{raw: r.URL.String()}
		}
	}
	if flags&hasMapLocals != 0 {
		if resp, err := e.mapLocalWith(r, &urlInput, budget); resp != nil || err != nil {
			if err != nil {
				return nil, err
			}
			return exchange.NewResponse(resp), nil
		}
	}
	if flags&hasReqBodies != 0 {
		if err := e.rewriteRequestBodyWith(exchange, &urlInput, budget); err != nil {
			return nil, err
		}
	}
	module, s := e.matchScriptWith("http-request", r, &urlInput, budget)
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	if err := budget.currentErr(); err != nil {
		return nil, err
	}
	if s == nil {
		e.traceRequest(r, "script_skip", "phase", "http-request", "reason", "no_match")
		return nil, nil
	}
	execution := e.traceScript(r, s)
	defer func() { execution.finish(err) }()
	message := requestMessage(r, urlInput.raw)
	canReplaceBody := len(r.TransferEncoding) == 0 && !strings.EqualFold(r.Header.Get("Expect"), "100-continue")
	var raw *membuffer.View
	if s.RequiresBody {
		raw, err = e.snapshotHTTPBody(r.Context(), exchange.Request.Body(), e.scriptBodyLimit(s))
		if errors.Is(err, membuffer.ErrBudgetExhausted) {
			execution.outcome, execution.reason = "skipped", traceErrorReason(err)
			e.logRequest(r, fmt.Sprintf("Surge script %q skipped; forwarding original request", s.Name), err)
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), e.scriptTimeout(s))
	defer cancel()
	if raw != nil {
		body, err := decodeBodyView(ctx, raw, strings.Join(r.Header.Values("Content-Encoding"), ","), e.scriptBodyLimit(s))
		if err != nil {
			if r.Context().Err() != nil {
				return nil, r.Context().Err()
			}
			if errors.Is(err, membuffer.ErrTooLarge) {
				return nil, err
			}
			execution.outcome, execution.reason = "skipped", traceErrorReason(err)
			e.logRequest(r, fmt.Sprintf("Surge script %q skipped; forwarding original request", s.Name), err)
			return nil, nil
		}
		defer body.Close()
		message.Body = body.Bytes()
	}
	execution.start(ctx)
	result, err := e.runInvocation(ctx, module, s, Invocation{Request: message, HTTPClient: client})
	if err != nil {
		execution.failed(err)
		e.logRequest(r, fmt.Sprintf("Surge script %q failed; forwarding original request", s.Name), err)
		return nil, nil
	}
	defer result.Close()
	if result.Abort {
		return nil, errScriptAbort
	}
	if result.Response != nil {
		execution.outcome = "synthetic"
		response, err := responseFromResult(r, result.Response)
		if err != nil {
			return nil, err
		}
		return exchange.NewResponse(response), nil
	}
	if result.URL != nil {
		if err := replaceURL(r, *result.URL); err != nil {
			return nil, err
		}
		execution.outcome = "success"
	}
	if result.Headers != nil {
		headers, err := validateResultHeadersInPlace(result.Headers)
		if err != nil {
			return nil, err
		}
		r.Header = headers
		if host := headers.Get("Host"); host != "" {
			r.Host = host
			headers.Del("Host")
		}
		// Go owns framing. Script-supplied values cannot create request smuggling.
		r.Header.Del("Content-Length")
		r.Header.Del("Transfer-Encoding")
		execution.outcome = "success"
	}
	if s.RequiresBody && canReplaceBody && result.Body != nil {
		if err := exchange.Request.Body().Replace(result.Body); err != nil {
			return nil, err
		}
		execution.outcome = "success"
	}
	return nil, nil
}

func (e *Engine) processResponse(request *plugin.Request, client *http.Client, response *plugin.Response) (err error) {
	r := response.Head
	budget, finish, err := e.beginHTTPProcessing(request, "http-response")
	if err != nil {
		return err
	}
	defer finish(&err)
	mods, flags := e.activeModuleRules()
	if flags&(hasRespHeaders|hasRespBodies|hasRespScripts) == 0 {
		e.traceRequest(r.Request, "script_skip", "phase", "http-response", "reason", "no_match")
		return nil
	}
	urlInput := urlMatchInput{raw: r.Request.URL.String()}
	if flags&hasRespHeaders != 0 {
		if err := e.rewriteHeadersWith("http-response", mods, r.Request, r.Header, &urlInput, budget); err != nil {
			return err
		}
	}
	if flags&hasRespBodies != 0 {
		if err := e.rewriteResponseBodyWith(response, &urlInput, budget); err != nil {
			return err
		}
	}
	module, s := e.matchScriptWith("http-response", r.Request, &urlInput, budget)
	if err := r.Request.Context().Err(); err != nil {
		return err
	}
	if err := budget.currentErr(); err != nil {
		return err
	}
	if s == nil {
		e.traceRequest(r.Request, "script_skip", "phase", "http-response", "reason", "no_match")
		return nil
	}
	execution := e.traceScript(r.Request, s)
	defer func() { execution.finish(err) }()
	if r.StatusCode == http.StatusSwitchingProtocols {
		execution.outcome, execution.reason = "skipped", "protocol_upgrade"
		e.traceRequest(r.Request, "script_skip", "phase", "http-response", "reason", execution.reason)
		return nil
	}
	message := &Message{Status: r.StatusCode, Headers: r.Header}
	hasBody := responseHasBody(r.Request.Method, r.StatusCode)
	editBody := s.RequiresBody && responseBodyReplaceable(r.Request.Method, r.StatusCode)
	var raw *membuffer.View
	if editBody {
		raw, err = e.snapshotHTTPBody(r.Request.Context(), response.Body(), e.scriptBodyLimit(s))
		if errors.Is(err, membuffer.ErrTooLarge) || errors.Is(err, membuffer.ErrBudgetExhausted) {
			execution.outcome, execution.reason = "skipped", traceErrorReason(err)
			e.logRequest(r.Request, fmt.Sprintf("Surge script %q skipped; forwarding original response", s.Name), err)
			return nil
		}
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(r.Request.Context(), e.scriptTimeout(s))
	defer cancel()
	if raw != nil {
		body, err := decodeBodyView(ctx, raw, strings.Join(r.Header.Values("Content-Encoding"), ","), e.scriptBodyLimit(s))
		if err != nil {
			if r.Request.Context().Err() != nil {
				return r.Request.Context().Err()
			}
			execution.outcome, execution.reason = "skipped", traceErrorReason(err)
			e.logRequest(r.Request, fmt.Sprintf("Surge script %q skipped; forwarding original response", s.Name), err)
			return nil
		}
		defer body.Close()
		message.Body = body.Bytes()
	}
	// net/http populates trailers after the response body reaches EOF.
	if editBody && len(r.Trailer) > 0 {
		message.Trailers = populatedTrailers(r.Trailer)
	}
	execution.start(ctx)
	result, err := e.runInvocation(ctx, module, s, Invocation{Request: requestMessage(r.Request, urlInput.raw), Response: message, HTTPClient: client})
	if err != nil {
		execution.failed(err)
		e.logRequest(r.Request, fmt.Sprintf("Surge script %q failed; forwarding original response", s.Name), err)
		return nil
	}
	defer result.Close()
	if result.Abort || !s.RequiresBody && result.Body != nil {
		return errScriptAbort
	}
	if result.Headers != nil {
		headers, err := validateResultHeadersInPlace(result.Headers)
		if err != nil {
			return err
		}
		r.Header = headers
		r.Header.Del("Content-Length")
		r.Header.Del("Transfer-Encoding")
		removeHopHeaders(r.Header)
		execution.outcome = "success"
	}
	if result.Status != 0 {
		if result.Status < 200 || result.Status > 599 {
			return fmt.Errorf("invalid script response status %d", result.Status)
		}
		r.StatusCode = result.Status
		r.Status = fmt.Sprintf("%d %s", result.Status, http.StatusText(result.Status))
		execution.outcome = "success"
	}
	if result.Trailers != nil {
		trailers, err := validateResultTrailersInPlace(result.Trailers)
		if err != nil {
			return err
		}
		if err := response.SetTrailers(trailers); err != nil {
			return err
		}
		execution.outcome = "success"
	}
	if editBody && result.Body != nil {
		if err := response.Body().Replace(result.Body); err != nil {
			return err
		}
		execution.outcome = "success"
	}
	if hasBody && !responseHasBody(r.Request.Method, r.StatusCode) {
		for _, name := range []string{"Content-MD5", "Digest", "Content-Digest"} {
			r.Header.Del(name)
		}
	}
	return nil
}

func responseHasBody(method string, status int) bool {
	return method != http.MethodHead && status >= 200 && status != http.StatusNoContent && status != http.StatusResetContent && status != http.StatusNotModified
}

// A range of the representation passes through; plugin.Body rejects replacing it.
func responseBodyReplaceable(method string, status int) bool {
	return responseHasBody(method, status) && status != http.StatusPartialContent
}

// URL rewrites stop at the first match, including an in-place URL change.
func (e *Engine) firstURLRewrite(ctx context.Context, rawURL string) (*Module, int) {
	budget := regexBudgetFor(ctx)
	input := urlMatchInput{raw: rawURL}
	for _, module := range e.options.Modules {
		for i := range module.URLRewrites {
			if budget.matchInput(ctx, module.URLRewrites[i].pattern, &input) {
				return module, i
			}
		}
	}
	return nil, -1
}

func (e *Engine) rewriteURL(r *http.Request) (*http.Response, error) {
	input := urlMatchInput{raw: r.URL.String()}
	mods, _ := e.activeModuleRules()
	resp, _, err := e.rewriteURLWith(r, mods, &input, regexBudgetFor(r.Context()))
	return resp, err
}

func (e *Engine) rewriteURLWith(r *http.Request, mods []*moduleRuleIndex, urlInput *urlMatchInput, budget *regexBudget) (*http.Response, bool, error) {
	ctx := r.Context()
	for _, mod := range mods {
		m := mod.module
		for i := range m.URLRewrites {
			rule := &m.URLRewrites[i]
			if !budget.matchInput(ctx, rule.pattern, urlInput) {
				continue
			}
			rewrite := *rule
			e.traceRequest(r, "url_rewrite_match", "module", m.Name, "rule", i+1, "action", rewrite.Type)
			e.metrics.match("url_rewrite")
			target, err := rewrite.rewriteWith(ctx, budget, urlInput.raw)
			if err != nil {
				return nil, false, err
			}
			resp, err := applyURLRewrite(r, rewrite, target)
			return resp, resp == nil && err == nil, err
		}
	}
	return nil, false, nil
}

// Applying a declarative URL rule only edits the private request or constructs
// a response, so runtime execution and explanation can use the same behavior.
func applyURLRewrite(r *http.Request, rewrite URLRewrite, target string) (*http.Response, error) {
	switch rewrite.Type {
	case "reject":
		return syntheticResponse(r, http.StatusForbidden, nil, nil), nil
	case "302", "307":
		code, _ := strconv.Atoi(rewrite.Type)
		return syntheticResponse(r, code, http.Header{"Location": {target}}, nil), nil
	case "header":
		if err := replaceURL(r, target); err != nil {
			return nil, err
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported URL rewrite type %q", rewrite.Type)
	}
}

func (e *Engine) rewriteHeadersWith(kind string, mods []*moduleRuleIndex, request *http.Request, headers http.Header, urlInput *urlMatchInput, budget *regexBudget) error {
	ctx := request.Context()
	isReq := kind == "http-request"
	for _, mod := range mods {
		rules := mod.respHeaders
		if isReq {
			rules = mod.reqHeaders
		}
		for _, entry := range rules {
			if budget.matchInput(ctx, entry.rule.pattern, urlInput) {
				e.traceRequest(request, "header_rewrite_match", "module", entry.module, "rule", entry.index, "phase", kind, "action", entry.rule.Action)
				e.metrics.match("header_rewrite")
				if err := entry.rule.applyWith(ctx, budget, headers); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (e *Engine) scriptBodyLimit(s *Script) int64 {
	if s.MaxSize > 0 {
		return min(s.MaxSize, e.options.MaxBodySize)
	}
	return e.options.MaxBodySize
}

func requestMessage(r *http.Request, rawURL string) *Message {
	headers := make(http.Header, len(r.Header)+1)
	maps.Copy(headers, r.Header)
	headers["Host"] = []string{r.Host}
	_, id := plugin.IDs(r.Context())
	return &Message{URL: rawURL, Method: r.Method, Headers: headers, ID: id}
}

func resultHeaders(values http.Header) (http.Header, error) {
	headers := make(http.Header, len(values))
	for k, entries := range values {
		if !httpguts.ValidHeaderFieldName(k) {
			return nil, fmt.Errorf("invalid script header %q", k)
		}
		canonical := http.CanonicalHeaderKey(k)
		for _, v := range entries {
			if !httpguts.ValidHeaderFieldValue(v) {
				return nil, fmt.Errorf("invalid script header %q", k)
			}
		}
		if existing := headers[canonical]; existing == nil {
			headers[canonical] = slices.Clone(entries)
		} else {
			headers[canonical] = append(existing, entries...)
		}
	}
	return headers, nil
}

func validateResultHeadersInPlace(values http.Header) (http.Header, error) {
	needsCanonical := false
	for k, entries := range values {
		if !httpguts.ValidHeaderFieldName(k) {
			return nil, fmt.Errorf("invalid script header %q", k)
		}
		if http.CanonicalHeaderKey(k) != k {
			needsCanonical = true
		}
		for _, v := range entries {
			if !httpguts.ValidHeaderFieldValue(v) {
				return nil, fmt.Errorf("invalid script header %q", k)
			}
		}
	}
	if needsCanonical {
		return resultHeaders(values)
	}
	return values, nil
}

func resultTrailers(values http.Header) (http.Header, error) {
	headers, err := resultHeaders(values)
	if err != nil {
		return nil, err
	}
	for key := range headers {
		if !httpguts.ValidTrailerHeader(key) {
			return nil, fmt.Errorf("invalid script trailer %q", key)
		}
	}
	return headers, nil
}

func validateResultTrailersInPlace(values http.Header) (http.Header, error) {
	headers, err := validateResultHeadersInPlace(values)
	if err != nil {
		return nil, err
	}
	for key := range headers {
		if !httpguts.ValidTrailerHeader(key) {
			return nil, fmt.Errorf("invalid script trailer %q", key)
		}
	}
	return headers, nil
}

func replaceURL(r *http.Request, target string) error {
	u, err := url.Parse(target)
	if err != nil {
		return err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("script URL must be an absolute HTTP(S) URL without credentials or fragment")
	}
	r.URL, r.Host = u, u.Host
	return nil
}

func syntheticResponse(request *http.Request, status int, header http.Header, body []byte) *http.Response {
	if header == nil {
		header = make(http.Header)
	}
	removeHopHeaders(header)
	if status != http.StatusNotModified {
		header.Del("Content-Length")
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: request}
}

func responseFromResult(request *http.Request, result *Result) (*http.Response, error) {
	status := result.Status
	if status == 0 {
		status = http.StatusOK
	}
	if status < 200 || status > 599 {
		return nil, fmt.Errorf("invalid synthetic response status %d", status)
	}
	header, err := resultHeaders(result.Headers)
	if err != nil {
		return nil, err
	}
	removeHopHeaders(header)
	response := &http.Response{StatusCode: status, Header: header, Body: http.NoBody, Request: request}
	if result.Body != nil {
		response.Body = result.Body.Open()
		response.ContentLength = int64(len(result.Body.Bytes()))
	} else if request.Method == http.MethodHead || status == http.StatusNotModified {
		// An omitted body says nothing about the GET representation's size.
		response.ContentLength = -1
		if values := header.Values("Content-Length"); len(values) == 1 {
			if length, err := strconv.ParseUint(strings.TrimSpace(values[0]), 10, 63); err == nil {
				response.ContentLength = int64(length)
			}
		}
	}
	if status != http.StatusNotModified || response.ContentLength < 0 {
		header.Del("Content-Length")
	} else if len(header.Values("Content-Length")) != 0 {
		// An explicit body replaces the declared representation length.
		header.Set("Content-Length", strconv.FormatInt(response.ContentLength, 10))
	}
	if result.Trailers != nil {
		response.Trailer, err = resultTrailers(result.Trailers)
		if err != nil {
			_ = response.Body.Close()
			return nil, err
		}
	}
	return response, nil
}

func removeHopHeaders(header http.Header) {
	for name := range strings.SplitSeq(header.Get("Connection"), ",") {
		header.Del(strings.TrimSpace(name))
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Alt-Svc"} {
		header.Del(name)
	}
}
