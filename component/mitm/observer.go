// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/membuffer"
)

// FlowObserver receives structured L7 HTTP/WebSocket/gRPC exchange events from
// the MITM host. Active is checked on the hot path before allocating any
// observation state.
type FlowObserver interface {
	Active() bool
	// MetadataSession identifies continuous demand for summaries of already-admitted HTTP.
	MetadataSession() *time.Time
	// Body data is borrowed for the duration of this callback.
	ObserveHTTP(event *HTTPExchangeEvent)
}

type observerHolder struct {
	obs FlowObserver
}

// SetObserver atomically installs or clears the L7 FlowObserver on h.
func (h *Host) SetObserver(obs FlowObserver) {
	if h == nil {
		return
	}
	if obs == nil {
		h.observer.Store(nil)
		return
	}
	h.observer.Store(&observerHolder{obs: obs})
}

// Observer returns the currently configured FlowObserver, or nil.
func (h *Host) Observer() FlowObserver {
	if h == nil {
		return nil
	}
	holder := h.observer.Load()
	if holder == nil {
		return nil
	}
	return holder.obs
}

func (h *Host) activeObserver() *observerHolder {
	if h == nil {
		return nil
	}
	holder := h.observer.Load()
	if holder == nil || holder.obs == nil || !holder.obs.Active() {
		return nil
	}
	return holder
}

// HTTPTimings breaks down wall-clock stages of an observed L7 exchange.
type HTTPTimings struct {
	TLS        time.Duration
	PluginReq  time.Duration
	Dial       time.Duration
	TTFB       time.Duration
	PluginResp time.Duration
	Transfer   time.Duration
}

// HeaderField represents one observed HTTP header or trailer value.
type HeaderField struct {
	Name     string
	Value    string
	Redacted bool
	Length   int
}

// HeaderDiff records a single header mutation performed by an HTTP plugin.
type HeaderDiff struct {
	Side   string // "request" or "response"
	Action string // "add", "modify", or "remove"
	Name   string
}

// PluginStepTrace records runtime mutations and timing for one matched HTTP plugin.
type PluginStepTrace struct {
	InstanceID    string
	Type          string
	MatchedScope  string
	Duration      time.Duration
	Action        string // pass, rewrite, local_response, abort, error
	RewrittenURL  string
	LocalStatus   int
	HeaderChanges []HeaderDiff
	BodyAction    string // none, replaced, transformed
	Error         string
}

// UpstreamObservation combines dialer route attribution with connection reuse state.
type UpstreamObservation struct {
	UpstreamMeta
	Reused bool
}

// ClientObservation captures client identity metadata for an L7 exchange.
type ClientObservation struct {
	Source       netip.AddrPort
	Destination  netip.AddrPort
	MAC          [6]byte
	SourceOrigin plugin.SourceOrigin
	PID          uint32
	ProcessName  string
	IfIndex      uint32
}

// CapturedBody stores a bounded prefix of raw wire body bytes captured under
// the dedicated inspector memory sub-budget.
type CapturedBody struct {
	view            *membuffer.View
	ContentType     string
	ContentEncoding string
	GRPCEncoding    string
	Data            []byte
	RawBytes        int64
	Truncated       bool
	OmittedReason   string
}

// WSFrameSummary summarizes one observed RFC 6455 WebSocket frame.
type WSFrameSummary struct {
	Seq        uint64
	Direction  string // "tx" (client->server) or "rx" (server->client)
	Timestamp  time.Time
	Opcode     string // continuation, text, binary, close, ping, pong
	Fin        bool
	PayloadLen int64
	Preview    []byte
	Truncated  bool
}

// GRPCTrace summarizes gRPC framing and status trailers for an observed RPC.
type GRPCTrace struct {
	Service         string
	Method          string
	Encoding        string
	Status          string
	Message         string
	RequestFrames   int
	ResponseFrames  int
	RequestLengths  []int64
	ResponseLengths []int64
}

// HTTPExchangeEvent is emitted to FlowObserver when an intercepted L7 exchange finishes.
type HTTPExchangeEvent struct {
	MetadataSession  *time.Time
	ID               string
	FlowID           uint64
	ConnectionID     string
	RequestID        string
	StartedAt        time.Time
	FinishedAt       time.Time
	Duration         time.Duration
	Timings          HTTPTimings
	Scheme           string // http, https, ws, wss
	Protocol         string // HTTP/1.1, HTTP/2.0, HTTP/3.0
	Kind             string // http, websocket, grpc
	ALPN             string
	SNI              string
	ConnectionHost   string
	RequestAuthority string
	Coalesced        bool
	Method           string
	URL              string
	Host             string
	Path             string
	Status           int
	Outcome          string // ok, error, aborted, local_response, upgraded
	ContentType      string
	RequestBytes     int64
	ResponseBytes    int64
	RequestHeaders   []HeaderField
	ResponseHeaders  []HeaderField
	ResponseTrailers []HeaderField
	PluginSteps      []PluginStepTrace
	PluginMutated    bool
	LocalResponse    bool
	TLSClientRandom  string
	TLSVersion       string
	TLSCipher        string
	Upstream         *UpstreamObservation
	Client           ClientObservation
	Ingress          IngressMeta
	Error            string

	RequestBody  *CapturedBody
	ResponseBody *CapturedBody

	WSRxBytes  uint64
	WSTxBytes  uint64
	WSRxFrames uint64
	WSTxFrames uint64
	WSFrames   []WSFrameSummary

	GRPC *GRPCTrace
}

// --- Sensitive header & query redaction ---

var sensitiveHeaders = map[string]struct{}{
	"authorization":                  {},
	"proxy-authorization":            {},
	"x-forwarded-authorization":      {},
	"x-ms-authorization-auxiliary":   {},
	"x-ms-copy-source-authorization": {},
	"x-ms-encryption-key":            {},
	"cookie":                         {},
	"set-cookie":                     {},
	"api-key":                        {},
	"apikey":                         {},
	"x-api-key":                      {},
	"x-goog-api-key":                 {},
	"dpop":                           {},
	"x-amz-signature":                {},
	"x-goog-signature":               {},
	"x-hub-signature":                {},
	"x-hub-signature-256":            {},
	"sec-websocket-key":              {},
}

var sensitiveQueryKeys = map[string]struct{}{
	"token":                 {},
	"access_token":          {},
	"code":                  {},
	"assertion":             {},
	"client_assertion":      {},
	"samlresponse":          {},
	"samlrequest":           {},
	"x-goog-credential":     {},
	"x-goog-signature":      {},
	"x-goog-security-token": {},
	"refresh_token":         {},
	"id_token":              {},
	"api_key":               {},
	"apikey":                {},
	"key":                   {},
	"secret":                {},
	"client_secret":         {},
	"password":              {},
	"passwd":                {},
	"auth":                  {},
	"session":               {},
	"sig":                   {},
	"signature":             {},
	"x-amz-credential":      {},
	"x-amz-signature":       {},
	"x-amz-security-token":  {},
}

const redactedPlaceholder = "[REDACTED]"

func isSensitiveHeader(name string) bool {
	name = strings.ToLower(name)
	switch name[strings.LastIndexByte(name, '-')+1:] {
	case "token", "secret", "credential":
		return true
	}
	_, ok := sensitiveHeaders[name]
	return ok
}

func isSensitiveQueryKey(name string) bool {
	_, ok := sensitiveQueryKeys[strings.ToLower(name)]
	return ok
}

func captureHeaders(h http.Header, redact bool) []HeaderField {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]HeaderField, 0, len(keys))
	for _, k := range keys {
		vals := h[k]
		sensitive := redact && isSensitiveHeader(k)
		urlHeader := redact && (strings.EqualFold(k, "Referer") || strings.EqualFold(k, "Location") || strings.EqualFold(k, "Content-Location"))
		for _, raw := range vals {
			value := raw
			switch {
			case sensitive:
				value = redactedPlaceholder
			case urlHeader:
				value = formatObservedURL(raw, true)
			}
			out = append(out, HeaderField{Name: k, Value: value, Redacted: sensitive || value != raw, Length: len(raw)})
		}
	}
	return out
}

// redactRawQuery scans a raw query string splitting on both '&' and ';' so
// semicolon-delimited parameters or malformed %-escapes in values never bypass
// sensitive parameter redaction.
func redactRawQuery(rawQuery string) (string, bool) {
	if rawQuery == "" {
		return "", false
	}
	var b strings.Builder
	changed := false
	i := 0
	for i < len(rawQuery) {
		end := strings.IndexAny(rawQuery[i:], "&;")
		var seg string
		var sep byte
		if end < 0 {
			seg = rawQuery[i:]
			i = len(rawQuery)
		} else {
			seg = rawQuery[i : i+end]
			sep = rawQuery[i+end]
			i += end + 1
		}

		rawKey, _, hasEq := strings.Cut(seg, "=")
		key := rawKey
		if decoded, err := url.QueryUnescape(rawKey); err == nil {
			key = decoded
		}
		if isSensitiveQueryKey(key) || isSensitiveQueryKey(rawKey) {
			if !changed {
				b.Grow(len(rawQuery) + 16)
				// Copy everything before the start of this segment.
				segStart := i - len(seg)
				if sep != 0 {
					segStart--
				}
				b.WriteString(rawQuery[:segStart])
				changed = true
			}
			b.WriteString(rawKey)
			if hasEq {
				b.WriteByte('=')
				b.WriteString(redactedPlaceholder)
			}
		} else if changed {
			b.WriteString(seg)
		}
		if changed && sep != 0 {
			b.WriteByte(sep)
		}
	}
	if !changed {
		return rawQuery, false
	}
	return b.String(), true
}

func redactMalformedURL(rawURL string) string {
	// Split fragment and query before handling scheme://userinfo@host.
	base, frag, hasFrag := strings.Cut(rawURL, "#")
	pathPart, query, hasQuery := strings.Cut(base, "?")

	if schemeEnd := strings.Index(pathPart, "://"); schemeEnd >= 0 {
		authStart := schemeEnd + 3
		authEnd := strings.IndexByte(pathPart[authStart:], '/')
		if authEnd < 0 {
			authEnd = len(pathPart)
		} else {
			authEnd += authStart
		}
		if at := strings.LastIndexByte(pathPart[authStart:authEnd], '@'); at >= 0 {
			pathPart = pathPart[:authStart] + redactedPlaceholder + pathPart[authStart+at:]
		}
	}

	if hasQuery {
		query, _ = redactRawQuery(query)
	}
	if hasFrag && strings.Contains(frag, "=") {
		frag, _ = redactRawQuery(frag)
	}

	var b strings.Builder
	b.Grow(len(pathPart) + len(query) + len(frag) + 2)
	b.WriteString(pathPart)
	if hasQuery {
		b.WriteByte('?')
		b.WriteString(query)
	}
	if hasFrag {
		b.WriteByte('#')
		b.WriteString(frag)
	}
	return b.String()
}

func formatObservedURL(rawURL string, redact bool) string {
	if !redact || rawURL == "" {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return redactMalformedURL(rawURL)
	}
	changed := false
	if u.User != nil {
		u.User = url.User(redactedPlaceholder)
		changed = true
	}
	if u.RawQuery != "" {
		if redactedQ, qChanged := redactRawQuery(u.RawQuery); qChanged {
			u.RawQuery = redactedQ
			changed = true
		}
	}
	if u.Fragment != "" && strings.Contains(u.Fragment, "=") {
		if redactedF, fChanged := redactRawQuery(u.Fragment); fChanged {
			u.Fragment = redactedF
			u.RawFragment = ""
			changed = true
		}
	}
	if !changed {
		return rawURL
	}
	return u.String()
}

func pluginPanicError(r any) error {
	if r == http.ErrAbortHandler {
		return plugin.ErrAbort
	}
	if err, ok := r.(error); ok {
		return err
	}
	return fmt.Errorf("panic: %v", r)
}

// --- Dedicated sub-budget body capture ---

type bodyCapture struct {
	mu            sync.Mutex
	buf           membuffer.Buffer
	rawBytes      int64
	truncated     bool
	omittedReason string
	closed        bool
}

func newBodyCapture(budget *membuffer.Budget, limit int64) *bodyCapture {
	if budget == nil || limit <= 0 {
		return nil
	}
	return &bodyCapture{
		buf: membuffer.Buffer{Budget: budget, Limit: limit, WipeOnRelease: true},
	}
}

func (c *bodyCapture) ObserveBytes(p []byte) {
	if c == nil || len(p) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.rawBytes += int64(len(p))
	if c.truncated {
		return
	}
	remaining := c.buf.Limit - int64(c.buf.Len())
	if remaining <= 0 {
		c.truncated = true
		if c.omittedReason == "" {
			c.omittedReason = "exceeds_max_body_bytes"
		}
		return
	}
	chunk := p
	willTruncate := false
	if int64(len(chunk)) > remaining {
		chunk = p[:remaining]
		willTruncate = true
	}
	if _, err := c.buf.Write(chunk); err != nil {
		c.truncated = true
		if errors.Is(err, membuffer.ErrBudgetExhausted) {
			c.omittedReason = "budget_exceeded"
		} else {
			c.omittedReason = "exceeds_max_body_bytes"
		}
		return
	}
	if willTruncate {
		c.truncated = true
		c.omittedReason = "exceeds_max_body_bytes"
	}
}

func (c *bodyCapture) Finish(contentType, contentEncoding, grpcEncoding string) *CapturedBody {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	if c.buf.Len() == 0 && c.rawBytes == 0 && !c.truncated && c.omittedReason == "" {
		c.buf.Close()
		return nil
	}
	view := c.buf.View()
	return &CapturedBody{
		view:            view,
		ContentType:     contentType,
		ContentEncoding: contentEncoding,
		GRPCEncoding:    grpcEncoding,
		Data:            view.Bytes(),
		RawBytes:        c.rawBytes,
		Truncated:       c.truncated,
		OmittedReason:   c.omittedReason,
	}
}

func (b *CapturedBody) release() {
	if b != nil {
		b.view.Close()
	}
}

func (c *bodyCapture) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		c.buf.Close()
	}
}

// --- Plugin mutation trace collector ---

type requestSnapshot struct {
	method        string
	url           string
	host          string
	headers       http.Header
	contentLength int64
	hasEncoding   bool
	bodyRevision  uint64
	bodyMutation  string
}

type responseSnapshot struct {
	status        int
	headers       http.Header
	contentLength int64
	hasEncoding   bool
	bodyRevision  uint64
	bodyMutation  string
}

type activePluginStep struct {
	instanceID   string
	pluginType   string
	matchedScope string
	started      time.Time
	nextStart    time.Time
	nextEnd      time.Time
	calledNext   bool
	beforeReq    requestSnapshot
	afterReq     requestSnapshot
	beforeResp   responseSnapshot
	hasRespSnap  bool
	trace        PluginStepTrace
}

type pluginTraceCollector struct {
	mu            sync.Mutex
	redactHeaders bool
	steps         []*activePluginStep
	stack         []*activePluginStep
	pluginReqDur  time.Duration
	pluginRespDur time.Duration
	localResponse bool
	mutated       bool
}

type pluginTraceKey struct{}

func withPluginTrace(ctx context.Context, c *pluginTraceCollector) context.Context {
	if ctx == nil || c == nil {
		return ctx
	}
	return context.WithValue(ctx, pluginTraceKey{}, c)
}

func pluginTraceFromContext(ctx context.Context) *pluginTraceCollector {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(pluginTraceKey{}).(*pluginTraceCollector)
	return c
}

func snapshotRequest(req *plugin.Request) requestSnapshot {
	if req == nil || req.Head == nil {
		return requestSnapshot{}
	}
	u := ""
	if req.Head.URL != nil {
		u = req.Head.URL.String()
	}
	revision, mutation := req.Body().Mutation()
	return requestSnapshot{
		method:        req.Head.Method,
		url:           u,
		host:          req.Head.Host,
		headers:       req.Head.Header.Clone(),
		contentLength: req.Head.ContentLength,
		hasEncoding:   req.Head.Header.Get("Content-Encoding") != "",
		bodyRevision:  revision,
		bodyMutation:  mutation,
	}
}

func snapshotResponse(resp *plugin.Response) responseSnapshot {
	if resp == nil || resp.Head == nil {
		return responseSnapshot{}
	}
	revision, mutation := resp.Body().Mutation()
	return responseSnapshot{
		status:        resp.Head.StatusCode,
		headers:       resp.Head.Header.Clone(),
		contentLength: resp.Head.ContentLength,
		hasEncoding:   resp.Head.Header.Get("Content-Encoding") != "",
		bodyRevision:  revision,
		bodyMutation:  mutation,
	}
}

func (c *pluginTraceCollector) beginStep(instanceID, pluginType, matchedScope string, before requestSnapshot) *activePluginStep {
	step := &activePluginStep{
		instanceID:   instanceID,
		pluginType:   pluginType,
		matchedScope: matchedScope,
		started:      time.Now(),
		beforeReq:    before,
	}
	c.mu.Lock()
	c.steps = append(c.steps, step)
	c.stack = append(c.stack, step)
	c.mu.Unlock()
	return step
}

func (c *pluginTraceCollector) currentStep(instanceID string) *activePluginStep {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.stack) - 1; i >= 0; i-- {
		if c.stack[i].instanceID == instanceID {
			return c.stack[i]
		}
	}
	return nil
}

func (c *pluginTraceCollector) markBeforeNext(step *activePluginStep, req *plugin.Request) {
	if step == nil {
		return
	}
	snap := snapshotRequest(req)
	now := time.Now()
	c.mu.Lock()
	step.calledNext = true
	step.afterReq = snap
	step.nextStart = now
	c.mu.Unlock()
}

func (c *pluginTraceCollector) markAfterNext(step *activePluginStep, resp *plugin.Response) {
	if step == nil {
		return
	}
	now := time.Now()
	var snap responseSnapshot
	hasResp := resp != nil && resp.Head != nil
	if hasResp {
		snap = snapshotResponse(resp)
	}
	c.mu.Lock()
	step.nextEnd = now
	step.beforeResp = snap
	step.hasRespSnap = hasResp
	c.mu.Unlock()
}

func (c *pluginTraceCollector) endStep(step *activePluginStep, req *plugin.Request, resp *plugin.Response, err error) {
	if step == nil {
		return
	}
	finished := time.Now()

	c.mu.Lock()
	defer c.mu.Unlock()

	for i := len(c.stack) - 1; i >= 0; i-- {
		if c.stack[i] == step {
			c.stack = append(c.stack[:i], c.stack[i+1:]...)
			break
		}
	}

	reqAfter := step.afterReq
	if !step.calledNext {
		reqAfter = snapshotRequest(req)
	}

	var changes []HeaderDiff
	changes = append(changes, diffHeaders("request", step.beforeReq.headers, reqAfter.headers)...)

	var rewrittenURL string
	if reqAfter.url != step.beforeReq.url && reqAfter.url != "" {
		rewrittenURL = formatObservedURL(reqAfter.url, c.redactHeaders)
	}
	hostChanged := reqAfter.host != step.beforeReq.host
	methodChanged := reqAfter.method != step.beforeReq.method

	bodyAction := detectBodyAction(step.beforeReq.contentLength, reqAfter.contentLength, step.beforeReq.hasEncoding, reqAfter.hasEncoding)
	if reqAfter.bodyRevision != step.beforeReq.bodyRevision && reqAfter.bodyMutation != "" {
		bodyAction = reqAfter.bodyMutation
	}

	var (
		statusChanged bool
		localStatus   int
	)
	if step.calledNext && resp != nil && resp.Head != nil && step.hasRespSnap {
		respAfter := snapshotResponse(resp)
		if respAfter.status != step.beforeResp.status {
			statusChanged = true
		}
		changes = append(changes, diffHeaders("response", step.beforeResp.headers, respAfter.headers)...)
		if respAfter.bodyRevision != step.beforeResp.bodyRevision && respAfter.bodyMutation != "" {
			bodyAction = respAfter.bodyMutation
		} else if respBodyAction := detectBodyAction(step.beforeResp.contentLength, respAfter.contentLength, step.beforeResp.hasEncoding, respAfter.hasEncoding); respBodyAction != "" {
			bodyAction = respBodyAction
		}
	}

	var (
		reqDur  time.Duration
		respDur time.Duration
		selfDur time.Duration
	)
	if step.calledNext {
		reqDur = step.nextStart.Sub(step.started)
		if !step.nextEnd.IsZero() && finished.After(step.nextEnd) {
			respDur = finished.Sub(step.nextEnd)
		}
		selfDur = reqDur + respDur
	} else {
		reqDur = finished.Sub(step.started)
		selfDur = reqDur
	}
	c.pluginReqDur += reqDur
	c.pluginRespDur += respDur

	action := "pass"
	errText := ""
	switch {
	case errors.Is(err, plugin.ErrAbort):
		action = "abort"
		errText = diagnosticError(err)
	case err != nil:
		action = "error"
		errText = diagnosticError(err)
	case !step.calledNext && resp != nil && resp.Head != nil:
		action = "local_response"
		localStatus = resp.Head.StatusCode
		c.localResponse = true
		c.mutated = true
	case rewrittenURL != "" || hostChanged || methodChanged || statusChanged || len(changes) > 0 || bodyAction != "":
		action = "rewrite"
		c.mutated = true
	}

	if bodyAction == "" {
		bodyAction = "none"
	}
	step.trace = PluginStepTrace{
		InstanceID:    step.instanceID,
		Type:          step.pluginType,
		MatchedScope:  step.matchedScope,
		Duration:      selfDur,
		Action:        action,
		RewrittenURL:  rewrittenURL,
		LocalStatus:   localStatus,
		HeaderChanges: changes,
		BodyAction:    bodyAction,
		Error:         errText,
	}
}

func (c *pluginTraceCollector) snapshot() (steps []PluginStepTrace, reqDur, respDur time.Duration, mutated, localResp bool) {
	if c == nil {
		return nil, 0, 0, false, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.steps) > 0 {
		steps = make([]PluginStepTrace, len(c.steps))
		for i, s := range c.steps {
			steps[i] = s.trace
		}
	}
	return steps, c.pluginReqDur, c.pluginRespDur, c.mutated, c.localResponse
}

func detectBodyAction(beforeLen, afterLen int64, beforeEnc, afterEnc bool) string {
	if beforeLen != afterLen {
		if afterLen < 0 {
			return "transformed"
		}
		return "replaced"
	}
	if beforeEnc && !afterEnc {
		return "replaced"
	}
	return ""
}

func diffHeaders(side string, before, after http.Header) []HeaderDiff {
	var diffs []HeaderDiff
	for k, afterVals := range after {
		beforeVals, existed := before[k]
		if !existed {
			diffs = append(diffs, HeaderDiff{Side: side, Action: "add", Name: k})
		} else if !slices.Equal(beforeVals, afterVals) {
			diffs = append(diffs, HeaderDiff{Side: side, Action: "modify", Name: k})
		}
	}
	for k := range before {
		if _, exists := after[k]; !exists {
			diffs = append(diffs, HeaderDiff{Side: side, Action: "remove", Name: k})
		}
	}
	sort.Slice(diffs, func(i, j int) bool {
		if diffs[i].Name != diffs[j].Name {
			return diffs[i].Name < diffs[j].Name
		}
		return diffs[i].Action < diffs[j].Action
	})
	return diffs
}
