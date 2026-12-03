// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/common/resource"
	"github.com/daeuniverse/dae/component/plugin"
	log "github.com/sirupsen/logrus"
)

type downstreamTLSDurationKey struct{}

type downstreamTLSDuration struct {
	d       time.Duration
	claimed atomic.Bool
}

func withDownstreamTLSDuration(ctx context.Context, d time.Duration) context.Context {
	if ctx == nil || d <= 0 {
		return ctx
	}
	return context.WithValue(ctx, downstreamTLSDurationKey{}, &downstreamTLSDuration{d: d})
}

func claimDownstreamTLSDuration(ctx context.Context) time.Duration {
	if ctx == nil {
		return 0
	}
	state, _ := ctx.Value(downstreamTLSDurationKey{}).(*downstreamTLSDuration)
	if state == nil || !state.claimed.CompareAndSwap(false, true) {
		return 0
	}
	return state.d
}

type requestObservationKey struct{}

func observationFromContext(ctx context.Context) *requestObservation {
	if ctx == nil {
		return nil
	}
	o, _ := ctx.Value(requestObservationKey{}).(*requestObservation)
	return o
}

func (h *Host) requestLogger(r *http.Request) *log.Entry {
	connection, request := plugin.IDs(r.Context())
	return h.options.Logger.WithFields(log.Fields{
		"connection_id": connection, "request_id": request, "method": r.Method,
	})
}

// Diagnostics observe streaming reads and writes; they never consume or buffer
// additional body data. Paths are hashed so retries can be compared without
// recording URLs, credentials, metadata or response bodies in logrus output.
type requestObservation struct {
	host             *Host
	logger           *log.Entry
	logEnabled       bool
	observer         *observerHolder
	metadataObserver *observerHolder
	metadataSession  *time.Time
	inspect          *InspectConfig
	started          time.Time
	writer           *observedResponseWriter
	response         *http.Response
	body             *observedResponseBody
	reqBody          *observedRequestBody
	processingError  error
	rejectionReason  string
	scheme           string
	requestedScheme  string
	flow             plugin.Flow
	ingress          IngressMeta
	connectionID     string
	requestID        string
	requestAuthority string
	coalesced        bool
	method           string
	hostHeader       string
	path             string
	rawURL           string
	protocol         string
	alpn             string
	sni              string
	tlsVersion       string
	tlsCipher        string
	reqContentType   string
	reqEncoding      string
	reqGRPCEncoding  string
	reqHeaders       []HeaderField
	respHeaders      []HeaderField
	captureBody      bool
	maxBodyBytes     int64
	redactHeaders    bool

	pluginTrace      *pluginTraceCollector
	upstreamRecorder *upstreamMetaRecorder
	wsTap            *wsTap
	grpcReqTap       *grpcDirectionTap
	grpcRespTap      *grpcDirectionTap

	traceMu       sync.Mutex
	dialStarted   time.Time
	dialDur       time.Duration
	upstreamTLS   time.Duration
	ttfbDur       time.Duration
	gotFirstByte  bool
	firstRespRead time.Time
	reusedConn    bool
}

func (h *Host) observeRequest(w http.ResponseWriter, r *http.Request, scheme string, flow, requestFlow plugin.Flow, admitted bool) *requestObservation {
	logEnabled := h.options.Logger.Logger.IsLevelEnabled(log.DebugLevel)
	var obs *observerHolder
	inspect := h.inspect.Load()
	if admitted && inspect != nil && inspect.Enabled && inspect.Scope.Match(requestFlow.Host, requestFlow.Port) {
		obs = h.activeObserver()
	}
	var metadata *observerHolder
	var session *time.Time
	if admitted && obs == nil {
		if holder := h.observer.Load(); holder != nil {
			if session = holder.obs.MetadataSession(); session != nil && h.matchHTTPPlugins(requestFlow.Host, requestFlow.Port) != HTTPBypass {
				metadata = holder
			}
		}
	}
	if !logEnabled && obs == nil && metadata == nil {
		return nil
	}

	started := time.Now()
	requestedScheme := requestScheme(r, scheme)
	authorityText := "invalid"
	if authority, ok := parseAuthority(r.Host, requestedScheme); ok {
		authorityText = authority.String()
	}

	var entry *log.Entry
	if logEnabled {
		pathHash := sha256.Sum256([]byte(r.URL.EscapedPath()))
		entry = h.requestLogger(r).WithFields(log.Fields{
			"host": flow.Host, "port": flow.Port, "client_protocol": r.Proto,
			"connection_host": flow.Host, "connection_scheme": scheme, "request_scheme": requestedScheme,
			"path_id": hex.EncodeToString(pathHash[:8]), "request_authority": authorityText,
		})
		if flow.Source.IsValid() {
			entry = entry.WithField("source", flow.Source.String())
		}
		if flow.Destination.IsValid() {
			entry = entry.WithField("destination", flow.Destination.String())
		}
		entry.WithField("event", "mitm_request_begin").Trace("MITM request started")
	}

	o := &requestObservation{
		host:             h,
		logger:           entry,
		logEnabled:       logEnabled,
		observer:         obs,
		metadataObserver: metadata,
		metadataSession:  session,
		inspect:          inspect,
		started:          started,
		scheme:           scheme,
		requestedScheme:  requestedScheme,
		flow:             flow,
		requestAuthority: authorityText,
	}
	o.writer = &observedResponseWriter{ResponseWriter: w, event: o.event}

	if obs != nil || metadata != nil {
		o.ingress, _ = IngressMetaFromContext(r.Context())
		if resolve := o.ingress.RequestFlowID; resolve != nil {
			o.ingress.FlowID = resolve()
			o.ingress.RequestFlowID = nil
		}
		o.connectionID, o.requestID = plugin.IDs(r.Context())
	}
	if obs != nil {
		o.captureBody = inspect.CaptureBody
		o.maxBodyBytes = inspect.MaxBodyBytes
		o.redactHeaders = inspect.RedactHeaders
		o.method = r.Method
		o.hostHeader = r.Host
		if o.hostHeader == "" {
			o.hostHeader = flow.Host
		}
		o.path = r.URL.Path
		if o.path == "" {
			o.path = "/"
		}
		o.rawURL = buildObservedURL(r, requestedScheme, flow)
		o.protocol = normalizeHTTPProtocol(r.Proto, r.ProtoMajor)
		if r.TLS != nil {
			o.alpn = r.TLS.NegotiatedProtocol
			o.sni = r.TLS.ServerName
			o.tlsVersion = tls.VersionName(r.TLS.Version)
			o.tlsCipher = tls.CipherSuiteName(r.TLS.CipherSuite)
		} else if r.ProtoMajor == 3 {
			o.alpn = "h3"
			o.tlsVersion = "TLS 1.3"
		}
		if o.sni == "" && scheme == "https" {
			o.sni = flow.Host
		}
		o.reqContentType = r.Header.Get("Content-Type")
		o.reqEncoding = r.Header.Get("Content-Encoding")
		o.reqGRPCEncoding = r.Header.Get("Grpc-Encoding")
		o.reqHeaders = captureHeaders(r.Header, o.redactHeaders)
		o.pluginTrace = &pluginTraceCollector{redactHeaders: o.redactHeaders}
		o.upstreamRecorder = &upstreamMetaRecorder{}
		if isGRPCContentType(o.reqContentType) {
			o.grpcReqTap = &grpcDirectionTap{}
		}
	}
	return o
}

func (o *requestObservation) attachContext(r *http.Request) *http.Request {
	if o == nil || o.observer == nil {
		return r
	}
	ctx := r.Context()
	ctx = context.WithValue(ctx, requestObservationKey{}, o)
	ctx = withPluginTrace(ctx, o.pluginTrace)
	ctx = withUpstreamMetaRecorder(ctx, o.upstreamRecorder)
	return r.WithContext(ctx)
}

func (o *requestObservation) markCoalesced(requestHost string) {
	if o == nil {
		return
	}
	o.coalesced = requestHost != o.flow.Host
}

func (o *requestObservation) capturing() bool {
	return o.observer != nil && o.host.inspect.Load() == o.inspect && o.host.observer.Load() == o.observer && o.observer.obs.Active()
}

func (o *requestObservation) observeRequestBody(req *http.Request) {
	if o == nil || (o.metadataObserver == nil && !o.capturing()) || req.Body == nil || req.Body == http.NoBody {
		return
	}
	var capBuf *bodyCapture
	if o.captureBody {
		capBuf = newBodyCapture(o.host.inspectBudget, o.maxBodyBytes)
	}
	wrapped := &observedRequestBody{
		ReadCloser: req.Body,
		capture:    capBuf,
		grpcTap:    o.grpcReqTap,
		canCapture: o.capturing,
	}
	o.reqBody = wrapped
	req.Body = wrapped
}

func (o *requestObservation) attachWSTap(tunnel io.ReadWriteCloser) io.ReadWriteCloser {
	if o == nil || !o.capturing() {
		return tunnel
	}
	tap := newWSTap(o.host.inspectBudget, o.captureBody, o.maxBodyBytes)
	o.wsTap = tap
	return &wsTapConn{inner: tunnel, tap: tap, canCapture: o.capturing}
}

func (o *requestObservation) event(event string) {
	if o.observer != nil && event == "mitm_response_first_data" {
		o.traceMu.Lock()
		if o.firstRespRead.IsZero() {
			o.firstRespRead = time.Now()
		}
		o.traceMu.Unlock()
	}
	if !o.logEnabled || !o.logger.Logger.IsLevelEnabled(log.TraceLevel) {
		return
	}
	o.logger.WithFields(log.Fields{"event": event, "elapsed_ms": float64(time.Since(o.started)) / float64(time.Millisecond)}).Trace("MITM HTTP stage")
}

func (o *requestObservation) authorityRejected(reason string) {
	o.rejectionReason = reason
	if o.logEnabled {
		o.logger.WithFields(log.Fields{"event": "mitm_authority_rejected", "reason": reason}).Debug("MITM rejected request target")
	}
}

func (o *requestObservation) observeResponse(response *http.Response) {
	o.response = response
	if o.metadataObserver != nil && !o.logEnabled {
		return
	}
	capturing := o.capturing()
	if capturing {
		o.respHeaders = captureHeaders(response.Header, o.redactHeaders)
		if isGRPCContentType(response.Header.Get("Content-Type")) || o.grpcReqTap != nil {
			o.grpcRespTap = &grpcDirectionTap{}
		}
	}
	// Upgrades require io.ReadWriteCloser. Their tunnel lifetime and byte
	// accounting belong to ReverseProxy, rather than an HTTP response body.
	if response.StatusCode != http.StatusSwitchingProtocols {
		var capBuf *bodyCapture
		if capturing && o.captureBody && response.Body != nil && response.Body != http.NoBody {
			capBuf = newBodyCapture(o.host.inspectBudget, o.maxBodyBytes)
		}
		o.body = &observedResponseBody{
			ReadCloser: response.Body,
			event:      o.event,
			capture:    capBuf,
			grpcTap:    o.grpcRespTap,
			canCapture: o.capturing,
		}
		response.Body = o.body
	}
}

func (o *requestObservation) finish(r *http.Request, failure any) {
	finishedAt := time.Now()
	o.writer.mu.Lock()
	status, written, writeErr := o.writer.status, o.writer.written, o.writer.err
	o.writer.mu.Unlock()
	// ReverseProxy writes a successful upgrade through the hijacked connection.
	if status == 0 && o.response != nil && failure == nil && o.processingError == nil && writeErr == nil {
		status = o.response.StatusCode
	}

	if o.logEnabled {
		o.finishLog(r, failure, status, written, writeErr)
	}

	if meta := o.metadataObserver; meta != nil {
		if o.host.observer.Load() == meta && meta.obs.MetadataSession() == o.metadataSession {
			meta.obs.ObserveHTTP(o.metadataEvent(r, finishedAt, status, written, failure != nil || writeErr != nil || o.processingError != nil))
		}
		return
	}
	if !o.capturing() {
		if o.reqBody != nil {
			o.reqBody.capture.Close()
		}
		if o.body != nil {
			o.body.capture.Close()
		}
		if o.wsTap != nil {
			o.wsTap.close()
		}
		return
	}

	event := o.buildExchangeEvent(r, failure, finishedAt, status, written, writeErr)
	defer event.RequestBody.release()
	defer event.ResponseBody.release()
	if o.capturing() {
		o.observer.obs.ObserveHTTP(event)
	}
}

// Summarize already-proxied HTTP without exporting headers, query strings,
// payloads, plugin traces or TLS key material.
func (o *requestObservation) metadataEvent(r *http.Request, end time.Time, status int, written int64, failed bool) *HTTPExchangeEvent {
	var id string
	if o.connectionID != "" && o.requestID != "" {
		id = o.connectionID + "-" + o.requestID
	}
	var received int64
	if o.reqBody != nil {
		received = o.reqBody.read.Load()
	}
	contentType := o.writer.Header().Get("Content-Type")
	kind, outcome := "http", "ok"
	if failed {
		outcome = "error"
	}
	if status == http.StatusSwitchingProtocols && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		kind = "websocket"
		if !failed {
			outcome = "upgraded"
		}
	} else if isGRPCContentType(contentType) || isGRPCContentType(r.Header.Get("Content-Type")) {
		kind = "grpc"
	}
	var alpn, sni, tlsVersion, tlsCipher string
	if r.TLS != nil {
		alpn, sni = r.TLS.NegotiatedProtocol, r.TLS.ServerName
		tlsVersion = tls.VersionName(r.TLS.Version)
		tlsCipher = tls.CipherSuiteName(r.TLS.CipherSuite)
	} else if r.ProtoMajor == 3 {
		alpn = "h3"
		tlsVersion = "TLS 1.3"
	}
	return &HTTPExchangeEvent{
		MetadataSession: o.metadataSession, ID: id, FlowID: o.ingress.FlowID, ConnectionID: o.connectionID, RequestID: o.requestID,
		StartedAt: o.started, FinishedAt: end, Duration: end.Sub(o.started), Scheme: o.scheme,
		Protocol: normalizeHTTPProtocol(r.Proto, r.ProtoMajor), Kind: kind, ALPN: alpn, SNI: sni, ConnectionHost: o.flow.Host,
		RequestAuthority: o.requestAuthority, Coalesced: o.coalesced, Method: r.Method, Host: r.Host, Path: r.URL.Path,
		Status: status, Outcome: outcome, ContentType: contentType, RequestBytes: received, ResponseBytes: written,
		TLSVersion: tlsVersion, TLSCipher: tlsCipher,
		Client:  ClientObservation{Source: o.flow.Source, Destination: o.flow.Destination, MAC: o.flow.SourceMAC, SourceOrigin: o.flow.SourceOrigin},
		Ingress: o.ingress,
	}
}

func (o *requestObservation) finishLog(r *http.Request, failure any, status int, written int64, writeErr error) {
	fields := log.Fields{
		"event": "mitm_request_end", "status": status, "response_written_bytes": written,
		"elapsed_ms": time.Since(o.started).Milliseconds(), "outcome": "completed",
	}
	if o.response != nil {
		fields["response_protocol"] = o.response.Proto
		if status == http.StatusSwitchingProtocols {
			fields["outcome"] = "upgrade"
			delete(fields, "response_written_bytes")
		}
	}
	if o.body != nil {
		fields["response_read_bytes"], fields["body_eof"] = o.body.read, o.body.eof
		if o.body.err != nil {
			fields["read_error"] = diagnosticError(o.body.err)
		}
		// Trailer may be populated by the transport during Read. Inspect it
		// only after EOF, when the transport promises it is complete.
		if o.body.eof && isGRPCContentType(o.response.Header.Get("Content-Type")) {
			value := o.response.Trailer.Get("Grpc-Status")
			if value == "" {
				value = o.response.Header.Get("Grpc-Status")
			}
			fields["grpc_status"] = "missing"
			if value != "" {
				if code, err := strconv.ParseUint(value, 10, 32); err == nil {
					fields["grpc_status"] = code
				} else {
					fields["grpc_status"] = "invalid"
				}
			}
		}
	}
	if writeErr != nil {
		fields["write_error"] = diagnosticError(writeErr)
	}
	if o.processingError != nil {
		fields["outcome"], fields["processing_error"] = "processing_error", diagnosticError(o.processingError)
	} else if o.response == nil {
		fields["outcome"] = "local_rejection"
	}
	if o.rejectionReason != "" {
		fields["reason"] = o.rejectionReason
	}
	if failure != nil {
		fields["outcome"] = "aborted"
	}
	if writeErr != nil || o.body != nil && o.body.err != nil {
		fields["outcome"] = "transfer_error"
	}
	if cause := context.Cause(r.Context()); cause != nil {
		fields["context_error"] = diagnosticError(cause)
		fields["outcome"] = "canceled"
	}
	if writeErr != nil || o.body != nil && o.body.err != nil {
		fields["event"] = "mitm_response_failed"
		o.logger.WithFields(fields).Debug("MITM response transfer failed")
		fields["event"] = "mitm_request_end"
	}
	// Handler completion means writes were accepted by net/http, not that
	// the remote client received or accepted the response.
	o.logger.WithFields(fields).Trace("MITM request finished")
}

func (o *requestObservation) buildExchangeEvent(r *http.Request, failure any, finishedAt time.Time, status int, written int64, writeErr error) *HTTPExchangeEvent {
	var (
		reqBytes         int64
		respBytes        int64
		reqBody          *CapturedBody
		respBody         *CapturedBody
		respCT           string
		respEncoding     string
		respGRPCEncoding string
		respTrailers     []HeaderField
	)

	if o.reqBody != nil {
		reqBytes = o.reqBody.read.Load()
		reqBody = o.reqBody.capture.Finish(o.reqContentType, o.reqEncoding, o.reqGRPCEncoding)
	}
	if o.response != nil {
		respCT = o.response.Header.Get("Content-Type")
		respEncoding = o.response.Header.Get("Content-Encoding")
		respGRPCEncoding = o.response.Header.Get("Grpc-Encoding")
		if len(o.response.Trailer) > 0 {
			respTrailers = captureHeaders(o.response.Trailer, o.redactHeaders)
		}
	}
	if o.body != nil {
		respBytes = o.body.read
		respBody = o.body.capture.Finish(respCT, respEncoding, respGRPCEncoding)
	} else {
		respBytes = written
	}

	steps, pluginReqDur, pluginRespDur, pluginMutated, localResp := o.pluginTrace.snapshot()

	kind := "http"
	scheme := o.requestedScheme
	var (
		wsRxBytes, wsTxBytes, wsRxFrames, wsTxFrames uint64
		wsFrames                                     []WSFrameSummary
		grpcInfo                                     *GRPCTrace
	)
	if o.wsTap != nil {
		kind = "websocket"
		if scheme == "https" {
			scheme = "wss"
		} else {
			scheme = "ws"
		}
		wsRxBytes, wsTxBytes, wsRxFrames, wsTxFrames, wsFrames = o.wsTap.snapshotAndClose()
		reqBytes = int64(wsTxBytes)
		respBytes = int64(wsRxBytes)
	} else if o.grpcReqTap != nil || o.grpcRespTap != nil || isGRPCContentType(o.reqContentType) || isGRPCContentType(respCT) {
		kind = "grpc"
		service, method := splitGRPCPath(o.path)
		reqFrames, reqLengths := o.grpcReqTap.snapshot()
		respFrames, respLengths := o.grpcRespTap.snapshot()
		grpcEncoding := o.reqGRPCEncoding
		var grpcStatus, grpcMessage string
		if o.response != nil {
			if enc := o.response.Header.Get("Grpc-Encoding"); enc != "" {
				grpcEncoding = enc
			}
			grpcStatus = o.response.Trailer.Get("Grpc-Status")
			if grpcStatus == "" {
				grpcStatus = o.response.Header.Get("Grpc-Status")
			}
			grpcMessage = decodeGRPCMessage(o.response.Trailer.Get("Grpc-Message"))
			if grpcMessage == "" {
				grpcMessage = decodeGRPCMessage(o.response.Header.Get("Grpc-Message"))
			}
		}
		grpcInfo = &GRPCTrace{
			Service:         service,
			Method:          method,
			Encoding:        grpcEncoding,
			Status:          grpcStatus,
			Message:         grpcMessage,
			RequestFrames:   reqFrames,
			ResponseFrames:  respFrames,
			RequestLengths:  reqLengths,
			ResponseLengths: respLengths,
		}
	}

	outcome := "ok"
	errText := ""
	switch {
	case failure != nil || errors.Is(o.processingError, plugin.ErrAbort):
		outcome = "aborted"
		if o.processingError != nil {
			errText = diagnosticError(o.processingError)
		}
	case o.processingError != nil:
		outcome = "error"
		errText = diagnosticError(o.processingError)
	case writeErr != nil:
		outcome = "error"
		errText = diagnosticError(writeErr)
	case status == http.StatusSwitchingProtocols:
		outcome = "upgraded"
	case o.body != nil && o.body.err != nil:
		outcome = "error"
		errText = diagnosticError(o.body.err)
	case context.Cause(r.Context()) != nil:
		outcome = "error"
		errText = diagnosticError(context.Cause(r.Context()))
	case localResp || o.rejectionReason != "":
		outcome = "local_response"
	}

	o.traceMu.Lock()
	dialDur := o.dialDur
	upTLS := o.upstreamTLS
	ttfbDur := o.ttfbDur
	firstRespRead := o.firstRespRead
	reused := o.reusedConn
	o.traceMu.Unlock()

	tlsDur := claimDownstreamTLSDuration(r.Context())
	if upTLS > 0 {
		tlsDur += upTLS
	}
	var transferDur time.Duration
	if !firstRespRead.IsZero() && finishedAt.After(firstRespRead) {
		transferDur = finishedAt.Sub(firstRespRead)
	}

	var upstreamObs *UpstreamObservation
	if meta, ok := o.upstreamRecorder.snapshot(); ok {
		upstreamObs = &UpstreamObservation{UpstreamMeta: meta, Reused: reused}
	} else if reused {
		upstreamObs = &UpstreamObservation{Reused: true}
	}

	var tlsClientRandom string
	if o.host.options.KeyLog != nil && o.connectionID != "" {
		tlsClientRandom = o.host.options.KeyLog.ClientRandomForConnLeg(o.connectionID, keylog.LegMITMDownstream)
	}

	mac := o.flow.SourceMAC
	if mac == ([6]byte{}) {
		mac = o.ingress.DeviceMAC
	}
	origin := o.flow.SourceOrigin
	if origin == plugin.SourceUnknown {
		origin = o.ingress.SourceOrigin
	}

	exchangeID := o.requestID
	if o.connectionID != "" && o.requestID != "" {
		exchangeID = o.connectionID + "-" + o.requestID
	}

	contentType := respCT
	if contentType == "" {
		contentType = o.reqContentType
	}

	return &HTTPExchangeEvent{
		ID:           exchangeID,
		FlowID:       o.ingress.FlowID,
		ConnectionID: o.connectionID,
		RequestID:    o.requestID,
		StartedAt:    o.started,
		FinishedAt:   finishedAt,
		Duration:     finishedAt.Sub(o.started),
		Timings: HTTPTimings{
			TLS:        tlsDur,
			PluginReq:  pluginReqDur,
			Dial:       dialDur,
			TTFB:       ttfbDur,
			PluginResp: pluginRespDur,
			Transfer:   transferDur,
		},
		Scheme:           scheme,
		Protocol:         o.protocol,
		Kind:             kind,
		ALPN:             o.alpn,
		SNI:              o.sni,
		ConnectionHost:   o.flow.Host,
		RequestAuthority: o.requestAuthority,
		Coalesced:        o.coalesced,
		Method:           o.method,
		URL:              formatObservedURL(o.rawURL, o.redactHeaders),
		Host:             o.hostHeader,
		Path:             o.path,
		Status:           status,
		Outcome:          outcome,
		ContentType:      contentType,
		RequestBytes:     reqBytes,
		ResponseBytes:    respBytes,
		RequestHeaders:   o.reqHeaders,
		ResponseHeaders:  o.respHeaders,
		ResponseTrailers: respTrailers,
		PluginSteps:      steps,
		PluginMutated:    pluginMutated,
		LocalResponse:    localResp,
		TLSClientRandom:  tlsClientRandom,
		TLSVersion:       o.tlsVersion,
		TLSCipher:        o.tlsCipher,
		Upstream:         upstreamObs,
		Client: ClientObservation{
			Source:       o.flow.Source,
			Destination:  o.flow.Destination,
			MAC:          mac,
			SourceOrigin: origin,
			PID:          o.ingress.Pid,
			ProcessName:  o.ingress.Pname,
			IfIndex:      o.ingress.Ifindex,
		},
		Ingress:      o.ingress,
		Error:        errText,
		RequestBody:  reqBody,
		ResponseBody: respBody,
		WSRxBytes:    wsRxBytes,
		WSTxBytes:    wsTxBytes,
		WSRxFrames:   wsRxFrames,
		WSTxFrames:   wsTxFrames,
		WSFrames:     wsFrames,
		GRPC:         grpcInfo,
	}
}

func buildObservedURL(r *http.Request, scheme string, flow plugin.Flow) string {
	if r.URL == nil {
		return ""
	}
	if r.URL.Scheme != "" && r.URL.Host != "" {
		return r.URL.String()
	}
	host := r.Host
	if host == "" {
		host = flow.Host
	}
	uri := r.URL.RequestURI()
	if !strings.HasPrefix(uri, "/") {
		uri = "/" + uri
	}
	return scheme + "://" + host + uri
}

func normalizeHTTPProtocol(proto string, major int) string {
	if proto != "" {
		return proto
	}
	switch major {
	case 3:
		return "HTTP/3.0"
	case 2:
		return "HTTP/2.0"
	default:
		return "HTTP/1.1"
	}
}

func diagnosticError(err error) string {
	message := resource.RedactError(err).Error()
	if len(message) > 1024 {
		message = message[:1024] + "..."
	}
	return message
}

type observedRequestBody struct {
	io.ReadCloser
	read       atomic.Int64
	capture    *bodyCapture
	grpcTap    *grpcDirectionTap
	canCapture func() bool
}

func (b *observedRequestBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.read.Add(int64(n))
		if !b.canCapture() {
			b.capture.Close()
			return n, err
		}
		if b.capture != nil {
			b.capture.ObserveBytes(p[:n])
		}
		if b.grpcTap != nil {
			b.grpcTap.ObserveBytes(p[:n])
		}
	}
	return n, err
}

func (b *observedRequestBody) TryReadEOF() (bool, error) {
	if r, ok := b.ReadCloser.(interface{ TryReadEOF() (bool, error) }); ok {
		return r.TryReadEOF()
	}
	return false, nil
}

type observedResponseBody struct {
	io.ReadCloser
	read       int64
	eof        bool
	err        error
	started    bool
	event      func(string)
	capture    *bodyCapture
	grpcTap    *grpcDirectionTap
	canCapture func() bool
}

func (b *observedResponseBody) Read(p []byte) (int, error) {
	if !b.started {
		b.started = true
		b.event("mitm_response_first_read")
	}
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		if b.read == 0 {
			b.event("mitm_response_first_data")
		}
		b.read += int64(n)
		if (b.capture != nil || b.grpcTap != nil) && b.canCapture() {
			b.capture.ObserveBytes(p[:n])
			b.grpcTap.ObserveBytes(p[:n])
		} else {
			b.capture.Close()
		}
	}
	if err == io.EOF {
		b.eof = true
	} else if err != nil {
		b.err = err
	}
	return n, err
}

// Unwrap preserves ResponseController deadlines and hijacking. FlushError
// captures errors from streaming flushes, including ReverseProxy's timer.
type observedResponseWriter struct {
	http.ResponseWriter
	mu      sync.Mutex
	status  int
	written int64
	err     error
	flushed bool
	event   func(string)
}

func (w *observedResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *observedResponseWriter) WriteHeader(status int) {
	w.mu.Lock()
	if w.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		w.status = status
	}
	w.mu.Unlock()
	w.ResponseWriter.WriteHeader(status)
}

func (w *observedResponseWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if n > 0 && w.written == 0 {
		w.event("mitm_response_first_write")
	}
	w.written += int64(n)
	if err != nil {
		w.err = err
	}
	return n, err
}

func (w *observedResponseWriter) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.flushed {
		w.flushed = true
		w.event("mitm_response_first_flush")
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if err != nil {
		w.err = err
	}
	return err
}

func (h *Host) traceUpstream(r *http.Request) *http.Request {
	logTrace := h.options.Logger.Logger.IsLevelEnabled(log.TraceLevel)
	var obs *requestObservation
	if h.observer.Load() != nil {
		obs = observationFromContext(r.Context())
	}
	if !logTrace && (obs == nil || obs.observer == nil) {
		return r
	}
	started := time.Now()
	var entry *log.Entry
	if logTrace {
		entry = h.requestLogger(r).WithField("host", r.URL.Hostname())
	}
	var tlsStarted time.Time
	var tlsMu sync.Mutex
	trace := &httptrace.ClientTrace{
		ConnectStart: func(_, _ string) {
			if obs != nil {
				obs.traceMu.Lock()
				obs.dialStarted = time.Now()
				obs.traceMu.Unlock()
			}
		},
		ConnectDone: func(_, _ string, _ error) {
			if obs != nil {
				now := time.Now()
				obs.traceMu.Lock()
				if !obs.dialStarted.IsZero() {
					obs.dialDur += now.Sub(obs.dialStarted)
				}
				obs.traceMu.Unlock()
			}
		},
		GotConn: func(info httptrace.GotConnInfo) {
			if obs != nil {
				obs.traceMu.Lock()
				obs.reusedConn = info.Reused
				obs.traceMu.Unlock()
			}
			if logTrace {
				fields := log.Fields{
					"event": "mitm_upstream_connection", "reused": info.Reused,
					"was_idle": info.WasIdle, "idle_ms": info.IdleTime.Milliseconds(),
					"elapsed_ms": time.Since(started).Milliseconds(),
				}
				if info.Conn != nil {
					fields["upstream_local"], fields["upstream_peer"] = info.Conn.LocalAddr(), info.Conn.RemoteAddr()
				}
				entry.WithFields(fields).Trace("MITM upstream connection acquired")
			}
		},
		TLSHandshakeStart: func() {
			tlsMu.Lock()
			tlsStarted = time.Now()
			tlsMu.Unlock()
		},
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			if obs != nil {
				tlsMu.Lock()
				st := tlsStarted
				tlsMu.Unlock()
				if !st.IsZero() {
					obs.traceMu.Lock()
					obs.upstreamTLS += time.Since(st)
					obs.traceMu.Unlock()
				}
			}
			if logTrace {
				fields := log.Fields{"event": "mitm_upstream_tls", "alpn": state.NegotiatedProtocol, "elapsed_ms": time.Since(started).Milliseconds()}
				if err != nil {
					fields["error"] = diagnosticError(err)
				}
				entry.WithFields(fields).Trace("MITM upstream TLS handshake finished")
			}
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if logTrace {
				fields := log.Fields{"event": "mitm_upstream_written", "elapsed_ms": time.Since(started).Milliseconds()}
				if info.Err != nil {
					fields["error"] = diagnosticError(info.Err)
				}
				entry.WithFields(fields).Trace("MITM upstream request written")
			}
		},
		GotFirstResponseByte: func() {
			if obs != nil {
				obs.traceMu.Lock()
				if !obs.gotFirstByte {
					obs.gotFirstByte = true
					obs.ttfbDur = time.Since(started)
				}
				obs.traceMu.Unlock()
			}
			if logTrace {
				entry.WithFields(log.Fields{"event": "mitm_upstream_first_byte", "elapsed_ms": time.Since(started).Milliseconds()}).Trace("MITM upstream first response byte")
			}
		},
	}
	return r.WithContext(httptrace.WithClientTrace(r.Context(), trace))
}
