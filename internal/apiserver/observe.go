// SPDX-License-Identifier: AGPL-3.0-only

package apiserver

import (
	"bytes"
	"context"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/api"
	log "github.com/sirupsen/logrus"
)

const (
	moonStreamPath       = "/api/moon/stream"
	moonKeylogStreamPath = "/api/moon/keylog/stream"

	// MaxConcurrentObserveStreams caps simultaneous open observability SSE streams per server.
	MaxConcurrentObserveStreams = 32
	// MaxConcurrentKeylogStreams caps simultaneous open live SSLKEYLOG streams per server.
	MaxConcurrentKeylogStreams = 8
	observeRequestBodyLimit    = 64 << 10
	defaultObserveKeepalive    = 15 * time.Second
	defaultObserveWriteTimeout = 30 * time.Second
)

// observeWriteTimeout bounds each SSE/stream frame/keepalive write+flush so a stalled
// or half-open client cannot leak a goroutine and stream slot indefinitely.
// Overridable in tests.
var observeWriteTimeout = defaultObserveWriteTimeout

// Sentinel errors mapped to HTTP status codes by observability endpoints.
var (
	ErrObserveNotFound    = api.ErrObserveNotFound
	ErrObserveInvalid     = api.ErrObserveInvalid
	ErrObserveConflict    = api.ErrObserveConflict
	ErrObserveUnavailable = api.ErrObserveUnavailable
)

// ObserveStore provides process-lifetime runtime observability, L7 inspection,
// and TLS keylog operations. Implementations must be safe across reloads.
type ObserveStore interface {
	Capabilities(ctx context.Context) (api.ObserveCapabilities, error)
	UpdateSettings(ctx context.Context, req api.ObserveSettingsRequest) (api.ObserveCapabilities, error)
	Subscribe(ctx context.Context, req api.ObserveStreamRequest, lastEventID string) (<-chan api.ObserveStreamEvent, error)
	SubscribeKeylog(ctx context.Context, req api.KeylogStreamRequest, lastEventID string) (<-chan api.KeylogStreamRecord, error)
	QueryFlows(ctx context.Context, req api.FlowQueryRequest) (api.FlowQueryResponse, error)
	ClearFlows(ctx context.Context) (api.FlowClearResponse, error)
	ExportFlows(ctx context.Context, req api.FlowExportRequest) (data []byte, contentType, filename string, err error)
	Flow(ctx context.Context, id string) (api.FlowDetailResponse, error)
	ExplainFlow(ctx context.Context, id string, req api.FlowExplainRequest) (api.FlowExplainResponse, error)
	Stats(ctx context.Context, req api.ObserveStatsRequest) (api.ObserveStatsResponse, error)
	Topology(ctx context.Context, req api.TopologyRequest) (api.TopologyResponse, error)
	QueryL7(ctx context.Context, req api.L7QueryRequest) (api.L7QueryResponse, error)
	ClearL7(ctx context.Context) (api.InspectStatus, error)
	ExportL7(ctx context.Context, req api.L7ExportRequest) (data []byte, contentType, filename string, err error)
	L7Exchange(ctx context.Context, id string) (api.L7ExchangeDetail, error)
	L7Body(ctx context.Context, id string) (api.L7BodyResponse, error)
	QueryDNS(ctx context.Context, req api.DNSQueryRequest) (api.DNSQueryResponse, error)
	InspectStatus(ctx context.Context) (api.InspectStatus, error)
	UpdateInspect(ctx context.Context, cfg api.InspectUpdateRequest) (api.InspectStatus, error)
	KeylogStatus(ctx context.Context) (api.KeylogStatus, error)
	UpdateKeylog(ctx context.Context, req api.KeylogUpdateRequest) (api.KeylogStatus, error)
	ClearKeylog(ctx context.Context) (api.KeylogStatus, error)
	ExportKeylog(ctx context.Context, req api.KeylogExportRequest) ([]byte, error)
}

type (
	streamCounterKey       struct{}
	keylogStreamCounterKey struct{}
)

func (s *Handler) registerMoonRoutes(mux *http.ServeMux) {
	route := func(pattern string, serve endpoint) {
		if s.options.Observe == nil {
			serve = serveObserveUnavailable
		}
		s.route(mux, pattern, accessAdmin, serve)
	}
	s.streamEndpoints = make(map[string]endpoint)
	stream := func(path string, serve endpoint) {
		if s.options.Observe == nil {
			serve = serveObserveUnavailable
		}
		s.streamEndpoints[path] = serve
		s.route(mux, "POST "+path, accessAdmin, serve)
	}
	obs := s.options.Observe
	route("GET /api/moon/capabilities", serveObserveNoBody(func(r *http.Request) (api.ObserveCapabilities, error) {
		return obs.Capabilities(r.Context())
	}))
	route("PUT /api/moon/settings", serveObserveJSON(func(r *http.Request, req api.ObserveSettingsRequest) (api.ObserveCapabilities, error) {
		return obs.UpdateSettings(r.Context(), req)
	}))
	// Stream routes are normally intercepted by PrepareStream before mux dispatch
	// so Server releases s.mu and planeRequests prior to streaming.
	stream(moonStreamPath, s.serveObserveStream)
	stream(moonKeylogStreamPath, s.serveObserveKeylogStream)
	route("POST /api/moon/flows/query", serveObserveJSON(func(r *http.Request, req api.FlowQueryRequest) (api.FlowQueryResponse, error) {
		return obs.QueryFlows(r.Context(), req)
	}))
	route("DELETE /api/moon/flows", serveObserveNoBody(func(r *http.Request) (api.FlowClearResponse, error) {
		return obs.ClearFlows(r.Context())
	}))
	stream("/api/moon/flows/export", serveObserveExport(func(r *http.Request, req api.FlowExportRequest) ([]byte, string, string, error) {
		return obs.ExportFlows(r.Context(), req)
	}))
	route("GET /api/moon/flows/{id}", serveObserveNoBody(func(r *http.Request) (api.FlowDetailResponse, error) {
		return obs.Flow(r.Context(), r.PathValue("id"))
	}))
	route("POST /api/moon/flows/{id}/explain", s.serveObserveFlowExplain)
	route("POST /api/moon/stats", serveObserveJSON(func(r *http.Request, req api.ObserveStatsRequest) (api.ObserveStatsResponse, error) {
		return obs.Stats(r.Context(), req)
	}))
	route("POST /api/moon/topology", serveObserveJSON(func(r *http.Request, req api.TopologyRequest) (api.TopologyResponse, error) {
		return obs.Topology(r.Context(), req)
	}))
	route("POST /api/moon/l7/query", serveObserveJSON(func(r *http.Request, req api.L7QueryRequest) (api.L7QueryResponse, error) {
		return obs.QueryL7(r.Context(), req)
	}))
	route("DELETE /api/moon/l7", serveObserveNoBody(func(r *http.Request) (api.InspectStatus, error) {
		return obs.ClearL7(r.Context())
	}))
	stream("/api/moon/l7/export", serveObserveExport(func(r *http.Request, req api.L7ExportRequest) ([]byte, string, string, error) {
		return obs.ExportL7(r.Context(), req)
	}))
	route("GET /api/moon/l7/{id}", serveObserveNoBody(func(r *http.Request) (api.L7ExchangeDetail, error) {
		return obs.L7Exchange(r.Context(), r.PathValue("id"))
	}))
	route("GET /api/moon/l7/{id}/body", serveObserveNoBody(func(r *http.Request) (api.L7BodyResponse, error) {
		return obs.L7Body(r.Context(), r.PathValue("id"))
	}))
	route("POST /api/moon/dns/query", serveObserveJSON(func(r *http.Request, req api.DNSQueryRequest) (api.DNSQueryResponse, error) {
		return obs.QueryDNS(r.Context(), req)
	}))
	route("GET /api/moon/inspect", serveObserveNoBody(func(r *http.Request) (api.InspectStatus, error) {
		return obs.InspectStatus(r.Context())
	}))
	route("PUT /api/moon/inspect", serveObserveJSON(func(r *http.Request, req api.InspectUpdateRequest) (api.InspectStatus, error) {
		return obs.UpdateInspect(r.Context(), req)
	}))
	route("GET /api/moon/keylog", serveObserveNoBody(func(r *http.Request) (api.KeylogStatus, error) {
		return obs.KeylogStatus(r.Context())
	}))
	route("PUT /api/moon/keylog", serveObserveJSON(func(r *http.Request, req api.KeylogUpdateRequest) (api.KeylogStatus, error) {
		return obs.UpdateKeylog(r.Context(), req)
	}))
	route("DELETE /api/moon/keylog", serveObserveNoBody(func(r *http.Request) (api.KeylogStatus, error) {
		return obs.ClearKeylog(r.Context())
	}))
	stream("/api/moon/keylog/export", serveObserveExport(func(r *http.Request, req api.KeylogExportRequest) ([]byte, string, string, error) {
		data, err := obs.ExportKeylog(r.Context(), req)
		return data, "text/plain; charset=utf-8", "dae-sslkeylog.txt", err
	}))
}

func serveObserveNoBody[Resp any](fn func(*http.Request) (Resp, error)) endpoint {
	return func(w http.ResponseWriter, r *http.Request, _ caller) {
		if !apiBody(w, r, nil) {
			return
		}
		resp, err := fn(r)
		if err != nil {
			writeObserveError(w, err)
			return
		}
		writeAPI(w, resp)
	}
}

func serveObserveJSON[Req, Resp any](fn func(*http.Request, Req) (Resp, error)) endpoint {
	return func(w http.ResponseWriter, r *http.Request, _ caller) {
		var req Req
		if !apiBodyLimit(w, r, &req, observeRequestBodyLimit) {
			return
		}
		resp, err := fn(r, req)
		if err != nil {
			writeObserveError(w, err)
			return
		}
		writeAPI(w, resp)
	}
}

func serveObserveExport[Req any](fn func(*http.Request, Req) (data []byte, contentType, filename string, err error)) endpoint {
	return func(w http.ResponseWriter, r *http.Request, _ caller) {
		var req Req
		if !apiOptionalBodyLimit(w, r, &req, observeRequestBodyLimit) {
			return
		}
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Time{})
		data, contentType, filename, err := fn(r, req)
		defer clear(data)
		_ = rc.SetWriteDeadline(time.Now().Add(defaultObserveWriteTimeout))
		if err != nil {
			writeObserveError(w, err)
			return
		}
		w, closeGzip := wrapGzipResponse(w, r)
		defer closeGzip()
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.Header().Set("Cache-Control", "no-store")
		if filename != "" {
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, filename))
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		for chunk := range slices.Chunk(data, 32<<10) {
			if r.Context().Err() != nil {
				panic(http.ErrAbortHandler)
			}
			_ = rc.SetWriteDeadline(time.Now().Add(defaultObserveWriteTimeout))
			if n, err := w.Write(chunk); err != nil || n != len(chunk) {
				panic(http.ErrAbortHandler)
			}
		}
	}
}

// PrepareStream authorizes Observe streams and downloads
// while the server holds the plane lock. The returned handler uses only
// process-lifetime state and runs after the caller releases s.mu and
// planeRequests so reloads are never blocked.
func (s *Handler) PrepareStream(w http.ResponseWriter, r *http.Request) (http.Handler, bool) {
	serve := s.streamEndpoints[r.URL.Path]
	if serve == nil {
		return nil, false
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !s.prepareRequest(w, r) {
		return nil, true
	}
	if r.Method == http.MethodOptions {
		s.preflight(w, r)
		return nil, true
	}
	if r.URL.RawQuery != "" {
		apiError(w, http.StatusBadRequest, "API requests do not accept query parameters")
		return nil, true
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		apiError(w, http.StatusMethodNotAllowed, "method not allowed")
		return nil, true
	}
	who, ok := s.authorize(w, r, accessAdmin)
	if !ok {
		return nil, true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !who.expires.IsZero() {
			ctx, cancel := context.WithDeadline(r.Context(), who.expires)
			defer cancel()
			r = r.WithContext(ctx)
		}
		serve(w, r, who)
	}), true
}

func serveObserveUnavailable(w http.ResponseWriter, _ *http.Request, _ caller) {
	apiError(w, http.StatusServiceUnavailable, ErrObserveUnavailable.Error())
}

func (s *Handler) serveObserveStream(w http.ResponseWriter, r *http.Request, who caller) {
	var req api.ObserveStreamRequest
	if !apiBodyLimit(w, r, &req, observeRequestBodyLimit) {
		return
	}
	s.runObserveStream(w, r, s.options.Observe, req, r.Header.Get("Last-Event-ID"))
}

func (s *Handler) serveObserveKeylogStream(w http.ResponseWriter, r *http.Request, who caller) {
	var req api.KeylogStreamRequest
	if !apiOptionalBodyLimit(w, r, &req, observeRequestBodyLimit) {
		return
	}
	s.runKeylogStream(w, r, s.options.Observe, req, r.Header.Get("Last-Event-ID"))
}

func acquireStreamCounter(counter *atomic.Int32, limit int32) (release func(), ok bool) {
	for {
		cur := counter.Load()
		if cur >= limit {
			return nil, false
		}
		if counter.CompareAndSwap(cur, cur+1) {
			return func() { counter.Add(-1) }, true
		}
	}
}

func (s *Handler) acquireStreamSlot(r *http.Request) (release func(), ok bool) {
	counter, _ := r.Context().Value(streamCounterKey{}).(*atomic.Int32)
	if counter == nil {
		counter = &s.observeStreams
	}
	return acquireStreamCounter(counter, MaxConcurrentObserveStreams)
}

func (s *Handler) acquireKeylogStreamSlot(r *http.Request) (release func(), ok bool) {
	counter, _ := r.Context().Value(keylogStreamCounterKey{}).(*atomic.Int32)
	if counter == nil {
		counter = &s.keylogStreams
	}
	return acquireStreamCounter(counter, MaxConcurrentKeylogStreams)
}

func newStreamFrameWriter(w http.ResponseWriter) func(func() error) error {
	rc := http.NewResponseController(w)
	writeTimeout := observeWriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = defaultObserveWriteTimeout
	}
	return func(fn func() error) error {
		_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
		err := fn()
		if err == nil {
			err = rc.Flush()
		}
		_ = rc.SetWriteDeadline(time.Time{})
		return err
	}
}

func (s *Handler) runObserveStream(w http.ResponseWriter, r *http.Request, store ObserveStore, req api.ObserveStreamRequest, lastEventID string) {
	releaseSlot, ok := s.acquireStreamSlot(r)
	if !ok {
		apiError(w, http.StatusServiceUnavailable, "too many concurrent observability streams")
		return
	}
	defer releaseSlot()

	// Clear http.Server.WriteTimeout before Subscribe so setup cannot trip the short REST deadline.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	streamCtx, cancel := context.WithCancel(r.Context())
	defer cancel()

	startedAt := time.Now().UTC()
	events, err := store.Subscribe(streamCtx, req, lastEventID)
	if err != nil {
		writeObserveError(w, err)
		return
	}

	w, closeGzip := wrapGzipResponse(w, r)
	defer closeGzip()

	writeFrame := newStreamFrameWriter(w)
	w.Header().Set(api.ObserveStreamStartHeader, startedAt.Format(time.RFC3339Nano))
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	if err := writeFrame(func() error {
		w.WriteHeader(http.StatusOK)
		return nil
	}); err != nil {
		log.WithError(err).Debug("Moon observe stream header flush failed")
		return
	}

	ticker := time.NewTicker(s.observeKeepalive)
	defer ticker.Stop()

	for {
		select {
		case <-streamCtx.Done():
			return
		case ev, open := <-events:
			if !open || streamCtx.Err() != nil {
				return
			}
			var frameID string
			if ev.Seq != 0 {
				frameID = strconv.FormatUint(ev.Seq, 10)
			}
			frame, err := marshalSSEFrame(frameID, ev.Type, ev)
			if err != nil {
				log.WithError(err).WithField("event_type", ev.Type).Warn("Skipping unencodable Moon SSE frame")
				continue
			}
			if err := writeFrame(func() error {
				_, err := w.Write(frame)
				return err
			}); err != nil {
				log.WithError(err).Debug("Moon observe stream write failed")
				return
			}
		case at := <-ticker.C:
			frame, err := marshalSSEFrame("", "heartbeat", api.ObserveStreamEvent{Type: "heartbeat", Timestamp: at})
			if err != nil {
				return
			}
			if err := writeFrame(func() error {
				_, err := w.Write(frame)
				return err
			}); err != nil {
				log.WithError(err).Debug("Moon observe stream keepalive failed")
				return
			}
		}
	}
}

func (s *Handler) runKeylogStream(w http.ResponseWriter, r *http.Request, store ObserveStore, req api.KeylogStreamRequest, lastEventID string) {
	releaseSlot, ok := s.acquireKeylogStreamSlot(r)
	if !ok {
		apiError(w, http.StatusServiceUnavailable, "too many concurrent keylog streams")
		return
	}
	defer releaseSlot()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	streamCtx, cancel := context.WithCancel(r.Context())
	defer cancel()

	events, err := store.SubscribeKeylog(streamCtx, req, lastEventID)
	if err != nil {
		writeObserveError(w, err)
		return
	}

	plain := wantsPlainKeylogStream(r.Header.Get("Accept"))
	writeFrame := newStreamFrameWriter(w)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	if plain {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if err := writeFrame(func() error {
			w.WriteHeader(http.StatusOK)
			_, err := io.WriteString(w, "# dae keylog stream\n")
			return err
		}); err != nil {
			return
		}
	} else {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		if err := writeFrame(func() error {
			w.WriteHeader(http.StatusOK)
			return nil
		}); err != nil {
			return
		}
	}

	ticker := time.NewTicker(s.observeKeepalive)
	defer ticker.Stop()

	for {
		select {
		case <-streamCtx.Done():
			return
		case ev, open := <-events:
			if !open {
				return
			}
			if err := writeFrame(func() error {
				defer clear(ev.Line)
				if err := streamCtx.Err(); err != nil {
					return err
				}
				if plain {
					return writePlainKeylogEvent(w, ev)
				}
				return writeKeylogSSEEvent(w, ev)
			}); err != nil {
				return
			}
		case <-ticker.C:
			if err := writeFrame(func() error {
				if plain {
					_, err := io.WriteString(w, "# keepalive\n")
					return err
				}
				_, err := io.WriteString(w, ": keepalive\n\n")
				return err
			}); err != nil {
				return
			}
		}
	}
}

func wantsPlainKeylogStream(accept string) bool {
	if strings.TrimSpace(accept) == "" {
		return false
	}
	plainQ := -1.0
	sseQ := -1.0
	for part := range strings.SplitSeq(accept, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		mt, params, err := mime.ParseMediaType(part)
		if err != nil {
			continue
		}
		q := 1.0
		if qs, ok := params["q"]; ok {
			if parsed, err := strconv.ParseFloat(qs, 64); err == nil {
				q = parsed
			}
		}
		switch strings.ToLower(mt) {
		case "text/plain":
			if q > plainQ {
				plainQ = q
			}
		case "text/event-stream":
			if q > sseQ {
				sseQ = q
			}
		}
	}
	return plainQ > 0 && plainQ > sseQ
}

func writePlainKeylogEvent(w io.Writer, ev api.KeylogStreamRecord) error {
	switch ev.Type {
	case "keylog":
		line := bytes.TrimRight(ev.Line, "\r\n")
		if len(line) == 0 {
			return nil
		}
		if _, err := w.Write(line); err != nil {
			return err
		}
		_, err := io.WriteString(w, "\n")
		return err
	case "dropped":
		if ev.Reason != "" {
			_, err := fmt.Fprintf(w, "# dropped %d (%s)\n", ev.Dropped, ev.Reason)
			return err
		}
		_, err := fmt.Fprintf(w, "# dropped %d\n", ev.Dropped)
		return err
	case "keylog_status":
		if ev.KeylogStatus == nil {
			return nil
		}
		_, err := fmt.Fprintf(w, "# status enabled=%t legs=%s\n", ev.KeylogStatus.Enabled, strings.Join(ev.KeylogStatus.Legs, ","))
		return err
	default:
		return nil
	}
}

func writeKeylogSSEEvent(w io.Writer, ev api.KeylogStreamRecord) error {
	// Marshal only metadata through the shared JSON encoder. Its pooled scratch
	// buffers cannot be erased by the owner of the NSS line.
	line := ev.Line
	ev.Line = nil
	frame, err := marshalSSEFrame(keylogSSEEventID(ev), ev.Type, ev)
	if err != nil {
		log.WithError(err).WithField("event_type", ev.Type).Warn("Skipping unencodable Moon keylog SSE frame")
		return nil
	}
	if len(line) > 0 {
		// Replace the metadata object's closing brace and SSE delimiter with
		// the final JSON member. Reserve worst-case JSON escaping before adding
		// the secret so reallocation cannot leave a second copy behind.
		frame = append(frame[:len(frame)-len("}\n\n")], `,"line":`...)
		frame = slices.Grow(frame, 6*len(line)+len(`""`)+len("}\n\n"))
		frame, err = jsontext.AppendQuote(frame, line)
		defer clear(frame)
		if err != nil {
			log.WithField("event_type", ev.Type).Warn("Skipping invalid UTF-8 in Moon keylog SSE frame")
			return nil
		}
		frame = append(frame, "}\n\n"...)
	}
	_, err = w.Write(frame)
	return err
}

func keylogSSEEventID(ev api.KeylogStreamRecord) string {
	if ev.Seq == 0 {
		return ""
	}
	seqStr := strconv.FormatUint(ev.Seq, 10)
	if ev.Epoch != "" {
		return ev.Epoch + ":" + seqStr
	}
	return seqStr
}

func marshalSSEFrame(id, eventType string, ev any) ([]byte, error) {
	payload, err := json.Marshal(ev, jsonv1.FormatDurationAsNano(true), jsontext.AllowInvalidUTF8(true))
	if err != nil {
		return nil, err
	}
	var frame bytes.Buffer
	frame.Grow(len(payload) + 64)
	if id != "" {
		frame.WriteString("id: ")
		frame.WriteString(id)
		frame.WriteByte('\n')
	}
	if eventType != "" {
		frame.WriteString("event: ")
		frame.WriteString(eventType)
		frame.WriteByte('\n')
	}
	frame.WriteString("data: ")
	frame.Write(payload)
	frame.WriteString("\n\n")
	return frame.Bytes(), nil
}

func writeObserveError(w http.ResponseWriter, err error) {
	var status int
	switch {
	case errors.Is(err, ErrObserveNotFound):
		status = http.StatusNotFound
	case errors.Is(err, os.ErrNotExist):
		apiError(w, http.StatusNotFound, ErrObserveNotFound.Error())
		return
	case errors.Is(err, ErrObserveInvalid):
		status = http.StatusBadRequest
	case errors.Is(err, ErrObserveConflict):
		status = http.StatusConflict
	case errors.Is(err, ErrObserveUnavailable), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		status = http.StatusServiceUnavailable
	default:
		log.WithError(err).Warn("Moon request failed")
		apiError(w, http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
		return
	}
	apiError(w, status, err.Error())
}

func apiOptionalBodyLimit(w http.ResponseWriter, r *http.Request, dst any, limit int64) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		apiError(w, http.StatusRequestEntityTooLarge, "request body exceeds endpoint limit or cannot be read")
		return false
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return true
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		apiError(w, http.StatusUnsupportedMediaType, "request requires application/json")
		return false
	}
	if err := json.Unmarshal(body, dst, json.RejectUnknownMembers(true)); err != nil {
		apiError(w, http.StatusBadRequest, "invalid JSON request: "+err.Error())
		return false
	}
	return true
}

func (s *Handler) serveObserveFlowExplain(w http.ResponseWriter, r *http.Request, _ caller) {
	var req api.FlowExplainRequest
	if !apiOptionalBodyLimit(w, r, &req, observeRequestBodyLimit) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	resp, err := s.options.Observe.ExplainFlow(ctx, r.PathValue("id"), req)
	if err != nil {
		writeObserveError(w, err)
		return
	}
	writeAPI(w, resp)
}
