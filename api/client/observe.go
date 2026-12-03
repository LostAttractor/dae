// SPDX-License-Identifier: AGPL-3.0-only

package client

import (
	"bufio"
	"bytes"
	"context"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"golang.org/x/net/http2"
)

const maxSSEEventBytes = 16 << 20

// ErrStreamInterrupted identifies a transport failure when opening or reading an SSE stream.
var ErrStreamInterrupted = errors.New("observe stream interrupted")

// sseReader reads Server-Sent Events frames from an HTTP response body.
type sseReader struct {
	body        io.ReadCloser
	reader      *bufio.Reader
	lastEventID string
	started     bool
	startedAt   time.Time
}

func (s *sseReader) LastEventID() string {
	return s.lastEventID
}

func (s *sseReader) Close() error {
	if s == nil || s.body == nil {
		return nil
	}
	return s.body.Close()
}

func (s *sseReader) nextFrame() (payload []byte, eventType, frameID string, hasID bool, err error) {
	var dataBuf bytes.Buffer
	var hasData bool

	for {
		line, readErr := readSSELine(s.reader, maxSSEEventBytes)
		if readErr != nil {
			return nil, "", "", false, readErr
		}
		if !s.started {
			s.started = true
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		if line == "" {
			if !hasData {
				eventType = ""
				frameID = ""
				hasID = false
				continue
			}
			return dataBuf.Bytes(), eventType, frameID, hasID, nil
		}
		if strings.HasPrefix(line, ":") {
			// SSE comment / keepalive frame.
			continue
		}
		field, value, found := strings.Cut(line, ":")
		if found && strings.HasPrefix(value, " ") {
			value = value[1:]
		}
		switch field {
		case "data":
			if hasData {
				if dataBuf.Len()+1+len(value) > maxSSEEventBytes {
					return nil, "", "", false, fmt.Errorf("SSE event exceeds %d bytes", maxSSEEventBytes)
				}
				dataBuf.WriteByte('\n')
			} else if len(value) > maxSSEEventBytes {
				return nil, "", "", false, fmt.Errorf("SSE event exceeds %d bytes", maxSSEEventBytes)
			}
			dataBuf.WriteString(value)
			hasData = true
		case "event":
			eventType = value
		case "id":
			if !strings.ContainsRune(value, 0) {
				frameID = value
				hasID = true
			}
		case "retry":
			// Server retry hints are advisory; ignore here.
		}
	}
}

// ObserveStream reads Server-Sent Events frames from POST /api/moon/stream.
// Callers must close the stream when finished.
type ObserveStream struct {
	sseReader
}

// StartedAt returns the daemon subscription time, or zero when the header is absent.
func (s *ObserveStream) StartedAt() time.Time { return s.startedAt }

// Next reads and decodes the next ObserveStreamEvent from the SSE stream.
// Returns io.EOF when the server closes the stream cleanly.
func (s *ObserveStream) Next() (api.ObserveStreamEvent, error) {
	payload, eventType, frameID, hasID, err := s.nextFrame()
	if err != nil {
		return api.ObserveStreamEvent{}, err
	}
	var ev api.ObserveStreamEvent
	if err := json.Unmarshal(payload, &ev, jsonv1.FormatDurationAsNano(true)); err != nil {
		return api.ObserveStreamEvent{}, fmt.Errorf("decode observe stream event: %w", err)
	}
	if ev.Type == "" && eventType != "" {
		ev.Type = eventType
	}
	if hasID {
		s.lastEventID = frameID
	}
	return ev, nil
}

// KeylogStream reads Server-Sent Events frames from POST /api/moon/keylog/stream.
// Callers must close the stream when finished.
type KeylogStream struct {
	sseReader
}

// Next reads and decodes the next KeylogStreamEvent from the SSE stream.
// Returns io.EOF when the server closes the stream cleanly.
func (s *KeylogStream) Next() (api.KeylogStreamEvent, error) {
	payload, eventType, frameID, hasID, err := s.nextFrame()
	if err != nil {
		return api.KeylogStreamEvent{}, err
	}
	var ev api.KeylogStreamEvent
	if err := json.Unmarshal(payload, &ev, jsonv1.FormatDurationAsNano(true)); err != nil {
		return api.KeylogStreamEvent{}, fmt.Errorf("decode keylog stream event: %w", err)
	}
	if ev.Type == "" && eventType != "" {
		ev.Type = eventType
	}
	if hasID {
		s.lastEventID = frameID
	}
	return ev, nil
}

func readSSELine(r *bufio.Reader, limit int) (string, error) {
	var buf bytes.Buffer
	for {
		b, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", io.EOF
			}
			return "", fmt.Errorf("%w: %w", ErrStreamInterrupted, err)
		}
		if b == '\n' {
			return buf.String(), nil
		}
		if b == '\r' {
			if next, peekErr := r.Peek(1); peekErr == nil && len(next) == 1 && next[0] == '\n' {
				_, _ = r.ReadByte()
			}
			return buf.String(), nil
		}
		if buf.Len() >= limit {
			return "", fmt.Errorf("SSE line exceeds %d bytes", limit)
		}
		buf.WriteByte(b)
	}
}

func (c *Client) openSSEStream(ctx context.Context, path string, body any, lastEventID string) (sseReader, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return sseReader{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(payload))
	if err != nil {
		return sseReader{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("X-Dae-API", "1")
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	// Share the underlying transport (Unix socket or TLS RootCAs) without
	// capping the long-lived stream by the per-request Client.Timeout.
	streamClient := *c.http
	streamClient.Timeout = 0
	resp, err := streamClient.Do(req)
	if err != nil {
		_, network := errors.AsType[*net.OpError](err)
		reset, h2 := errors.AsType[http2.StreamError](err)
		if (network && !errors.Is(err, os.ErrPermission)) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
			(h2 && (reset.Code == http2.ErrCodeInternal || reset.Code == http2.ErrCodeCancel || reset.Code == http2.ErrCodeRefusedStream)) {
			return sseReader{}, fmt.Errorf("%w: %w", ErrStreamInterrupted, err)
		}
		return sseReader{}, fmt.Errorf("contact dae API: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		err := responseError(resp)
		resp.Body.Close()
		return sseReader{}, err
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		mediaType, _, parseErr := mime.ParseMediaType(ct)
		if parseErr != nil || !strings.EqualFold(mediaType, "text/event-stream") {
			resp.Body.Close()
			return sseReader{}, fmt.Errorf("dae API returned unexpected stream media type %q", ct)
		}
	}
	startedAt, _ := time.Parse(time.RFC3339Nano, resp.Header.Get(api.ObserveStreamStartHeader))
	return sseReader{
		startedAt:   startedAt,
		body:        resp.Body,
		reader:      bufio.NewReaderSize(resp.Body, 32<<10),
		lastEventID: lastEventID,
	}, nil
}

// StreamObserve opens an administrator-only Server-Sent Events stream over
// POST /api/moon/stream using a JSON filter body (zero URL query params).
func (c *Client) StreamObserve(ctx context.Context, request api.ObserveStreamRequest) (*ObserveStream, error) {
	return c.StreamObserveWithLastID(ctx, request, "")
}

// StreamObserveWithLastID opens POST /api/moon/stream with an optional
// Last-Event-ID header. The server sends current snapshots and does not replay historical frames.
func (c *Client) StreamObserveWithLastID(ctx context.Context, request api.ObserveStreamRequest, lastEventID string) (*ObserveStream, error) {
	r, err := c.openSSEStream(ctx, "/api/moon/stream", request, lastEventID)
	if err != nil {
		return nil, err
	}
	return &ObserveStream{sseReader: r}, nil
}

// StreamKeylog opens an administrator-only live SSLKEYLOG SSE stream over
// POST /api/moon/keylog/stream using a JSON filter body (zero URL query params).
func (c *Client) StreamKeylog(ctx context.Context, request api.KeylogStreamRequest) (*KeylogStream, error) {
	return c.StreamKeylogWithLastID(ctx, request, "")
}

// StreamKeylogWithLastID opens POST /api/moon/keylog/stream with an optional
// Last-Event-ID header to resume from the last received keylog sequence number.
func (c *Client) StreamKeylogWithLastID(ctx context.Context, request api.KeylogStreamRequest, lastEventID string) (*KeylogStream, error) {
	r, err := c.openSSEStream(ctx, "/api/moon/keylog/stream", request, lastEventID)
	if err != nil {
		return nil, err
	}
	return &KeylogStream{sseReader: r}, nil
}

func checkObserveSchema(schema int) error {
	if schema != api.ObserveSchemaVersion {
		return fmt.Errorf("unsupported observe schema %d", schema)
	}
	return nil
}

func (c *Client) ObserveCapabilities(ctx context.Context) (*api.ObserveCapabilities, error) {
	resp, err := c.request[api.ObserveCapabilities](ctx, http.MethodGet, "/api/moon/capabilities", nil, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) UpdateObserveSettings(ctx context.Context, request api.ObserveSettingsRequest) (*api.ObserveCapabilities, error) {
	resp, err := c.request[api.ObserveCapabilities](ctx, http.MethodPut, "/api/moon/settings", request, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) QueryFlows(ctx context.Context, request api.FlowQueryRequest) (*api.FlowQueryResponse, error) {
	resp, err := c.request[api.FlowQueryResponse](ctx, http.MethodPost, "/api/moon/flows/query", request, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) ClearFlows(ctx context.Context) (*api.FlowClearResponse, error) {
	resp, err := c.request[api.FlowClearResponse](ctx, http.MethodDelete, "/api/moon/flows", nil, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) Flow(ctx context.Context, id string) (*api.FlowDetailResponse, error) {
	if id == "" {
		return nil, fmt.Errorf("flow id is required")
	}
	resp, err := c.request[api.FlowDetailResponse](ctx, http.MethodGet, "/api/moon/flows/"+url.PathEscape(id), nil, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) ExplainFlow(ctx context.Context, id string, request *api.FlowExplainRequest) (*api.FlowExplainResponse, error) {
	if id == "" {
		return nil, fmt.Errorf("flow id is required")
	}
	var body any
	if request != nil {
		body = request
	} else {
		body = api.FlowExplainRequest{}
	}
	resp, err := c.request[api.FlowExplainResponse](ctx, http.MethodPost, "/api/moon/flows/"+url.PathEscape(id)+"/explain", body, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) ObserveStats(ctx context.Context, request api.ObserveStatsRequest) (*api.ObserveStatsResponse, error) {
	resp, err := c.request[api.ObserveStatsResponse](ctx, http.MethodPost, "/api/moon/stats", request, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) ObserveTopology(ctx context.Context, request api.TopologyRequest) (*api.TopologyResponse, error) {
	resp, err := c.request[api.TopologyResponse](ctx, http.MethodPost, "/api/moon/topology", request, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) QueryL7(ctx context.Context, request api.L7QueryRequest) (*api.L7QueryResponse, error) {
	resp, err := c.request[api.L7QueryResponse](ctx, http.MethodPost, "/api/moon/l7/query", request, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) ClearL7(ctx context.Context) (*api.InspectStatus, error) {
	resp, err := c.request[api.InspectStatus](ctx, http.MethodDelete, "/api/moon/l7", nil, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) L7Exchange(ctx context.Context, id string) (*api.L7ExchangeDetail, error) {
	if id == "" {
		return nil, fmt.Errorf("exchange id is required")
	}
	resp, err := c.request[api.L7ExchangeDetail](ctx, http.MethodGet, "/api/moon/l7/"+url.PathEscape(id), nil, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) L7Body(ctx context.Context, id string) (*api.L7BodyResponse, error) {
	if id == "" {
		return nil, fmt.Errorf("exchange id is required")
	}
	resp, err := c.request[api.L7BodyResponse](ctx, http.MethodGet, "/api/moon/l7/"+url.PathEscape(id)+"/body", nil, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) QueryDNS(ctx context.Context, request api.DNSQueryRequest) (*api.DNSQueryResponse, error) {
	resp, err := c.request[api.DNSQueryResponse](ctx, http.MethodPost, "/api/moon/dns/query", request, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) InspectStatus(ctx context.Context) (*api.InspectStatus, error) {
	resp, err := c.request[api.InspectStatus](ctx, http.MethodGet, "/api/moon/inspect", nil, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) UpdateInspect(ctx context.Context, cfg api.InspectUpdateRequest) (*api.InspectStatus, error) {
	resp, err := c.request[api.InspectStatus](ctx, http.MethodPut, "/api/moon/inspect", cfg, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) KeylogStatus(ctx context.Context) (*api.KeylogStatus, error) {
	resp, err := c.request[api.KeylogStatus](ctx, http.MethodGet, "/api/moon/keylog", nil, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) UpdateKeylog(ctx context.Context, request api.KeylogUpdateRequest) (*api.KeylogStatus, error) {
	resp, err := c.request[api.KeylogStatus](ctx, http.MethodPut, "/api/moon/keylog", request, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) ClearKeylog(ctx context.Context) (*api.KeylogStatus, error) {
	resp, err := c.request[api.KeylogStatus](ctx, http.MethodDelete, "/api/moon/keylog", nil, "")
	if err != nil {
		return nil, err
	}
	if err := checkObserveSchema(resp.Schema); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) exportDownload(ctx context.Context, path string, body any, accept string, out io.Writer) error {
	if out == nil {
		return fmt.Errorf("output writer is required")
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	req.Header.Set("X-Dae-API", "1")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	// Stream downloads to true EOF without truncating at maxResponseSize or
	// tripping the default short per-request timeout unless explicitly configured.
	downloadClient := *c.http
	if !c.timeoutExplicit {
		downloadClient.Timeout = 0
	}
	resp, err := downloadClient.Do(req)
	if err != nil {
		return fmt.Errorf("contact dae API: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return responseError(resp)
	}
	_, err = io.Copy(out, resp.Body)
	return err
}

// ExportKeylog downloads NSS Key Log lines from POST /api/moon/keylog/export
// using an optional JSON filter body (zero URL query params) and writes them to out.
func (c *Client) ExportKeylog(ctx context.Context, request *api.KeylogExportRequest, out io.Writer) error {
	body := api.KeylogExportRequest{}
	if request != nil {
		body = *request
	}
	return c.exportDownload(ctx, "/api/moon/keylog/export", body, "text/plain", out)
}

// ExportFlows downloads filtered flows as JSONL or CSV from POST /api/moon/flows/export.
func (c *Client) ExportFlows(ctx context.Context, request *api.FlowExportRequest, out io.Writer) error {
	body := api.FlowExportRequest{}
	if request != nil {
		body = *request
	}
	accept := "application/x-ndjson"
	if strings.EqualFold(strings.TrimSpace(body.Format), "csv") {
		accept = "text/csv"
	}
	return c.exportDownload(ctx, "/api/moon/flows/export", body, accept, out)
}

// ExportL7 downloads filtered L7 exchanges as HAR 1.2 or JSONL from POST /api/moon/l7/export.
func (c *Client) ExportL7(ctx context.Context, request *api.L7ExportRequest, out io.Writer) error {
	body := api.L7ExportRequest{}
	if request != nil {
		body = *request
	}
	accept := "application/json"
	if strings.EqualFold(strings.TrimSpace(body.Format), "jsonl") {
		accept = "application/x-ndjson"
	}
	return c.exportDownload(ctx, "/api/moon/l7/export", body, accept, out)
}
