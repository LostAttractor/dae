// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"cmp"
	"context"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
)

const (
	defaultFlowExportLimit = 2000
	maxFlowExportLimit     = 10000
	defaultL7ExportLimit   = 500
	maxL7ExportLimit       = 2048
)

// Export memory budgets (overridable in package tests).
var (
	exportFlowsMaxOutputBytes   int64 = 32 << 20
	exportL7MaxDecodedBodyBytes int64 = 16 << 20
	exportL7MaxOutputBytes      int64 = 32 << 20
)

// ExportFlows encodes matching flows as NDJSON (default) or CSV within exportFlowsMaxOutputBytes.
func (h *ObserveHub) ExportFlows(ctx context.Context, req api.FlowExportRequest) ([]byte, string, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", "", err
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "jsonl"
	}
	if format != "jsonl" && format != "csv" {
		return nil, "", "", fmt.Errorf("%w: unsupported flow export format %q (expected jsonl or csv)", ErrObserveInvalid, req.Format)
	}
	limit := req.Limit
	if limit <= 0 {
		limit = defaultFlowExportLimit
	}
	limit = min(limit, maxFlowExportLimit)

	flows, err := h.queryFlowsPage(ctx, api.FlowQueryRequest{
		Filter: req.Filter,
		SortBy: req.SortBy,
		Order:  req.Order,
		Limit:  limit,
	}, maxFlowExportLimit)
	if err != nil {
		return nil, "", "", err
	}

	var buf flowExportBuffer
	if err := api.WriteFlowRecords(ctx, &buf, flows.Flows, format); err != nil {
		return nil, "", "", err
	}
	if format == "csv" {
		return buf.Bytes(), "text/csv; charset=utf-8", "dae-flows.csv", nil
	}
	return buf.Bytes(), "application/x-ndjson; charset=utf-8", "dae-flows.jsonl", nil
}

type flowExportBuffer struct{ bytes.Buffer }

func (b *flowExportBuffer) Write(p []byte) (int, error) {
	if exportFlowsMaxOutputBytes > 0 && int64(b.Len())+int64(len(p)) > exportFlowsMaxOutputBytes {
		return 0, fmt.Errorf("%w: flow export output budget (%d bytes) exceeded; narrow filter or limit", ErrObserveInvalid, exportFlowsMaxOutputBytes)
	}
	return b.Buffer.Write(p)
}

// HAR 1.2 export types (http://www.softwareishard.com/blog/har-12-spec/).
type harCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type harNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

type harRequest struct {
	Method      string         `json:"method"`
	URL         string         `json:"url"`
	HTTPVersion string         `json:"httpVersion"`
	Cookies     []harNameValue `json:"cookies"`
	Headers     []harNameValue `json:"headers"`
	QueryString []harNameValue `json:"queryString"`
	HeadersSize int64          `json:"headersSize"`
	BodySize    int64          `json:"bodySize"`
	PostData    *harPostData   `json:"postData,omitempty"`
}

type harContent struct {
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type harResponse struct {
	Status      int            `json:"status"`
	StatusText  string         `json:"statusText"`
	HTTPVersion string         `json:"httpVersion"`
	Cookies     []harNameValue `json:"cookies"`
	Headers     []harNameValue `json:"headers"`
	Content     harContent     `json:"content"`
	RedirectURL string         `json:"redirectURL"`
	HeadersSize int64          `json:"headersSize"`
	BodySize    int64          `json:"bodySize"`
}

type harTimings struct {
	Blocked float64 `json:"blocked"`
	DNS     float64 `json:"dns"`
	Connect float64 `json:"connect"`
	SSL     float64 `json:"ssl"`
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

type harDaeMeta struct {
	ID              string             `json:"id"`
	FlowID          uint64             `json:"flow_id,string"`
	Kind            string             `json:"kind"`
	Outbound        string             `json:"outbound,omitempty"`
	Dialer          string             `json:"dialer,omitempty"`
	PluginMutated   bool               `json:"plugin_mutated,omitzero"`
	LocalResponse   bool               `json:"local_response,omitzero"`
	TLSClientRandom string             `json:"tls_client_random,omitempty"`
	Error           string             `json:"error,omitempty"`
	RequestBody     *api.L7BodyPayload `json:"request_body,omitempty"`
}

type harEntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
	Cache           struct{}    `json:"cache"`
	Timings         harTimings  `json:"timings"`
	Dae             harDaeMeta  `json:"_dae"`
}

// ExportL7 encodes matching L7 exchanges as HAR 1.2 (default) or NDJSON.
// When req.ExchangeIDs is supplied, export is restricted strictly to those IDs.
// Both decoded body bytes and total encoded output bytes are strictly bounded.
func (h *ObserveHub) ExportL7(ctx context.Context, req api.L7ExportRequest) ([]byte, string, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", "", err
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "har"
	}
	if format != "har" && format != "jsonl" {
		return nil, "", "", fmt.Errorf("%w: unsupported L7 export format %q (expected har or jsonl)", ErrObserveInvalid, req.Format)
	}
	if len(req.ExchangeIDs) > maxL7ExportLimit {
		return nil, "", "", fmt.Errorf("%w: L7 export accepts at most %d exchange IDs", ErrObserveInvalid, maxL7ExportLimit)
	}
	limit := req.Limit
	if limit <= 0 {
		if len(req.ExchangeIDs) > 0 {
			limit = maxL7ExportLimit
		} else {
			limit = defaultL7ExportLimit
		}
	}
	limit = min(limit, maxL7ExportLimit)

	now := time.Now()
	var details []api.L7ExchangeDetail
	if req.ExchangeIDs != nil {
		filter, err := CompileL7Filter(req.Filter)
		if err != nil {
			return nil, "", "", fmt.Errorf("%w: %v", ErrObserveInvalid, err)
		}
		seen := make(map[string]struct{}, min(len(req.ExchangeIDs), limit))
		details = make([]api.L7ExchangeDetail, 0, min(len(req.ExchangeIDs), limit))
		for _, rawID := range req.ExchangeIDs {
			id := strings.TrimSpace(rawID)
			if id == "" {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			detail, ok := h.L7Store.Get(id)
			if !ok {
				return nil, "", "", fmt.Errorf("%w: selected L7 exchange %q is no longer retained", ErrObserveConflict, id)
			}
			if !filter.MatchAt(&detail.Exchange, &detail, now) {
				continue
			}
			h.projectExchangeKeylog(&detail.Exchange)
			details = append(details, detail)
			if len(details) >= limit {
				break
			}
		}
	} else if h.L7Store != nil {
		resp, err := h.L7Store.queryWithMaxLimit(api.L7QueryRequest{Filter: req.Filter, Limit: limit}, now, maxL7ExportLimit)
		if err != nil {
			return nil, "", "", fmt.Errorf("%w: %v", ErrObserveInvalid, err)
		}
		details = make([]api.L7ExchangeDetail, 0, len(resp.Exchanges))
		for i := range resp.Exchanges {
			detail, ok := h.L7Store.Get(resp.Exchanges[i].ID)
			if !ok {
				detail = api.L7ExchangeDetail{Schema: api.ObserveSchemaVersion, Exchange: resp.Exchanges[i]}
			}
			h.projectExchangeKeylog(&detail.Exchange)
			details = append(details, detail)
		}
	}

	var decodedBodyUsed int64
	loadBody := func(detail *api.L7ExchangeDetail) (*api.L7BodyResponse, error) {
		if !req.IncludeBodies || h.L7Store == nil {
			return nil, nil
		}
		if !detail.Exchange.HasRequestBody && !detail.Exchange.HasResponseBody {
			return nil, nil
		}
		var remaining int64
		if exportL7MaxDecodedBodyBytes > 0 {
			remaining = exportL7MaxDecodedBodyBytes - decodedBodyUsed
			if remaining <= 0 {
				return nil, fmt.Errorf("%w: L7 export decoded body budget (%d bytes) exceeded; narrow filter or disable include_bodies", ErrObserveInvalid, exportL7MaxDecodedBodyBytes)
			}
		}
		b, found, used, err := h.L7Store.getBodyWithBudget(ctx, detail.Exchange.ID, remaining)
		if err != nil {
			if errors.Is(err, errExportBodyBudgetExceeded) {
				return nil, fmt.Errorf("%w: L7 export decoded body budget (%d bytes) exceeded; narrow filter or disable include_bodies", ErrObserveInvalid, exportL7MaxDecodedBodyBytes)
			}
			return nil, err
		}
		decodedBodyUsed += used
		if exportL7MaxDecodedBodyBytes > 0 && decodedBodyUsed > exportL7MaxDecodedBodyBytes {
			return nil, fmt.Errorf("%w: L7 export decoded body budget (%d bytes) exceeded; narrow filter or disable include_bodies", ErrObserveInvalid, exportL7MaxDecodedBodyBytes)
		}
		if !found {
			if req.ExchangeIDs != nil {
				return nil, fmt.Errorf("%w: selected L7 exchange %q is no longer retained", ErrObserveConflict, detail.Exchange.ID)
			}
			return nil, nil
		}
		return &b, nil
	}

	var buf bytes.Buffer
	if format == "jsonl" {
		for i := range details {
			if err := ctx.Err(); err != nil {
				return nil, "", "", err
			}
			body, err := loadBody(&details[i])
			if err != nil {
				return nil, "", "", err
			}
			var record any = &details[i]
			if req.IncludeBodies {
				record = struct {
					Detail api.L7ExchangeDetail `json:"detail"`
					Body   *api.L7BodyResponse  `json:"body,omitempty"`
				}{Detail: details[i], Body: body}
			} else {
				for j := range details[i].WSFrames {
					frame := &details[i].WSFrames[j]
					frame.Preview, frame.Encoding = "", ""
				}
			}
			line, err := json.Marshal(record, jsonv1.FormatDurationAsNano(true), jsontext.AllowInvalidUTF8(true))
			if err != nil {
				return nil, "", "", err
			}
			if exportL7MaxOutputBytes > 0 && int64(buf.Len())+int64(len(line))+1 > exportL7MaxOutputBytes {
				return nil, "", "", fmt.Errorf("%w: L7 export output budget (%d bytes) exceeded; narrow filter or disable include_bodies", ErrObserveInvalid, exportL7MaxOutputBytes)
			}
			buf.Write(line)
			buf.WriteByte('\n')
		}
		return buf.Bytes(), "application/x-ndjson; charset=utf-8", "dae-l7.jsonl", nil
	}

	// Stream HAR 1.2 entries directly into buf to avoid holding both the entry slice
	// and the serialized archive concurrently while enforcing exportL7MaxOutputBytes.
	creator, err := json.Marshal(harCreator{Name: "dae Moon", Version: strconv.Itoa(api.ObserveSchemaVersion)})
	if err != nil {
		return nil, "", "", err
	}
	buf.WriteString(`{"log":{"version":"1.2","creator":`)
	buf.Write(creator)
	buf.WriteString(`,"entries":[`)
	for i := range details {
		if err := ctx.Err(); err != nil {
			return nil, "", "", err
		}
		body, err := loadBody(&details[i])
		if err != nil {
			return nil, "", "", err
		}
		entry := buildHAREntry(details[i], body)
		encoded, err := json.Marshal(entry, jsonv1.FormatDurationAsNano(true), jsontext.AllowInvalidUTF8(true))
		if err != nil {
			return nil, "", "", err
		}
		extra := int64(len(encoded)) + 3 // closing `]}}`
		if i > 0 {
			extra++ // comma
		}
		if exportL7MaxOutputBytes > 0 && int64(buf.Len())+extra > exportL7MaxOutputBytes {
			return nil, "", "", fmt.Errorf("%w: L7 export output budget (%d bytes) exceeded; narrow filter or disable include_bodies", ErrObserveInvalid, exportL7MaxOutputBytes)
		}
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(encoded)
	}
	buf.WriteString(`]}}`)
	if exportL7MaxOutputBytes > 0 && int64(buf.Len()) > exportL7MaxOutputBytes {
		return nil, "", "", fmt.Errorf("%w: L7 export output budget (%d bytes) exceeded; narrow filter or disable include_bodies", ErrObserveInvalid, exportL7MaxOutputBytes)
	}
	return buf.Bytes(), "application/json; charset=utf-8", "dae-capture.har", nil
}

func buildHAREntry(detail api.L7ExchangeDetail, body *api.L7BodyResponse) harEntry {
	ex := detail.Exchange
	reqHeaders := make([]harNameValue, 0, len(detail.RequestHeaders))
	for _, h := range detail.RequestHeaders {
		reqHeaders = append(reqHeaders, harNameValue{Name: h.Name, Value: h.Value})
	}
	respHeaders := make([]harNameValue, 0, len(detail.ResponseHeaders))
	var redirectURL string
	for _, h := range detail.ResponseHeaders {
		respHeaders = append(respHeaders, harNameValue{Name: h.Name, Value: h.Value})
		if redirectURL == "" && strings.EqualFold(h.Name, "location") {
			redirectURL = h.Value
		}
	}
	queryString := make([]harNameValue, 0)
	if u, err := url.Parse(ex.URL); err == nil && u.RawQuery != "" {
		for k, vals := range u.Query() {
			for _, v := range vals {
				queryString = append(queryString, harNameValue{Name: k, Value: v})
			}
		}
	}

	var postData *harPostData
	var binaryRequest *api.L7BodyPayload
	if body != nil && body.Request != nil && body.Request.Data != "" {
		if body.Request.Encoding == "base64" {
			// HAR 1.2 defines postData.text as plain text and has no request encoding field.
			binaryRequest = body.Request
		} else {
			postData = &harPostData{
				MimeType: cmp.Or(body.Request.ContentType, "application/octet-stream"),
				Text:     body.Request.Data,
			}
		}
	}

	content := harContent{
		Size:     ex.ResponseBytes,
		MimeType: cmp.Or(ex.ContentType, "application/octet-stream"),
	}
	if body != nil && body.Response != nil && body.Response.Data != "" {
		content.MimeType = cmp.Or(body.Response.ContentType, content.MimeType)
		content.Text = body.Response.Data
		if body.Response.Encoding == "base64" {
			content.Encoding = "base64"
		}
	}

	timings := harTimings{
		Blocked: -1,
		DNS:     -1,
		Connect: harTimingOrNegOne(detail.Timings.DialMS),
		SSL:     harTimingOrNegOne(detail.Timings.TLSMS),
		Send:    0,
		Wait:    max(0, detail.Timings.TTFBMS),
		Receive: max(0, detail.Timings.TransferMS),
	}

	meta := harDaeMeta{
		ID:              ex.ID,
		FlowID:          ex.FlowID,
		Kind:            ex.Kind,
		PluginMutated:   ex.PluginMutated,
		LocalResponse:   ex.LocalResponse,
		TLSClientRandom: ex.TLSClientRandom,
		Error:           ex.Error,
		RequestBody:     binaryRequest,
	}
	if ex.Upstream != nil {
		meta.Outbound = ex.Upstream.Outbound
		meta.Dialer = ex.Upstream.Dialer
	}

	return harEntry{
		StartedDateTime: ex.StartedAt.UTC().Format(time.RFC3339Nano),
		Time:            ex.DurationMS,
		Request: harRequest{
			Method:      ex.Method,
			URL:         ex.URL,
			HTTPVersion: cmp.Or(ex.Protocol, "HTTP/1.1"),
			Cookies:     []harNameValue{},
			Headers:     reqHeaders,
			QueryString: queryString,
			HeadersSize: -1,
			BodySize:    ex.RequestBytes,
			PostData:    postData,
		},
		Response: harResponse{
			Status:      ex.Status,
			StatusText:  http.StatusText(ex.Status),
			HTTPVersion: cmp.Or(ex.Protocol, "HTTP/1.1"),
			Cookies:     []harNameValue{},
			Headers:     respHeaders,
			Content:     content,
			RedirectURL: redirectURL,
			HeadersSize: -1,
			BodySize:    ex.ResponseBytes,
		},
		Timings: timings,
		Dae:     meta,
	}
}

func harTimingOrNegOne(v float64) float64 {
	if v <= 0 {
		return -1
	}
	return v
}
