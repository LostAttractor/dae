// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/component/plugin/codec"
	"github.com/daeuniverse/dae/pkg/membuffer"
)

const (
	defaultL7MaxExchanges        = 2048
	defaultL7MaxBodyBudget       = 16 << 20 // retained bodies, headers, and protocol details
	defaultL7MaxDecodedBodyBytes = 4 << 20  // 4 MiB hard cap per lazily decompressed body (zip-bomb guard)
	defaultL7QueryLimit          = 100
	maxL7QueryLimit              = 1000
	l7DecodeCodecWorkspace       = 40 << 20 // matches codec.maxHTTPWorkspace for gzip/deflate/br scratch
	l7SummaryTextLimit           = 4096
	maxLiveL7Tuples              = 16
	maxLiveL7TupleBytes          = 2048 // total predicate text per active flow
)

// ObserveL7StoreConfig configures memory bounds for ObserveL7Store.
type ObserveL7StoreConfig struct {
	MaxExchanges        int
	MaxBodyBudget       int64
	MaxDecodedBodyBytes int64
}

// ObserveL7BodyInput carries raw captured bytes and encoding metadata for one
// side (request or response) of an L7 exchange.
type ObserveL7BodyInput struct {
	Data            []byte
	ContentType     string
	ContentEncoding string
	GRPCEncoding    string
	RawBytes        int64
	Truncated       bool
	OmittedReason   string
}

// ObserveL7RecordInput is the input recorded into ObserveL7Store by MITM/L7
// observation hooks.
type ObserveL7RecordInput struct {
	Detail       api.L7ExchangeDetail
	RequestBody  *ObserveL7BodyInput
	ResponseBody *ObserveL7BodyInput
	TLSVersion   string
	TLSCipher    string
	metadataOnly bool
}

type l7StoredBody struct {
	data            []byte
	contentType     string
	contentEncoding string
	grpcEncoding    string
	rawBytes        int64
	truncated       bool
	omittedReason   string
}

type l7StoredRecord struct {
	seq           uint64
	id            string
	flowID        uint64
	ringIdx       int
	detail        api.L7ExchangeDetail
	reqBody       *l7StoredBody
	respBody      *l7StoredBody
	retainedBytes int64
	metadataOnly  bool
}

// Only these fields participate in flow predicates. Keep each exchange's
// values together so method(POST) && status(201) cannot combine two requests.
type flowL7Evidence struct {
	Method, Host, SNI, Kind, Protocol string
	Status                            int
}

func l7Evidence(ex *api.L7Exchange) flowL7Evidence {
	return flowL7Evidence{Method: ex.Method, Host: ex.Host, SNI: ex.SNI, Kind: ex.Kind, Protocol: ex.Protocol, Status: ex.Status}
}

func (e flowL7Evidence) textBytes() int {
	return len(e.Method) + len(e.Host) + len(e.SNI) + len(e.Kind) + len(e.Protocol)
}

// ObserveL7Store is a bounded FIFO ring buffer of captured L7 exchanges with
// global payload budgeting, flow/exchange indexing, and lazy zip-bomb-safe
// body decompression via component/plugin/codec.
type ObserveL7Store struct {
	mu                  sync.RWMutex
	maxExchanges        int
	maxBodyBudget       int64
	maxDecodedBodyBytes int64

	ring          []*l7StoredRecord
	head          int // index of oldest element
	count         int
	nextSeq       uint64
	byID          map[string]*l7StoredRecord
	byFlow        map[uint64][]*l7StoredRecord
	liveEvidence  map[uint64][]flowL7Evidence // immutable slices for concurrent filters
	budgetUsed    int64
	capturedCount int64
	droppedCount  uint64
}

// rememberLiveEvidence is called only for an active flow under the hub flow lock.
// Superseding old distinct tuples bounds long-lived, multiplexed connections.
func (s *ObserveL7Store) rememberLiveEvidence(flowID uint64, e flowL7Evidence) []flowL7Evidence {
	size := e.textBytes()
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.liveEvidence[flowID]
	if size > maxLiveL7TupleBytes {
		// Deliver unusual, oversized values to the current stream only.
		return append(slices.Clip(previous), e)
	}
	if slices.Contains(previous, e) {
		return previous
	}
	start := len(previous)
	for start > 0 && len(previous)-start+1 < maxLiveL7Tuples {
		size += previous[start-1].textBytes()
		if size > maxLiveL7TupleBytes {
			break
		}
		start--
	}
	if s.liveEvidence == nil {
		s.liveEvidence = make(map[uint64][]flowL7Evidence)
	}
	s.liveEvidence[flowID] = append(slices.Clone(previous[start:]), e)
	return s.liveEvidence[flowID]
}

func (s *ObserveL7Store) takeLiveEvidence(flowID uint64) []flowL7Evidence {
	s.mu.Lock()
	defer s.mu.Unlock()
	facts := s.liveEvidence[flowID]
	delete(s.liveEvidence, flowID)
	return facts
}

func (s *ObserveL7Store) clearLiveEvidence() {
	s.mu.Lock()
	s.liveEvidence = nil
	s.mu.Unlock()
}

func (s *ObserveL7Store) filterEvidence(flowID uint64, closing []flowL7Evidence) []flowL7Evidence {
	s.mu.RLock()
	defer s.mu.RUnlock()
	live := closing
	if live == nil {
		live = s.liveEvidence[flowID]
	}
	stored := s.byFlow[flowID]
	if len(stored) == 0 {
		return live
	}
	facts := make([]flowL7Evidence, len(live), len(live)+len(stored))
	copy(facts, live)
	for _, rec := range stored {
		facts = append(facts, l7Evidence(&rec.detail.Exchange))
	}
	return facts
}

// NewObserveL7Store creates a bounded L7 exchange ring store.
func NewObserveL7Store(cfg ObserveL7StoreConfig) *ObserveL7Store {
	maxEx := cfg.MaxExchanges
	if maxEx <= 0 {
		maxEx = defaultL7MaxExchanges
	}
	maxBudget := cfg.MaxBodyBudget
	if maxBudget <= 0 {
		maxBudget = defaultL7MaxBodyBudget
	}
	maxDecoded := cfg.MaxDecodedBodyBytes
	if maxDecoded <= 0 {
		maxDecoded = defaultL7MaxDecodedBodyBytes
	}
	return &ObserveL7Store{
		maxExchanges:        maxEx,
		maxBodyBudget:       maxBudget,
		maxDecodedBodyBytes: maxDecoded,
	}
}

// Record stores an L7 exchange and its optional raw request/response body
// bytes, evicting oldest records as needed to stay strictly within both
// MaxExchanges and MaxBodyBudget. It returns the persisted L7Exchange summary
// (including any generated ID and body availability flags).
func (s *ObserveL7Store) Record(in ObserveL7RecordInput) api.L7Exchange {
	return s.record(in, true)
}

func (s *ObserveL7Store) record(in ObserveL7RecordInput, retain bool) api.L7Exchange {
	if s == nil {
		return cloneL7Exchange(in.Detail.Exchange)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.nextSeq++
	ex := &in.Detail.Exchange
	method, url := ex.Method, ex.URL
	ex.Method = boundedL7Text(ex.Method)
	ex.Host = boundedL7Text(ex.Host)
	ex.Path = boundedL7Text(ex.Path)
	ex.URL = boundedL7Text(ex.URL)
	ex.ConnectionHost = boundedL7Text(ex.ConnectionHost)
	ex.RequestAuthority = boundedL7Text(ex.RequestAuthority)
	ex.ContentType = boundedL7Text(ex.ContentType)
	if ex.ID == "" {
		ex.ID = fmt.Sprintf("l7-%d", s.nextSeq)
	}
	if !retain {
		ex.HasRequestBody, ex.HasResponseBody = false, false
		return cloneL7Exchange(*ex)
	}
	if s.ring == nil {
		s.ring = make([]*l7StoredRecord, s.maxExchanges)
		s.byID = make(map[string]*l7StoredRecord)
		s.byFlow = make(map[uint64][]*l7StoredRecord)
	}
	detail := cloneL7Detail(in.Detail)
	detail.Schema = api.ObserveSchemaVersion
	detail.RequestHeadIncomplete = detail.RequestHeadIncomplete || in.metadataOnly || url == "" || method != ex.Method || url != ex.URL

	reqBody := bodyFromInput(in.RequestBody)
	respBody := bodyFromInput(in.ResponseBody)

	var bodyBytes int64
	if reqBody != nil {
		bodyBytes += int64(len(reqBody.data))
	}
	if respBody != nil {
		bodyBytes += int64(len(respBody.data))
	}

	detailBytes := l7DetailBytes(&detail)
	if bodyBytes+detailBytes > s.maxBodyBudget {
		if reqBody != nil && len(reqBody.data) > 0 {
			reqBody.data = nil
			reqBody.omittedReason = "budget_exceeded"
			detail.RequestBodyOmitted = "budget_exceeded"
			detail.Exchange.HasRequestBody = false
		}
		if respBody != nil && len(respBody.data) > 0 {
			respBody.data = nil
			respBody.omittedReason = "budget_exceeded"
			detail.ResponseBodyOmitted = "budget_exceeded"
			detail.Exchange.HasResponseBody = false
		}
		bodyBytes = 0
		if detailBytes > s.maxBodyBudget {
			for i := range detail.WSFrames {
				f := &detail.WSFrames[i]
				if f.Preview != "" {
					f.Preview, f.Encoding, f.Truncated = "", "", true
				}
			}
			detailBytes = l7DetailBytes(&detail)
			if detailBytes > s.maxBodyBudget {
				detail.RequestHeadIncomplete = detail.RequestHeadIncomplete || len(detail.RequestHeaders) != 0
				detail.RequestHeaders, detail.ResponseHeaders, detail.ResponseTrailers = nil, nil, nil
				detail.PluginSteps, detail.WSFrames, detail.GRPC = nil, nil, nil
				detailBytes = 0
			}
		}
		s.droppedCount++
	}
	retainedBytes := bodyBytes + detailBytes

	// A replacement goes to the newest end. Close its old slot before
	// checking capacity so it cannot evict an unrelated exchange.
	if prev, exists := s.byID[detail.Exchange.ID]; exists {
		prev.wipeBodies()
		s.budgetUsed -= prev.retainedBytes
		delete(s.byID, prev.id)
		s.removeFromFlowIndexLocked(prev)
		s.count--
		if prev.ringIdx == s.head {
			s.ring[s.head] = nil
			s.head = (s.head + 1) % s.maxExchanges
		} else {
			last := (s.head + s.count) % s.maxExchanges
			for slot := prev.ringIdx; slot != last; {
				next := (slot + 1) % s.maxExchanges
				s.ring[slot] = s.ring[next]
				s.ring[slot].ringIdx = slot
				slot = next
			}
			s.ring[last] = nil
		}
	}

	// Evict oldest records until both count and body budget have room.
	for s.count >= s.maxExchanges || (s.count > 0 && s.budgetUsed+retainedBytes > s.maxBodyBudget) {
		s.evictOldestLocked()
	}

	// Take ownership only after the input fits and previous records have released their bytes.
	for _, b := range []*l7StoredBody{reqBody, respBody} {
		if b != nil {
			b.data = slices.Clone(b.data)
		}
	}
	slot := (s.head + s.count) % s.maxExchanges
	rec := &l7StoredRecord{
		seq:           s.nextSeq,
		id:            detail.Exchange.ID,
		flowID:        detail.Exchange.FlowID,
		ringIdx:       slot,
		detail:        detail,
		reqBody:       reqBody,
		respBody:      respBody,
		retainedBytes: retainedBytes,
		metadataOnly:  in.metadataOnly,
	}

	s.ring[slot] = rec
	s.count++
	s.byID[rec.id] = rec
	if rec.flowID != 0 {
		s.byFlow[rec.flowID] = append(s.byFlow[rec.flowID], rec)
	}
	s.budgetUsed += retainedBytes
	s.capturedCount++
	return cloneL7Exchange(rec.detail.Exchange)
}

func boundedL7Text(value string) string {
	value = value[:min(len(value), l7SummaryTextLimit)]
	return strings.Clone(strings.ToValidUTF8(value, ""))
}

func l7DetailBytes(d *api.L7ExchangeDetail) int64 {
	var bytes int
	headerBytes := func(headers []api.L7Header) int {
		size := len(headers) * int(unsafe.Sizeof(api.L7Header{}))
		for _, header := range headers {
			size += len(header.Name) + len(header.Value)
		}
		return size
	}
	bytes += headerBytes(d.RequestHeaders) + headerBytes(d.ResponseHeaders) + headerBytes(d.ResponseTrailers)
	bytes += len(d.PluginSteps) * int(unsafe.Sizeof(api.L7PluginStep{}))
	for _, step := range d.PluginSteps {
		bytes += len(step.InstanceID) + len(step.Type) + len(step.MatchedScope) + len(step.Action) +
			len(step.RewrittenURL) + len(step.BodyAction) + len(step.Error)
		bytes += len(step.HeaderChanges) * int(unsafe.Sizeof(api.L7HeaderDiff{}))
		for _, change := range step.HeaderChanges {
			bytes += len(change.Side) + len(change.Action) + len(change.Name)
		}
	}
	bytes += len(d.WSFrames) * int(unsafe.Sizeof(api.L7WSFrame{}))
	for _, frame := range d.WSFrames {
		bytes += len(frame.Direction) + len(frame.Opcode) + len(frame.Preview) + len(frame.Encoding)
	}
	if grpc := d.GRPC; grpc != nil {
		bytes += int(unsafe.Sizeof(*grpc)) + len(grpc.Service) + len(grpc.Method) + len(grpc.Encoding) +
			len(grpc.Status) + len(grpc.Message) + 8*(len(grpc.RequestLengths)+len(grpc.ResponseLengths))
	}
	return int64(bytes)
}

func (b *l7StoredBody) wipe() {
	if b != nil {
		clear(b.data)
		b.data = nil
	}
}

func (r *l7StoredRecord) wipeBodies() {
	r.reqBody.wipe()
	r.respBody.wipe()
}

func (s *ObserveL7Store) evictOldestLocked() {
	for s.count > 0 {
		oldest := s.ring[s.head]
		s.ring[s.head] = nil
		s.head = (s.head + 1) % s.maxExchanges
		s.count--
		if oldest == nil {
			continue
		}
		oldest.ringIdx = -1
		if cur, ok := s.byID[oldest.id]; ok && cur == oldest {
			delete(s.byID, oldest.id)
		}
		s.removeFromFlowIndexLocked(oldest)
		s.budgetUsed -= oldest.retainedBytes
		if s.budgetUsed < 0 {
			s.budgetUsed = 0
		}
		oldest.wipeBodies()
		oldest.retainedBytes = 0
		s.droppedCount++
		return
	}
}

func (s *ObserveL7Store) removeFromFlowIndexLocked(target *l7StoredRecord) {
	if target.flowID == 0 {
		return
	}
	list := s.byFlow[target.flowID]
	if len(list) == 0 {
		return
	}
	filtered := list[:0]
	for _, item := range list {
		if item != target {
			filtered = append(filtered, item)
		}
	}
	clear(list[len(filtered):])
	if len(filtered) == 0 {
		delete(s.byFlow, target.flowID)
	} else {
		s.byFlow[target.flowID] = filtered
	}
}

// Query filters retained L7 exchanges newest-first with optional cursor pagination.
func (s *ObserveL7Store) Query(req api.L7QueryRequest, now time.Time) (api.L7QueryResponse, error) {
	return s.queryWithMaxLimit(req, now, maxL7QueryLimit)
}

func (s *ObserveL7Store) queryWithMaxLimit(req api.L7QueryRequest, now time.Time, maxLimit int) (api.L7QueryResponse, error) {
	if now.IsZero() {
		now = time.Now()
	}
	filter, err := CompileL7Filter(req.Filter)
	if err != nil {
		return api.L7QueryResponse{}, err
	}
	limit := req.Limit
	if limit <= 0 {
		limit = defaultL7QueryLimit
	}
	if maxLimit > 0 && limit > maxLimit {
		limit = maxLimit
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	exchanges := make([]api.L7Exchange, 0, min(limit, s.count))
	total := 0
	before, err := parseRecordCursor(req.Cursor)
	if err != nil {
		return api.L7QueryResponse{}, err
	}
	var lastSeq uint64
	var nextCursor string

	for i := s.count - 1; i >= 0; i-- {
		rec := s.ring[(s.head+i)%s.maxExchanges]
		if rec == nil {
			continue
		}
		if !filter.MatchAt(&rec.detail.Exchange, &rec.detail, now) {
			continue
		}
		total++
		if before != 0 && rec.seq >= before {
			continue
		}
		if len(exchanges) < limit {
			exchanges = append(exchanges, cloneL7Exchange(rec.detail.Exchange))
			lastSeq = rec.seq
		} else if nextCursor == "" {
			nextCursor = strconv.FormatUint(lastSeq, 10)
		}
	}

	return api.L7QueryResponse{
		Schema:     api.ObserveSchemaVersion,
		ObservedAt: now,
		Exchanges:  exchanges,
		Total:      total,
		NextCursor: nextCursor,
	}, nil
}

// Get returns the full L7ExchangeDetail for id.
func (s *ObserveL7Store) Get(id string) (api.L7ExchangeDetail, bool) {
	if s == nil || id == "" {
		return api.L7ExchangeDetail{}, false
	}
	s.mu.RLock()
	rec := s.byID[id]
	if rec == nil {
		s.mu.RUnlock()
		return api.L7ExchangeDetail{}, false
	}
	out := cloneL7Detail(rec.detail)
	s.mu.RUnlock()
	return out, true
}

// ByFlow returns exchanges linked to flowID (newest first), capped by limit.
func (s *ObserveL7Store) ByFlow(flowID uint64, limit int) []api.L7Exchange {
	if s == nil || flowID == 0 {
		return nil
	}
	s.mu.RLock()
	list := s.byFlow[flowID]
	if len(list) == 0 {
		s.mu.RUnlock()
		return nil
	}
	n := len(list)
	if limit > 0 && n > limit {
		n = limit
	}
	out := make([]api.L7Exchange, 0, n)
	for i := len(list) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, cloneL7Exchange(list[i].detail.Exchange))
	}
	s.mu.RUnlock()
	return out
}

var errExportBodyBudgetExceeded = errors.New("export decoded body budget exceeded")

// GetBody lazily decompresses captured request/response bodies for id using
// component/plugin/codec (HTTPView for HTTP content encodings and GRPCDecoder
// for gRPC framed bodies) with strict zip-bomb size limits.
func (s *ObserveL7Store) GetBody(ctx context.Context, id string) (api.L7BodyResponse, bool, error) {
	resp, ok, _, err := s.getBodyWithBudget(ctx, id, 0)
	return resp, ok, err
}

// getBodyWithBudget materializes bodies while bounding total decoded bytes to
// maxDecodedBudget when > 0, returning errExportBodyBudgetExceeded if exceeded.
func (s *ObserveL7Store) getBodyWithBudget(ctx context.Context, id string, maxDecodedBudget int64) (api.L7BodyResponse, bool, int64, error) {
	if s == nil || id == "" {
		return api.L7BodyResponse{}, false, 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.RLock()
	rec := s.byID[id]
	if rec == nil {
		s.mu.RUnlock()
		return api.L7BodyResponse{}, false, 0, nil
	}
	kind := rec.detail.Exchange.Kind
	reqCopy := cloneStoredBody(rec.reqBody)
	respCopy := cloneStoredBody(rec.respBody)
	s.mu.RUnlock()
	defer reqCopy.wipe()
	defer respCopy.wipe()

	resp := api.L7BodyResponse{
		Schema: api.ObserveSchemaVersion,
		ID:     id,
	}
	var used int64
	if reqCopy != nil {
		rem := int64(0)
		if maxDecodedBudget > 0 {
			rem = maxDecodedBudget - used
			if rem <= 0 && len(reqCopy.data) > 0 {
				return api.L7BodyResponse{}, true, used, errExportBodyBudgetExceeded
			}
		}
		p, n, err := s.materializeBody(ctx, kind, reqCopy, rem)
		if err != nil {
			return api.L7BodyResponse{}, true, used, err
		}
		used += n
		resp.Request = p
	}
	if respCopy != nil {
		rem := int64(0)
		if maxDecodedBudget > 0 {
			rem = maxDecodedBudget - used
			if rem <= 0 && len(respCopy.data) > 0 {
				return api.L7BodyResponse{}, true, used, errExportBodyBudgetExceeded
			}
		}
		p, n, err := s.materializeBody(ctx, kind, respCopy, rem)
		if err != nil {
			return api.L7BodyResponse{}, true, used, err
		}
		used += n
		resp.Response = p
	}
	return resp, true, used, nil
}

func (s *ObserveL7Store) materializeBody(ctx context.Context, kind string, body *l7StoredBody, exportBudget int64) (*api.L7BodyPayload, int64, error) {
	payload := &api.L7BodyPayload{
		ContentType:     body.contentType,
		ContentEncoding: body.contentEncoding,
		RawBytes:        body.rawBytes,
		CapturedBytes:   int64(len(body.data)),
		Truncated:       body.truncated,
		OmittedReason:   body.omittedReason,
	}
	if len(body.data) == 0 {
		payload.Encoding = "utf8"
		return payload, 0, nil
	}

	decodedLimit := s.maxDecodedBodyBytes
	if exportBudget > 0 {
		decodedLimit = min(decodedLimit, exportBudget)
	}
	decodedBytes, decoded, err := s.decodeBody(ctx, kind, body, decodedLimit)
	if decoded {
		defer clear(decodedBytes)
	}
	if err != nil || !decoded {
		decodedBytes = body.data
		if errors.Is(err, membuffer.ErrTooLarge) || errors.Is(err, membuffer.ErrBudgetExhausted) {
			if exportBudget > 0 {
				return nil, 0, errExportBodyBudgetExceeded
			}
			payload.OmittedReason = "decoded_size_limit_exceeded"
		}
	}

	if exportBudget > 0 && int64(len(decodedBytes)) > exportBudget {
		return nil, 0, errExportBodyBudgetExceeded
	}

	payload.Decoded = decoded
	if shouldEncodeUTF8(body.contentType, decodedBytes) {
		payload.Encoding = "utf8"
		payload.Data = string(decodedBytes)
	} else {
		payload.Encoding = "base64"
		payload.Data = base64.StdEncoding.EncodeToString(decodedBytes)
	}
	return payload, int64(len(decodedBytes)), nil
}

func (s *ObserveL7Store) decodeBody(ctx context.Context, kind string, body *l7StoredBody, limit int64) ([]byte, bool, error) {
	data := body.data
	httpEncoding := strings.TrimSpace(body.contentEncoding)
	httpEncoded := httpEncoding != "" && !strings.EqualFold(httpEncoding, "identity")
	isGRPC := strings.EqualFold(kind, "grpc")
	if httpEncoded {
		httpLimit := limit
		if isGRPC {
			// Framing bytes count against the capture limit, not the exported message budget.
			httpLimit = s.maxDecodedBodyBytes
		}
		var err error
		data, err = s.decodeHTTPBodyWithLimit(ctx, data, httpEncoding, httpLimit)
		if err != nil {
			return nil, false, err
		}
	}
	if isGRPC {
		if httpEncoded {
			defer clear(data)
		}
		return s.decodeGRPCBodyWithLimit(ctx, data, body.grpcEncoding, limit, body.truncated)
	}
	return data, httpEncoded, nil
}

func (s *ObserveL7Store) decodeHTTPBodyWithLimit(ctx context.Context, raw []byte, encoding string, decodedLimit int64) ([]byte, error) {
	wireLimit := max(int64(len(raw)), 1)
	if decodedLimit <= 0 {
		decodedLimit = s.maxDecodedBodyBytes
	}
	budget := membuffer.NewBudget(wireLimit + decodedLimit*2 + l7DecodeCodecWorkspace)
	c, err := codec.New(ctx, budget, codec.Limits{
		Wire:    wireLimit,
		Decoded: decodedLimit,
	})
	if err != nil {
		return nil, err
	}
	view, err := membuffer.Copy(raw, budget)
	if err != nil {
		return nil, err
	}
	outView, err := c.HTTPView(view, encoding)
	if err != nil {
		return nil, err
	}
	defer outView.Close()
	return slices.Clone(outView.Bytes()), nil
}

func (s *ObserveL7Store) decodeGRPCBodyWithLimit(ctx context.Context, raw []byte, encoding string, decodedLimit int64, truncated bool) ([]byte, bool, error) {
	if len(raw) < 5 {
		return nil, false, nil
	}
	wireLimit := max(int64(len(raw)), 5)
	if decodedLimit <= 0 {
		decodedLimit = s.maxDecodedBodyBytes
	}
	budget := membuffer.NewBudget(wireLimit + decodedLimit*2 + l7DecodeCodecWorkspace)
	c, err := codec.New(ctx, budget, codec.Limits{
		Wire:    wireLimit,
		Decoded: decodedLimit,
	})
	if err != nil {
		return nil, false, err
	}
	source := bytes.NewReader(raw)
	dec, err := c.GRPCDecoder(io.NopCloser(source), encoding)
	if err != nil {
		return nil, false, err
	}
	defer dec.Close()

	var combined bytes.Buffer
	frames := 0
	for source.Len() > 0 {
		if truncated {
			// Stop at a partial frame before the decoder treats its declared length as a budget failure.
			remaining := raw[len(raw)-source.Len():]
			if len(remaining) < 5 || uint64(binary.BigEndian.Uint32(remaining[1:5])) > uint64(len(remaining)-5) {
				break
			}
		}
		msg, err := dec.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if errors.Is(err, membuffer.ErrTooLarge) || errors.Is(err, membuffer.ErrBudgetExhausted) ||
				errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, false, err
			}
			if frames > 0 {
				return combined.Bytes(), true, nil
			}
			return nil, false, err
		}
		payload := msg.Payload()
		if int64(combined.Len()+len(payload)) > decodedLimit {
			msg.Close()
			return nil, false, membuffer.ErrTooLarge
		}
		combined.Write(payload)
		msg.Close()
		frames++
	}
	if frames == 0 {
		return nil, false, nil
	}
	return combined.Bytes(), true, nil
}

// Stats returns capture/drop counters and current body memory budget usage.
func (s *ObserveL7Store) Stats() (captured int64, dropped uint64, budgetUsed, budgetLimit int64) {
	if s == nil {
		return 0, 0, 0, 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.capturedCount, s.droppedCount, s.budgetUsed, s.maxBodyBudget
}

// Len returns the number of currently retained L7 exchanges.
func (s *ObserveL7Store) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byID)
}

// Clear drops all retained L7 exchanges and releases their body buffers.
func (s *ObserveL7Store) Clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearLocked()
}

func (s *ObserveL7Store) clearLocked() {
	for _, rec := range s.byID {
		rec.wipeBodies()
	}
	s.ring = nil
	s.head = 0
	s.count = 0
	s.byID, s.byFlow = nil, nil
	s.budgetUsed = 0
}

// Dropping history leaves only manually inspected exchanges available for diagnostics.
func (s *ObserveL7Store) clearMetadata() {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := 0
	for i := range s.count {
		slot := (s.head + i) % len(s.ring)
		rec := s.ring[slot]
		s.ring[slot] = nil
		if rec == nil {
			continue
		}
		if rec.metadataOnly {
			rec.wipeBodies()
			delete(s.byID, rec.id)
			s.removeFromFlowIndexLocked(rec)
			s.budgetUsed -= rec.retainedBytes
			continue
		}
		rec.ringIdx = (s.head + kept) % len(s.ring)
		s.ring[rec.ringIdx] = rec
		kept++
	}
	s.count = kept
	if kept == 0 {
		s.clearLocked()
	}
}

func shouldEncodeUTF8(contentType string, data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	ct := strings.ToLower(contentType)
	if strings.HasPrefix(ct, "text/") ||
		strings.Contains(ct, "json") ||
		strings.Contains(ct, "xml") ||
		strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "x-www-form-urlencoded") ||
		strings.Contains(ct, "graphql") ||
		strings.Contains(ct, "event-stream") {
		return true
	}
	if ct != "" && (strings.HasPrefix(ct, "image/") ||
		strings.HasPrefix(ct, "audio/") ||
		strings.HasPrefix(ct, "video/") ||
		strings.Contains(ct, "octet-stream") ||
		strings.Contains(ct, "protobuf") ||
		strings.HasPrefix(ct, "application/grpc")) {
		return false
	}
	// Heuristic for missing/generic content types: reject NUL bytes.
	return bytes.IndexByte(data, 0) < 0
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func bodyFromInput(in *ObserveL7BodyInput) *l7StoredBody {
	if in == nil {
		return nil
	}
	return &l7StoredBody{
		data:            in.Data,
		contentType:     in.ContentType,
		contentEncoding: in.ContentEncoding,
		grpcEncoding:    in.GRPCEncoding,
		rawBytes:        in.RawBytes,
		truncated:       in.Truncated,
		omittedReason:   in.OmittedReason,
	}
}

func cloneStoredBody(b *l7StoredBody) *l7StoredBody {
	if b == nil {
		return nil
	}
	cp := *b
	cp.data = slices.Clone(b.data)
	return &cp
}

func cloneL7Exchange(ex api.L7Exchange) api.L7Exchange {
	if ex.Upstream != nil {
		up := *ex.Upstream
		ex.Upstream = &up
	}
	if ex.Client != nil {
		cl := *ex.Client
		ex.Client = &cl
	}
	return ex
}

func cloneL7Detail(d api.L7ExchangeDetail) api.L7ExchangeDetail {
	d.Exchange = cloneL7Exchange(d.Exchange)
	d.RequestHeaders = slices.Clone(d.RequestHeaders)
	d.ResponseHeaders = slices.Clone(d.ResponseHeaders)
	d.ResponseTrailers = slices.Clone(d.ResponseTrailers)
	if len(d.PluginSteps) > 0 {
		steps := make([]api.L7PluginStep, len(d.PluginSteps))
		for i, st := range d.PluginSteps {
			st.HeaderChanges = slices.Clone(st.HeaderChanges)
			steps[i] = st
		}
		d.PluginSteps = steps
	}
	d.WSFrames = slices.Clone(d.WSFrames)
	if d.GRPC != nil {
		g := *d.GRPC
		g.RequestLengths = slices.Clone(g.RequestLengths)
		g.ResponseLengths = slices.Clone(g.ResponseLengths)
		d.GRPC = &g
	}
	return d
}
