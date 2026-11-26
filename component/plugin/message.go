// SPDX-License-Identifier: AGPL-3.0-only

package plugin

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/dae/pkg/membuffer"
)

type Delivery uint8

const (
	DeliveryDefault Delivery = iota
	DeliveryStreaming
)

type Request struct {
	Head *http.Request
	head *http.Request
	body Body
}

type Response struct {
	Head                *http.Response
	head                http.Response
	body                Body
	delivery            Delivery
	upstreamTrailer     *http.Header
	lastUpstreamTrailer http.Header
	trailerOverride     bool
}

// RequestOptions configures host-owned budget, read deadline, and timing hooks
// when constructing a managed HTTP Request.
type RequestOptions struct {
	Budget          *membuffer.Budget
	SetReadDeadline func(time.Time) error
	OnSnapshot      func(time.Duration)
}

// NewHostRequest constructs a managed Request and returns a host-only forward
// function that seals the request and extracts the wire *http.Request.
func NewHostRequest(raw *http.Request, opts RequestOptions) (*Request, func() (*http.Request, error)) {
	head := new(http.Request)
	*head = *raw
	head.Body, head.GetBody = nil, nil
	r := &Request{Head: head, head: head}
	r.body = Body{
		reader:          ownBody(raw.Body),
		budget:          opts.Budget,
		request:         r,
		setReadDeadline: opts.SetReadDeadline,
		observeSnapshot: opts.OnSnapshot,
	}
	return r, r.forward
}

// NewRequest constructs a managed Request for tests or standalone callers.
func NewRequest(raw *http.Request, budget *membuffer.Budget) *Request {
	r, _ := NewHostRequest(raw, RequestOptions{Budget: budget})
	return r
}

func NewResponse(raw *http.Response, budget *membuffer.Budget) *Response {
	reader := raw.Body
	raw.Body = nil
	// The transport retains raw to publish its trailers when the body reaches EOF.
	r := &Response{head: *raw, upstreamTrailer: &raw.Trailer, lastUpstreamTrailer: raw.Trailer}
	r.Head = &r.head
	r.body = Body{reader: ownBody(reader), budget: budget, response: r}
	return r
}

func (r *Request) Body() *Body         { return &r.body }
func (r *Response) Body() *Body        { return &r.body }
func (r *Response) Close() error       { return r.body.Close() }
func (r *Response) Delivery() Delivery { return r.delivery }

// WithContext updates the request's context in place while preserving Head
// identity and body ownership invariants.
func (r *Request) WithContext(ctx context.Context) {
	if r == nil || r.Head == nil || ctx == nil {
		return
	}
	updated := r.Head.WithContext(ctx)
	*r.Head = *updated
	r.Head.Body, r.Head.GetBody = nil, nil
}

// SetReadDeadline bounds reads from the intercepted request body when supported
// by the host. Returns nil when unsupported (e.g., tests).
func (r *Request) SetReadDeadline(t time.Time) error {
	if r == nil || r.body.setReadDeadline == nil {
		return nil
	}
	return r.body.setReadDeadline(t)
}

func (r *Response) SetDelivery(delivery Delivery) error {
	r.body.mu.Lock()
	defer r.body.mu.Unlock()
	if err := r.body.editable(); err != nil {
		return err
	}
	if delivery != DeliveryDefault && delivery != DeliveryStreaming {
		return errors.New("plugin: invalid response delivery")
	}
	r.delivery = delivery
	return nil
}

// SetTrailers explicitly overrides the response trailers, replacing or clearing
// any trailers that the upstream body would otherwise populate at EOF.
func (r *Response) SetTrailers(trailers http.Header) error {
	r.body.mu.Lock()
	defer r.body.mu.Unlock()
	if err := r.body.editable(); err != nil {
		return err
	}
	r.Head.Trailer = nil
	if len(trailers) != 0 {
		r.Head.Trailer = trailers.Clone()
	}
	if r.Head.Header != nil {
		r.Head.Header.Del("Trailer")
		maps.DeleteFunc(r.Head.Header, func(name string, _ []string) bool {
			return strings.HasPrefix(name, http.TrailerPrefix)
		})
	}
	r.trailerOverride = true
	return nil
}

func (r *Response) followsUpstreamTrailers() bool {
	// A plugin can replace Head.Trailer with a different map before upstream EOF.
	return !r.trailerOverride && reflect.ValueOf(r.Head.Trailer).UnsafePointer() == reflect.ValueOf(r.lastUpstreamTrailer).UnsafePointer()
}

func (r *Response) syncUpstreamTrailers() {
	if r.followsUpstreamTrailers() {
		r.lastUpstreamTrailer = *r.upstreamTrailer
		r.Head.Trailer = r.lastUpstreamTrailer
	}
}

func (e *Exchange) NewResponse(raw *http.Response) *Response {
	r := NewResponse(raw, e.Request.body.budget)
	r.Head.Request = e.Request.Head
	r.body.observeSnapshot = e.Request.body.observeSnapshot
	return r
}

// BindRequest associates the business request with a managed response before
// the host hands the response to another plugin or the downstream client.
func (r *Response) BindRequest(request *http.Request) error {
	if !r.hasManagedHead() {
		return errors.New("plugin: invalid managed response Head")
	}
	r.Head.Request = request
	return nil
}

func (r *Response) hasManagedHead() bool {
	return r.body.response == r && r.Head == &r.head
}

func (r *Request) forward() (*http.Request, error) {
	r.body.mu.Lock()
	defer r.body.mu.Unlock()
	if err := r.body.editable(); err != nil {
		return nil, err
	}
	r.body.sealed = true
	wire := new(http.Request)
	*wire = *r.Head
	wire.Body = r.body.reader
	return wire, nil
}

// TakeHTTPResponse seals r and returns the normalized wire *http.Response and
// delivery mode for host transmission.
func TakeHTTPResponse(r *Response) (*http.Response, Delivery, error) {
	if r == nil {
		return nil, DeliveryDefault, errors.New("plugin: nil response")
	}
	if r.body.response != r {
		return nil, DeliveryDefault, errors.New("plugin: response requires managed ownership")
	}
	r.body.mu.Lock()
	defer r.body.mu.Unlock()
	if err := r.body.editable(); err != nil {
		return nil, DeliveryDefault, err
	}
	if r.Head.Header == nil || r.body.reader == nil {
		return nil, DeliveryDefault, errors.New("plugin: response requires headers and body")
	}
	r.body.sealed = true
	wire := new(http.Response)
	*wire = *r.Head
	wire.Body = r.body.reader
	if wire.StatusCode == http.StatusSwitchingProtocols {
		return wire, r.delivery, nil
	}
	head := wire.Request != nil && wire.Request.Method == http.MethodHead
	if head || wire.StatusCode < 200 || wire.StatusCode == http.StatusNoContent || wire.StatusCode == http.StatusResetContent || wire.StatusCode == http.StatusNotModified {
		_ = wire.Body.Close()
		r.body.reader, wire.Body = http.NoBody, http.NoBody
		wire.TransferEncoding, wire.Trailer = nil, nil
		wire.Header.Del("Transfer-Encoding")
		wire.Header.Del("Trailer")
		maps.DeleteFunc(wire.Header, func(name string, _ []string) bool {
			return strings.HasPrefix(name, http.TrailerPrefix)
		})
		if wire.StatusCode == http.StatusResetContent {
			wire.ContentLength = 0
			wire.Header.Set("Content-Length", "0")
		} else if wire.StatusCode < 200 || wire.StatusCode == http.StatusNoContent {
			wire.ContentLength = 0
			wire.Header.Del("Content-Length")
		} else if wire.StatusCode != http.StatusNotModified {
			// HEAD describes the corresponding representation's length. A 304 keeps
			// its header as is: HTTP/1 transports report ContentLength 0 for it.
			if wire.ContentLength < 0 {
				wire.Header.Del("Content-Length")
			} else {
				wire.Header.Set("Content-Length", strconv.FormatInt(wire.ContentLength, 10))
			}
		}
	} else if r.followsUpstreamTrailers() {
		wire.Body = &responseTrailerBody{ReadCloser: wire.Body, upstreamTrailer: r.upstreamTrailer, wire: wire}
	}
	return wire, r.delivery, nil
}

type responseTrailerBody struct {
	io.ReadCloser
	upstreamTrailer *http.Header
	wire            *http.Response
}

func (b *responseTrailerBody) Read(dst []byte) (int, error) {
	n, err := b.ReadCloser.Read(dst)
	if err == io.EOF {
		b.wire.Trailer = *b.upstreamTrailer
	}
	return n, err
}

type ownedBody struct {
	io.ReadCloser
	close func() error
}

func ownBody(reader io.ReadCloser) io.ReadCloser {
	if reader == nil || reader == http.NoBody {
		return reader
	}
	b := &ownedBody{ReadCloser: reader, close: sync.OnceValue(reader.Close)}
	if writer, ok := reader.(io.Writer); ok {
		return &ownedReadWriteBody{ownedBody: b, Writer: writer}
	}
	return b
}

func (b *ownedBody) Close() error              { return b.close() }
func (b *ownedBody) Snapshot() *membuffer.View { return membuffer.Snapshot(b.ReadCloser) }
func (b *ownedBody) TryReadEOF() (bool, error) {
	if reader, ok := b.ReadCloser.(interface{ TryReadEOF() (bool, error) }); ok {
		return reader.TryReadEOF()
	}
	if view := membuffer.Snapshot(b.ReadCloser); view != nil {
		defer view.Close()
		return len(view.Bytes()) == 0, nil
	}
	return false, nil
}

type ownedReadWriteBody struct {
	*ownedBody
	io.Writer
}

func (b *ownedReadWriteBody) CloseWrite() error {
	if writer, ok := b.ReadCloser.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return errors.ErrUnsupported
}
