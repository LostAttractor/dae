// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/daeuniverse/dae/common/fileio"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/membuffer"
)

type scriptHTTPOptions struct {
	URL          string      `json:"url"`
	Method       string      `json:"method"`
	Headers      http.Header `json:"headers"`
	Body         *string     `json:"body"`
	Binary       *string     `json:"bodyBase64"`
	Timeout      float64     `json:"timeout"`
	AutoRedirect bool        `json:"auto-redirect"`
	AutoCookie   bool        `json:"auto-cookie"`
	FullHeaders  bool        `json:"full-header-mode"`
	BinaryMode   bool        `json:"binary-mode"`
	Policy       string      `json:"policy"`
	Insecure     bool        `json:"insecure"`
	Fetch        bool        `json:"fetch"`
}

type scriptHTTPErrorJSON struct {
	Error string `json:"error"`
}

type scriptHTTPResponseJSON struct {
	Status     int    `json:"status"`
	StatusText string `json:"statusText"`
	Headers    any    `json:"headers"`
	Trailers   any    `json:"trailers,omitempty"`
	URL        string `json:"url"`
	Redirected bool   `json:"redirected"`
}

type scriptHTTPEventJSON struct {
	Response   scriptHTTPResponseJSON `json:"response"`
	Body       *string                `json:"body,omitzero"`
	BodyBase64 []byte                 `json:"bodyBase64,omitzero"`
}

func (s *scriptExecution) startHTTP(id int, spec string) error {
	if len(s.httpCancels) >= 20 {
		return errors.New("script HTTP request limit exceeded")
	}
	if s.events == nil {
		// Copy client struct once without mutating caller's client; cookie jar is
		// allocated lazily only when a request actually uses auto-cookie.
		client := *cmp.Or(s.client, http.DefaultClient)
		s.client = &client
		s.events = make(chan runtimeEvent)
		s.httpCancels = make(map[int]context.CancelFunc)
	}
	ctx, cancel := context.WithCancel(s.ctx)
	s.httpCancels[id] = cancel
	s.httpWorkers.Go(func() {
		defer cancel()
		data, memory, err := scriptHTTPWithJar(ctx, s.client, s.cookieJar, spec, min(s.runtime.opts.MemoryLimit/4, 32<<20), s.bodyMemory, s.runtime.opts.AllowInsecure)
		if err != nil {
			failure, _ := jsonv2.Marshal(scriptHTTPErrorJSON{Error: err.Error()}, jsontext.AllowInvalidUTF8(true))
			data = string(failure)
		}
		select {
		case s.events <- runtimeEvent{id: id, data: data, memory: memory}:
		case <-s.ctx.Done():
			memory.Close()
		}
	})
	return nil
}

func scriptHTTP(ctx context.Context, client *http.Client, spec string, maxBody int64, budget *membuffer.Budget, allowInsecure bool) (string, membuffer.Reservation, error) {
	return scriptHTTPWithJar(ctx, client, nil, spec, maxBody, budget, allowInsecure)
}

func scriptHTTPWithJar(ctx context.Context, client *http.Client, getJar func() http.CookieJar, spec string, maxBody int64, budget *membuffer.Budget, allowInsecure bool) (string, membuffer.Reservation, error) {
	options := scriptHTTPOptions{AutoRedirect: true, AutoCookie: true}
	if err := jsonv2.Unmarshal(unsafeBytes(spec), &options, jsontext.AllowInvalidUTF8(true)); err != nil {
		return "", membuffer.Reservation{}, err
	}
	timeout := 5 * time.Second
	if options.Fetch {
		timeout = 0 // Fetch uses the invocation deadline unless explicitly shortened.
	}
	if options.Timeout > 0 && options.Timeout < 86400 {
		timeout = time.Duration(options.Timeout * float64(time.Second))
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	body, err := scriptHTTPRequestBody(options, maxBody, budget)
	defer body.Close()
	if err != nil {
		return "", membuffer.Reservation{}, err
	}
	req, err := http.NewRequestWithContext(ctx, options.Method, options.URL, bytes.NewReader(body.Bytes()))
	if err != nil {
		return "", membuffer.Reservation{}, err
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return "", membuffer.Reservation{}, errors.New("$httpClient only supports http and https")
	}
	req.Header, err = resultHeaders(options.Headers)
	if err != nil {
		return "", membuffer.Reservation{}, err
	}
	if host := req.Header.Get("Host"); host != "" {
		req.Host = host
		req.Header.Del("Host")
	}
	requestClient := *client
	transport := requestClient.Transport
	if options.Policy != "" {
		if _, ok := transport.(plugin.PolicyTransport); !ok {
			return "", membuffer.Reservation{}, errors.New("HTTP client does not support policy selection")
		}
		transport = plugin.PolicyRoundTripper(transport, options.Policy)
	}
	if options.Insecure {
		if !allowInsecure {
			return "", membuffer.Reservation{}, errors.New("insecure HTTP requests require allow_insecure: true")
		}
		transport, err = plugin.InsecureRoundTripper(transport)
		if err != nil {
			return "", membuffer.Reservation{}, fmt.Errorf("HTTP client does not support insecure TLS: %w", err)
		}
	}
	requestClient.Transport = transport
	if !options.AutoCookie {
		requestClient.Jar = nil
	} else if getJar != nil {
		requestClient.Jar = getJar()
	}
	requestClient.CheckRedirect = options.redirectPolicy(client.CheckRedirect)
	resp, err := requestClient.Do(req)
	if err != nil {
		return "", membuffer.Reservation{}, err
	}
	return scriptHTTPResponse(ctx, req, resp, maxBody, budget, options.FullHeaders, options.BinaryMode)
}

func scriptHTTPRequestBody(options scriptHTTPOptions, limit int64, budget *membuffer.Budget) (*membuffer.View, error) {
	if budget == nil {
		return nil, membuffer.ErrBudgetRequired
	}
	if options.Binary == nil && (options.Body == nil || *options.Body == "") || options.Binary != nil && *options.Binary == "" {
		return membuffer.Copy(nil, budget)
	}
	if options.Binary == nil && int64(len(*options.Body)) > limit {
		return nil, membuffer.ErrTooLarge
	}
	return readScriptBody(options.Body, options.Binary, limit, budget)
}

func scriptHTTPResponse(ctx context.Context, req *http.Request, resp *http.Response, maxBody int64, budget *membuffer.Budget, fullHeaders, binaryMode bool) (string, membuffer.Reservation, error) {
	defer resp.Body.Close()
	raw, err := membuffer.ReadComplete(fileio.NewContextReader(ctx, resp.Body), maxBody, budget)
	defer func() {
		if raw != nil {
			raw.Close()
		}
	}()
	if err != nil {
		return "", membuffer.Reservation{}, err
	}
	var decoded *membuffer.View
	defer func() {
		if decoded != nil {
			decoded.Close()
		}
	}()
	data := raw
	encoding := strings.Join(resp.Header.Values("Content-Encoding"), ",")
	if encoding != "" && responseHasBody(req.Method, resp.StatusCode) && len(raw.Bytes()) != 0 {
		// Routed transports preserve wire bytes. Decode before text/binary
		// delivery, applying the same size and shared-memory limits to each layer.
		decoded, err = decodeBodyView(ctx, raw, encoding, maxBody)
		if err != nil {
			return "", membuffer.Reservation{}, fmt.Errorf("decode $httpClient response: %w", err)
		}
		data = decoded
		resp.Header.Del("Content-Encoding")
		resp.Header.Del("Content-Length")
	}
	if err := ctx.Err(); err != nil {
		return "", membuffer.Reservation{}, err
	}
	responseURL, redirected := req.URL.String(), false
	if resp.Request != nil {
		responseURL, redirected = resp.Request.URL.String(), resp.Request.Response != nil
	}
	responseURL, _, _ = strings.Cut(responseURL, "#")
	_, statusText, _ := strings.Cut(resp.Status, " ")
	if resp.ProtoMajor >= 2 {
		statusText = ""
	}
	payload := scriptHTTPEventJSON{
		Response: scriptHTTPResponseJSON{
			Status:     resp.StatusCode,
			StatusText: statusText,
			Headers:    runtimeHeaders(resp.Header, fullHeaders),
			Trailers:   runtimeTrailers(resp.Trailer, fullHeaders),
			URL:        responseURL,
			Redirected: redirected,
		},
	}
	rawBytes := data.Bytes()
	var estBody int
	if binaryMode || textBodyNeedsBase64(rawBytes, maxBody) {
		if rawBytes == nil {
			rawBytes = []byte{}
		}
		payload.BodyBase64 = rawBytes
		estBody = base64.StdEncoding.EncodedLen(len(rawBytes))
	} else {
		text, _ := decodeUTF8Bytes(rawBytes, false, false)
		payload.Body = &text
		estBody = len(text)
	}
	// Charge the serialized event until Dispatch consumes it or cancellation.
	writer := &membuffer.Buffer{Budget: budget, Limit: 2*maxBody + 1<<20}
	defer writer.Close()
	if est := int64(estBody) + 512; est <= writer.Limit {
		_ = writer.Grow(int(est))
	}
	if err := jsonv2.MarshalWrite(writer, payload, jsontext.AllowInvalidUTF8(true)); err != nil {
		return "", membuffer.Reservation{}, err
	}
	if decoded != nil {
		decoded.Close()
		decoded = nil
	}
	raw.Close()
	raw = nil
	view := writer.View()
	defer view.Close()
	memory, err := budget.Reserve(int64(len(view.Bytes())))
	if err != nil {
		return "", membuffer.Reservation{}, err
	}
	event := string(view.Bytes())
	// Serialization and the event copy also belong to the request's timeout.
	// Do not deliver a successful callback after that deadline or cancellation.
	if err := ctx.Err(); err != nil {
		memory.Close()
		return "", membuffer.Reservation{}, err
	}
	return event, memory, nil
}

// textBodyNeedsBase64 reports whether raw text bytes would expand more under
// JSON string escaping (after UTF-8 replacement) than under standard base64.
// Switching high-expansion bodies (such as NUL-heavy text) to bodyBase64 keeps
// serialized events within the shared body limit and memory budget.
func textBodyNeedsBase64(raw []byte, maxBody int64) bool {
	if len(raw) == 0 {
		return false
	}
	b64Len := int64(base64.StdEncoding.EncodedLen(len(raw)))
	var jsonLen int64
	for i := 0; i < len(raw); {
		b := raw[i]
		if b < utf8.RuneSelf {
			switch b {
			case '"', '\\', '\b', '\f', '\n', '\r', '\t':
				jsonLen += 2
			default:
				if b < 0x20 {
					jsonLen += 6
				} else {
					jsonLen++
				}
			}
			i++
		} else {
			_, size := utf8.DecodeRune(raw[i:])
			if size == 1 {
				// Invalid UTF-8 bytes become 3-byte U+FFFD in decodeUTF8Bytes.
				jsonLen += 3
			} else {
				jsonLen += int64(size)
			}
			i += size
		}
		if jsonLen > b64Len && (len(raw) >= 1024 || jsonLen > maxBody) {
			return true
		}
	}
	return false
}
