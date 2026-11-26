// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"encoding/base64"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"

	"github.com/daeuniverse/dae/pkg/membuffer"
)

const maxTaskOutputBytes = 4096

func decodeScriptResult(data []byte, budget *membuffer.Budget, limit int64) (*Result, error) {
	return decodeScriptResultWithBinary(data, nil, "", budget, limit)
}

func decodeScriptResultWithBinary(data, bin []byte, binTarget string, budget *membuffer.Budget, limit int64) (_ *Result, err error) {
	var raw struct {
		DNSResult
		URL        *string        `json:"url"`
		Headers    http.Header    `json:"headers"`
		Trailers   http.Header    `json:"trailers"`
		H2Trailers http.Header    `json:"h2_trailers"`
		Body       *string        `json:"body"`
		Binary     *string        `json:"bodyBase64"`
		Status     *int           `json:"status"`
		Response   jsontext.Value `json:"response"`
		Abort      bool           `json:"abort"`
		Output     *string        `json:"output"`
	}
	if err := jsonv2.Unmarshal(data, &raw,
		jsontext.AllowInvalidUTF8(true),
		jsontext.AllowDuplicateNames(true),
		jsonv2.MatchCaseInsensitiveNames(true),
	); err != nil {
		return nil, fmt.Errorf("invalid $done result: %w", err)
	}
	trailers := raw.Trailers
	if trailers == nil {
		trailers = raw.H2Trailers
	}
	canonicalizeHeaders(raw.Headers)
	canonicalizeHeaders(trailers)
	r := &Result{DNS: raw.DNSResult, URL: raw.URL, Headers: raw.Headers, Trailers: trailers, Abort: raw.Abort}
	if raw.Output != nil {
		r.Output, r.OutputTruncated = truncateScriptText(*raw.Output, maxTaskOutputBytes)
	}
	defer func() {
		if err != nil {
			r.Close()
		}
	}()
	if binTarget == "body" {
		r.Body, err = copyScriptBinaryBody(bin, limit, budget)
		if err != nil {
			return nil, err
		}
	} else if raw.Body != nil || raw.Binary != nil {
		r.Body, err = readScriptBody(raw.Body, raw.Binary, limit, budget)
		if err != nil {
			return nil, err
		}
	}
	if raw.Status != nil {
		r.Status = *raw.Status
		if r.Status < 100 || r.Status > 599 {
			return nil, errors.New("$done status must be between 100 and 599")
		}
	}
	if len(raw.Response) > 0 && string(raw.Response) != "null" {
		var nestedBin []byte
		var nestedTarget string
		if binTarget == "response" {
			nestedBin, nestedTarget = bin, "body"
		}
		r.Response, err = decodeScriptResultWithBinary(raw.Response, nestedBin, nestedTarget, budget, limit)
		if err != nil {
			return nil, err
		}
	}
	return r, nil
}

func canonicalizeHeaders(header http.Header) {
	for name, values := range header {
		if canonical := http.CanonicalHeaderKey(name); canonical != name {
			header[canonical] = append(header[canonical], values...)
			delete(header, name)
		}
	}
}

func copyScriptBinaryBody(bin []byte, limit int64, budget *membuffer.Budget) (*membuffer.View, error) {
	if limit <= 0 || limit >= int64(math.MaxInt) {
		return nil, membuffer.ErrInvalidLimit
	}
	if int64(len(bin)) > limit {
		return nil, membuffer.ErrTooLarge
	}
	if budget == nil {
		return nil, membuffer.ErrBudgetRequired
	}
	return membuffer.Copy(bin, budget)
}

func readScriptBody(text, binary *string, limit int64, budget *membuffer.Budget) (*membuffer.View, error) {
	if limit <= 0 || limit >= int64(math.MaxInt) {
		return nil, membuffer.ErrInvalidLimit
	}
	if binary == nil && int64(len(*text)) <= limit {
		return membuffer.ReadExact(strings.NewReader(*text), int64(len(*text)), budget)
	}
	if binary != nil {
		encoded := *binary
		if size, ok := scriptBase64Size(encoded); ok && int64(size) <= limit {
			view, err := membuffer.FillExact(size, budget, func(dst []byte) error {
				n, err := base64.StdEncoding.Decode(dst, unsafeBytes(encoded))
				if err != nil {
					return err
				}
				if n != len(dst) {
					return io.ErrUnexpectedEOF
				}
				return nil
			})
			if err == nil {
				return view, nil
			}
			// Retain the streaming decoder's validation and error ordering.
		}
		return membuffer.ReadComplete(base64.NewDecoder(base64.StdEncoding, strings.NewReader(encoded)), limit, budget)
	}
	return membuffer.ReadComplete(strings.NewReader(*text), limit, budget)
}

func scriptBase64Size(encoded string) (int, bool) {
	if len(encoded)%4 != 0 || strings.ContainsAny(encoded, "\r\n") {
		return 0, false
	}
	size := base64.StdEncoding.DecodedLen(len(encoded))
	if strings.HasSuffix(encoded, "=") {
		size--
		if strings.HasSuffix(encoded, "==") {
			size--
		}
	}
	return size, true
}
