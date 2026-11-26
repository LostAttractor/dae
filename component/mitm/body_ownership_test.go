// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	localca "github.com/daeuniverse/dae/component/ca"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/membuffer"
)

func TestRequestOwnershipEndsAfterUpstreamOrLocalResponse(t *testing.T) {
	for _, outcome := range []string{"response", "local", "error", "clear_request", "abort", "body_error"} {
		t.Run(outcome, func(t *testing.T) {
			budget := membuffer.NewBudget(1 << 20)
			payload := strings.Repeat("final", 32768)
			p := &testPlugin{plan: plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: testScope("example.com")}}}, wrap: func(_ plugin.Flow, next plugin.Handler) plugin.Handler {
				return func(e *plugin.Exchange) (*plugin.Response, error) {
					for _, text := range []string{"first", payload} {
						view, err := membuffer.Copy([]byte(text), budget)
						if err != nil {
							return nil, err
						}
						e.Request.Body().Replace(view)
						view.Close()
						snapshot, err := e.Request.Body().Snapshot(e.Request.Head.Context(), int64(len(payload)))
						snapshot.Close()
						if err != nil {
							return nil, err
						}
					}
					switch outcome {
					case "local":
						return e.NewResponse(response("local")), nil
					case "clear_request":
						e.Request = nil
						fallthrough
					case "error":
						return nil, errors.New("plugin failed")
					case "abort":
						return nil, plugin.ErrAbort
					}
					return next(e)
				}
			}}
			h := testHost(t, Options{Authority: &localca.Authority{}, BodyMemory: budget}, Instance{Plugin: p})
			upstreamCalls := 0
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				upstreamCalls++
				_ = req.Body.Close() // A transport can close the first attempt before retrying.
				retry, err := req.GetBody()
				if err != nil {
					return nil, err
				}
				got, err := io.ReadAll(retry)
				_ = retry.Close()
				if err != nil || string(got) != payload {
					t.Fatalf("retry: %q %v", got, err)
				}
				r := response("")
				r.Body = &ownershipResponse{check: func() {
					if budget.Status().Used != 0 {
						t.Error("retained request retry storage while forwarding response")
					}
				}, fail: outcome == "body_error"}
				return r, nil
			})
			handler := h.handlerForFlow("https", plugin.Flow{Host: "example.com", Port: 443}, transport, http.DefaultClient)
			recorder := httptest.NewRecorder()
			func() {
				defer func() {
					err := recover()
					if outcome == "abort" || outcome == "body_error" {
						if err != http.ErrAbortHandler {
							t.Fatalf("expected abort, got %v", err)
						}
					} else if err != nil {
						panic(err)
					}
				}()
				req := httptest.NewRequest("POST", "https://example.com/", strings.NewReader("original"))
				// ReverseProxy propagates body copy errors as it does inside a server.
				req = req.WithContext(context.WithValue(req.Context(), http.ServerContextKey, &http.Server{}))
				handler.ServeHTTP(recorder, req)
			}()
			wantCalls := 0
			if outcome == "response" || outcome == "body_error" {
				wantCalls = 1
			}
			if upstreamCalls != wantCalls {
				t.Fatalf("upstream calls=%d, want %d", upstreamCalls, wantCalls)
			}
			wantStatus := http.StatusOK
			if outcome == "error" || outcome == "clear_request" {
				wantStatus = http.StatusBadGateway
			}
			if outcome != "abort" && recorder.Code != wantStatus {
				t.Fatalf("status=%d, want %d", recorder.Code, wantStatus)
			}
			if used := budget.Status().Used; used != 0 {
				t.Fatalf("retained %d bytes after %s", used, outcome)
			}
		})
	}
}

func TestLocalResponseOwnershipAfterPluginHandoff(t *testing.T) {
	for _, tc := range []struct {
		name      string
		nested    bool
		response  string
		pluginErr error
		status    int
	}{
		{"local", false, "valid", nil, http.StatusOK},
		{"nested", true, "valid", nil, http.StatusOK},
		{"outer_completes_response", true, "incomplete", nil, http.StatusOK},
		{"malformed_local_head", false, "invalid_head", nil, http.StatusBadGateway},
		{"malformed_head", true, "invalid_head", nil, http.StatusBadGateway},
		{"malformed_head_with_error", true, "invalid_head", &plugin.HTTPError{Status: http.StatusTeapot}, http.StatusTeapot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			closes := 0
			body := &ownershipResponse{check: func() {}, close: func() { closes++ }}
			plan := plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: testScope("example.com")}}}
			local := &testPlugin{plan: plan, wrap: func(plugin.Flow, plugin.Handler) plugin.Handler {
				return func(e *plugin.Exchange) (*plugin.Response, error) {
					raw := response("")
					raw.Body = body
					if tc.response == "incomplete" {
						raw.Header, raw.Body = nil, nil
					}
					r := e.NewResponse(raw)
					e.Request = nil
					if tc.response == "invalid_head" {
						r.Head = nil
					}
					return r, tc.pluginErr
				}
			}}
			instances := []Instance{{Plugin: local}}
			if tc.nested {
				outer := &testPlugin{plan: plan, wrap: func(_ plugin.Flow, next plugin.Handler) plugin.Handler {
					return func(e *plugin.Exchange) (*plugin.Response, error) {
						request := e.Request.Head
						r, err := next(e)
						if err == nil && (r == nil || r.Head == nil || r.Head.Request != request) {
							t.Fatal("local response lost its business request at the plugin boundary")
						}
						if err == nil && tc.response == "incomplete" {
							err = r.Body().Transform(func(io.ReadCloser) (io.ReadCloser, error) { return body, nil })
						}
						return r, err
					}
				}}
				instances = append([]Instance{{Plugin: outer}}, instances...)
			}
			h := testHost(t, Options{Authority: &localca.Authority{}}, instances...)
			handler := h.handlerForFlow("https", plugin.Flow{Host: "example.com", Port: 443}, roundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("local response reached upstream")
				return nil, nil
			}), http.DefaultClient)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest("GET", "https://example.com/local", nil))
			if recorder.Code != tc.status || closes != 1 {
				t.Fatalf("status=%d, body closes=%d; want status=%d, body closes=1", recorder.Code, closes, tc.status)
			}
		})
	}
}

type ownershipResponse struct {
	check func()
	close func()
	fail  bool
}

func (r *ownershipResponse) Read([]byte) (int, error) {
	r.check()
	if r.fail {
		return 0, io.ErrUnexpectedEOF
	}
	return 0, io.EOF
}
func (r *ownershipResponse) Close() error {
	if r.close != nil {
		r.close()
	}
	return nil
}
