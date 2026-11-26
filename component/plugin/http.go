// SPDX-License-Identifier: AGPL-3.0-only

package plugin

import (
	"context"
	"errors"
	"net/http"
)

var ErrAbort = errors.New("mitm: abort HTTP stream")

// PolicyTransport selects a named outbound for a plugin's auxiliary request.
// A client without this capability must not silently ignore an explicit policy.
// Implementations should preserve other request context options such as HTTPInsecure.
type PolicyTransport interface {
	RoundTripPolicy(*http.Request, string) (*http.Response, error)
}

type policyContextKey struct{}

// WithHTTPPolicy attaches an explicit outbound policy name to ctx for routed
// auxiliary HTTP requests.
func WithHTTPPolicy(ctx context.Context, policy string) context.Context {
	return context.WithValue(ctx, policyContextKey{}, policy)
}

// HTTPPolicy returns the explicit outbound policy name attached to ctx, if any.
func HTTPPolicy(ctx context.Context) string {
	policy, _ := ctx.Value(policyContextKey{}).(string)
	return policy
}

// InsecureTransport permits opting a single auxiliary HTTP request out of TLS
// certificate verification on an isolated connection pool.
// A client without this capability must not silently ignore an insecure request.
// Implementations should preserve other request context options such as HTTPPolicy.
type InsecureTransport interface {
	RoundTripInsecure(*http.Request) (*http.Response, error)
}

type insecureContextKey struct{}

// WithHTTPInsecure attaches an explicit TLS verification bypass flag to ctx for
// routed auxiliary HTTP requests dispatched via PolicyTransport / InsecureTransport.
// Standard RoundTrip implementations must ignore this flag.
func WithHTTPInsecure(ctx context.Context, insecure bool) context.Context {
	return context.WithValue(ctx, insecureContextKey{}, insecure)
}

// HTTPInsecure reports whether ctx opts out of upstream TLS verification for an
// explicit auxiliary PolicyTransport / InsecureTransport request.
func HTTPInsecure(ctx context.Context) bool {
	insecure, _ := ctx.Value(insecureContextKey{}).(bool)
	return insecure
}

type optionsRoundTripper struct {
	base     http.RoundTripper
	policy   string
	insecure bool
}

// PolicyRoundTripper wraps base so every request uses the named outbound policy
// via PolicyTransport. If policy is non-empty and base does not implement
// PolicyTransport, RoundTrip fails with errors.ErrUnsupported instead of
// silently ignoring the requested policy.
func PolicyRoundTripper(base http.RoundTripper, policy string) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if policy == "" {
		return base
	}
	if opt, ok := base.(optionsRoundTripper); ok {
		opt.policy = policy
		return opt
	}
	return optionsRoundTripper{base: base, policy: policy}
}

// InsecureRoundTripper wraps base so every request skips upstream TLS
// certificate verification via InsecureTransport. It composes with
// PolicyRoundTripper in either order and returns errors.ErrUnsupported if the
// underlying transport does not support insecure requests.
func InsecureRoundTripper(base http.RoundTripper) (http.RoundTripper, error) {
	if base == nil {
		base = http.DefaultTransport
	}
	if opt, ok := base.(optionsRoundTripper); ok {
		if _, ok := opt.base.(InsecureTransport); !ok {
			return nil, errors.ErrUnsupported
		}
		opt.insecure = true
		return opt, nil
	}
	if _, ok := base.(InsecureTransport); !ok {
		return nil, errors.ErrUnsupported
	}
	return optionsRoundTripper{base: base, insecure: true}, nil
}

func (t optionsRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.policy != "" {
		return t.RoundTripPolicy(r, t.policy)
	}
	if t.insecure {
		return t.RoundTripInsecure(r)
	}
	return t.base.RoundTrip(r)
}

func closeRequestBody(r *http.Request) {
	if r != nil && r.Body != nil {
		_ = r.Body.Close()
	}
}

func (t optionsRoundTripper) RoundTripInsecure(r *http.Request) (*http.Response, error) {
	if t.policy != "" {
		transport, ok := t.base.(PolicyTransport)
		if !ok {
			closeRequestBody(r)
			return nil, errors.ErrUnsupported
		}
		if _, ok := t.base.(InsecureTransport); !ok {
			closeRequestBody(r)
			return nil, errors.ErrUnsupported
		}
		return transport.RoundTripPolicy(r.WithContext(WithHTTPInsecure(r.Context(), true)), t.policy)
	}
	transport, ok := t.base.(InsecureTransport)
	if !ok {
		closeRequestBody(r)
		return nil, errors.ErrUnsupported
	}
	return transport.RoundTripInsecure(r)
}

func (t optionsRoundTripper) RoundTripPolicy(r *http.Request, policy string) (*http.Response, error) {
	transport, ok := t.base.(PolicyTransport)
	if !ok {
		closeRequestBody(r)
		return nil, errors.ErrUnsupported
	}
	if t.insecure {
		if _, ok := t.base.(InsecureTransport); !ok {
			closeRequestBody(r)
			return nil, errors.ErrUnsupported
		}
		r = r.WithContext(WithHTTPInsecure(r.Context(), true))
	} else if HTTPInsecure(r.Context()) {
		r = r.WithContext(WithHTTPInsecure(r.Context(), false))
	}
	return transport.RoundTripPolicy(r, policy)
}

type HTTPError struct {
	Status int
	Err    error
}

func (e *HTTPError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	if text := http.StatusText(e.Status); text != "" {
		return text
	}
	return "HTTP plugin error"
}

func (e *HTTPError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

type idsContextKey struct{}
type requestIDs struct{ connection, request string }

// WithIDs attaches connection and request correlation IDs to ctx.
func WithIDs(ctx context.Context, connection, request string) context.Context {
	return context.WithValue(ctx, idsContextKey{}, requestIDs{connection: connection, request: request})
}

// IDs returns the host connection and request correlation IDs from ctx.
func IDs(ctx context.Context) (string, string) {
	v, _ := ctx.Value(idsContextKey{}).(requestIDs)
	return v.connection, v.request
}
