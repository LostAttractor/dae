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

type policyRoundTripper struct {
	base   http.RoundTripper
	policy string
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
	return policyRoundTripper{base: base, policy: policy}
}

func (t policyRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	transport, ok := t.base.(PolicyTransport)
	if !ok {
		return nil, errors.ErrUnsupported
	}
	return transport.RoundTripPolicy(r, t.policy)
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
