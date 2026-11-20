// SPDX-License-Identifier: AGPL-3.0-only

package plugin

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
)

type testCloser struct{ closed bool }

func (c *testCloser) Close() error { c.closed = true; return nil }

type stubSharedStates struct {
	val io.Closer
}

func (s *stubSharedStates) Acquire(_ context.Context, _ string, build func() (io.Closer, error)) (io.Closer, func() error, error) {
	if s.val != nil {
		return s.val, func() error { return s.val.Close() }, nil
	}
	v, err := build()
	if err != nil {
		return nil, nil, err
	}
	s.val = v
	return v, func() error { return v.Close() }, nil
}

func TestAcquireSharedState(t *testing.T) {
	// Nil states falls back to private state.
	got, release, err := AcquireSharedState(t.Context(), nil, "k", func() (*testCloser, error) {
		return &testCloser{}, nil
	})
	if err != nil || got == nil || got.closed {
		t.Fatalf("nil states: %v, %v", got, err)
	}
	if err := release(); err != nil || !got.closed {
		t.Fatal("private fallback did not close")
	}

	// Shared states with matching type.
	store := &stubSharedStates{}
	got, release, err = AcquireSharedState(t.Context(), store, "k", func() (*testCloser, error) {
		return &testCloser{}, nil
	})
	if err != nil || got == nil {
		t.Fatalf("shared: %v", err)
	}
	_ = release()

	// Type mismatch releases and errors.
	type otherCloser struct{ testCloser }
	mismatch := &stubSharedStates{val: &otherCloser{}}
	if _, _, err := AcquireSharedState(t.Context(), mismatch, "k", func() (*testCloser, error) {
		return &testCloser{}, nil
	}); err == nil || !mismatch.val.(*otherCloser).closed {
		t.Fatalf("mismatch did not release or error: %v", err)
	}
}

type policyCaptureTransport struct {
	gotPolicy string
}

func (p *policyCaptureTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}

func (p *policyCaptureTransport) RoundTripPolicy(_ *http.Request, policy string) (*http.Response, error) {
	p.gotPolicy = policy
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}

type plainTransport struct{}

func (plainTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}

func TestPolicyHelpersIDsRulesAndErrors(t *testing.T) {
	ctx := WithHTTPPolicy(t.Context(), "proxy")
	if HTTPPolicy(ctx) != "proxy" {
		t.Fatal("HTTPPolicy mismatch")
	}
	ctx = WithIDs(ctx, "conn-1", "req-2")
	if c, r := IDs(ctx); c != "conn-1" || r != "req-2" {
		t.Fatalf("IDs = %q, %q", c, r)
	}

	capRT := &policyCaptureTransport{}
	if _, err := PolicyRoundTripper(capRT, "proxy").RoundTrip(&http.Request{}); err != nil || capRT.gotPolicy != "proxy" {
		t.Fatalf("PolicyRoundTripper = %q, %v", capRT.gotPolicy, err)
	}
	if _, err := PolicyRoundTripper(plainTransport{}, "proxy").RoundTrip(&http.Request{}); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported, got %v", err)
	}

	if (&HTTPError{Status: 502}).Error() != "Bad Gateway" {
		t.Fatalf("HTTPError nil Err: %q", (&HTTPError{Status: 502}).Error())
	}
	ae := &ActionError{Status: 409, Message: "busy"}
	if ae.Error() != "busy" || ae.Unwrap() != nil {
		t.Fatal("ActionError mismatch")
	}

	rule := DomainRule("block", "suffix:example.com", "full:a.example.com")
	if rule.Outbound.Name != "block" || len(rule.AndFunctions) != 1 || len(rule.AndFunctions[0].Params) != 2 {
		t.Fatalf("DomainRule = %+v", rule)
	}
	if !(Plan{}).IsZero() || (Plan{RequiredOutbounds: []string{"proxy"}}).IsZero() {
		t.Fatal("Plan.IsZero mismatch")
	}
	if !ValidID("A_1-b") || ValidID("bad.id") || !ValidType("dns-cache") || ValidType("status") || ValidType("Bad") {
		t.Fatal("ValidID/ValidType mismatch")
	}
}
