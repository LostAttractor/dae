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

type insecureCaptureTransport struct {
	gotInsecure bool
}

func (t *insecureCaptureTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}

func (t *insecureCaptureTransport) RoundTripInsecure(r *http.Request) (*http.Response, error) {
	t.gotInsecure = HTTPInsecure(r.Context()) || true
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}

type policyAndInsecureTransport struct {
	gotPolicy   string
	gotInsecure bool
	method      string
}

func (t *policyAndInsecureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.method = "RoundTrip"
	t.gotPolicy = HTTPPolicy(r.Context())
	t.gotInsecure = HTTPInsecure(r.Context())
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}

func (t *policyAndInsecureTransport) RoundTripPolicy(r *http.Request, policy string) (*http.Response, error) {
	t.method = "RoundTripPolicy"
	t.gotPolicy = policy
	t.gotInsecure = HTTPInsecure(r.Context())
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}

func (t *policyAndInsecureTransport) RoundTripInsecure(r *http.Request) (*http.Response, error) {
	t.method = "RoundTripInsecure"
	t.gotPolicy = HTTPPolicy(r.Context())
	t.gotInsecure = true
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}

func TestInsecureRoundTripperAndPolicyComposition(t *testing.T) {
	if HTTPInsecure(t.Context()) {
		t.Fatal("default context should not be insecure")
	}
	ctx := WithHTTPInsecure(t.Context(), true)
	if !HTTPInsecure(ctx) {
		t.Fatal("WithHTTPInsecure(true) not observed")
	}
	if HTTPInsecure(WithHTTPInsecure(ctx, false)) {
		t.Fatal("WithHTTPInsecure(false) did not clear flag")
	}

	if _, err := InsecureRoundTripper(nil); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("nil base: got %v, want ErrUnsupported", err)
	}
	if _, err := InsecureRoundTripper(plainTransport{}); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("plain base: got %v, want ErrUnsupported", err)
	}
	if _, err := InsecureRoundTripper(PolicyRoundTripper(&policyCaptureTransport{}, "proxy")); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("policy-only base: got %v, want ErrUnsupported", err)
	}

	// Standalone InsecureRoundTripper.
	onlyInsecure := &insecureCaptureTransport{}
	irt, err := InsecureRoundTripper(onlyInsecure)
	if err != nil {
		t.Fatalf("InsecureRoundTripper(onlyInsecure): %v", err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "https://example.test/", nil)
	if _, err := irt.RoundTrip(req); err != nil || !onlyInsecure.gotInsecure {
		t.Fatalf("standalone insecure failed: got=%v err=%v", onlyInsecure.gotInsecure, err)
	}
	if _, err := PolicyRoundTripper(irt, "proxy").RoundTrip(req); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("policy over insecure-only base: got %v, want ErrUnsupported", err)
	}

	// Composition order 1: InsecureRoundTripper(PolicyRoundTripper(base, policy)).
	both1 := &policyAndInsecureTransport{}
	composed1, err := InsecureRoundTripper(PolicyRoundTripper(both1, "proxy"))
	if err != nil {
		t.Fatalf("Insecure(Policy(base)): %v", err)
	}
	if _, err := composed1.RoundTrip(req); err != nil {
		t.Fatalf("Insecure(Policy(base)).RoundTrip: %v", err)
	}
	if both1.gotPolicy != "proxy" || !both1.gotInsecure {
		t.Fatalf("Insecure(Policy(base)) = policy:%q insecure:%v method:%s", both1.gotPolicy, both1.gotInsecure, both1.method)
	}

	// Composition order 2: PolicyRoundTripper(InsecureRoundTripper(base), policy).
	both2 := &policyAndInsecureTransport{}
	irt2, err := InsecureRoundTripper(both2)
	if err != nil {
		t.Fatalf("InsecureRoundTripper(both2): %v", err)
	}
	composed2 := PolicyRoundTripper(irt2, "proxy")
	if _, err := composed2.RoundTrip(req); err != nil {
		t.Fatalf("Policy(Insecure(base)).RoundTrip: %v", err)
	}
	if both2.gotPolicy != "proxy" || !both2.gotInsecure {
		t.Fatalf("Policy(Insecure(base)) = policy:%q insecure:%v method:%s", both2.gotPolicy, both2.gotInsecure, both2.method)
	}

	// PolicyRoundTripper without InsecureRoundTripper must clear a stray
	// WithHTTPInsecure(ctx, true) so context alone cannot opt into insecure TLS.
	both3 := &policyAndInsecureTransport{}
	strayReq, _ := http.NewRequestWithContext(WithHTTPInsecure(t.Context(), true), "GET", "https://example.test/", nil)
	if _, err := PolicyRoundTripper(both3, "proxy").RoundTrip(strayReq); err != nil {
		t.Fatalf("Policy(base) with stray insecure ctx: %v", err)
	}
	if both3.gotPolicy != "proxy" || both3.gotInsecure {
		t.Fatalf("Policy(base) leaked stray insecure flag: policy=%q insecure=%v", both3.gotPolicy, both3.gotInsecure)
	}
}

type closeCountingBody struct {
	closes int
}

func (b *closeCountingBody) Read([]byte) (int, error) { return 0, io.EOF }
func (b *closeCountingBody) Close() error             { b.closes++; return nil }

func TestTransportWrapperRequestBodyClosureContract(t *testing.T) {
	newPost := func() (*http.Request, *closeCountingBody) {
		body := &closeCountingBody{}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://example.test/upload", body)
		if err != nil {
			t.Fatal(err)
		}
		return req, body
	}

	// Rejection paths must close req.Body exactly once.
	req, body := newPost()
	if _, err := PolicyRoundTripper(plainTransport{}, "proxy").RoundTrip(req); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("plain policy reject = %v, want ErrUnsupported", err)
	}
	if body.closes != 1 {
		t.Fatalf("plain policy reject closes = %d, want 1", body.closes)
	}

	irt, err := InsecureRoundTripper(&insecureCaptureTransport{})
	if err != nil {
		t.Fatalf("InsecureRoundTripper: %v", err)
	}
	req, body = newPost()
	if _, err := PolicyRoundTripper(irt, "proxy").RoundTrip(req); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("policy over insecure-only reject = %v, want ErrUnsupported", err)
	}
	if body.closes != 1 {
		t.Fatalf("policy over insecure-only reject closes = %d, want 1", body.closes)
	}

	req, body = newPost()
	if _, err := (optionsRoundTripper{base: &policyCaptureTransport{}, policy: "proxy", insecure: true}).RoundTripInsecure(req); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("options RoundTripInsecure policy-only reject = %v, want ErrUnsupported", err)
	}
	if body.closes != 1 {
		t.Fatalf("options RoundTripInsecure reject closes = %d, want 1", body.closes)
	}

	req, body = newPost()
	if _, err := (optionsRoundTripper{base: plainTransport{}, insecure: true}).RoundTripInsecure(req); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("options RoundTripInsecure plain reject = %v, want ErrUnsupported", err)
	}
	if body.closes != 1 {
		t.Fatalf("options RoundTripInsecure plain reject closes = %d, want 1", body.closes)
	}

	// Successful delegation must NOT pre-close req.Body (the underlying transport owns closing).
	req, body = newPost()
	if _, err := PolicyRoundTripper(&policyCaptureTransport{}, "proxy").RoundTrip(req); err != nil {
		t.Fatalf("PolicyRoundTripper delegate: %v", err)
	}
	if body.closes != 0 {
		t.Fatalf("PolicyRoundTripper pre-closed body: closes = %d, want 0", body.closes)
	}

	req, body = newPost()
	if _, err := irt.RoundTrip(req); err != nil {
		t.Fatalf("InsecureRoundTripper delegate: %v", err)
	}
	if body.closes != 0 {
		t.Fatalf("InsecureRoundTripper pre-closed body: closes = %d, want 0", body.closes)
	}

	both := &policyAndInsecureTransport{}
	composed, err := InsecureRoundTripper(PolicyRoundTripper(both, "proxy"))
	if err != nil {
		t.Fatalf("composed: %v", err)
	}
	req, body = newPost()
	if _, err := composed.RoundTrip(req); err != nil {
		t.Fatalf("composed delegate: %v", err)
	}
	if body.closes != 0 {
		t.Fatalf("composed pre-closed body: closes = %d, want 0", body.closes)
	}
}
