// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/component/plugin"
)

func TestRegexReplacementSemantics(t *testing.T) {
	for _, test := range []struct{ pattern, value, replacement string }{
		{`(a)(b)`, "ab ab", `$2$1 $$ $& $` + "`" + ` $' $_ $+`},
		{`(?<word>猫)(?<10>狗)`, "猫狗猫狗", `${word}-${10}-$1`},
		{`(?=a)`, "aa", "x"},
		{`(a)`, "aa", "$12"},
	} {
		re, err := compilePattern(test.pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, count := range []int{1, -1} {
			want, err := re.Replace(test.value, test.replacement, -1, count)
			if err != nil {
				t.Fatal(err)
			}
			got, err := replacePattern(t.Context(), re, test.value, test.replacement, count)
			if err != nil || got != want {
				t.Fatalf("%q %q: got %q, want %q, err=%v", test.pattern, test.replacement, got, want, err)
			}
		}
	}
}

func TestRegexBudgetStopsReplacementLoop(t *testing.T) {
	re, err := compilePattern("a")
	if err != nil {
		t.Fatal(err)
	}
	_, err = replacePattern(t.Context(), re, strings.Repeat("a", regexOperationLimit+1), "b", -1)
	if !errors.Is(err, errRegexBudget) {
		t.Fatalf("unbounded replacement: %v", err)
	}
}

func TestRegexBudgetAcrossHTTPDirections(t *testing.T) {
	e := testProxyEngine(t, "[Header Rewrite]\nhttp-request . header-add X-Request yes\nhttp-response . header-add X-Response yes", "")
	e.slots = make(chan struct{}, 1)
	r := httptest.NewRequestWithContext(t.Context(), "GET", "https://example.test/", nil)
	controlledRequest, forward := newTestHostRequest(r, e.options.BodyMemory)
	t.Cleanup(func() { _ = controlledRequest.Body().Close() })
	if _, err := e.processRequest(&plugin.Exchange{Request: controlledRequest}); err != nil {
		t.Fatal(err)
	}
	r = forward(t)
	b := r.Context().Value(regexBudgetKey{}).(*regexBudget)
	if b.operations != 1 {
		t.Fatal("request did not consume shared budget", b.operations)
	}
	if len(e.slots) != 0 || r.Context().Value(executionSlotKey{}) != nil {
		t.Fatal("request retained its execution slot while waiting for upstream")
	}
	b.spent = regexWorkLimit
	response := &http.Response{Request: r, StatusCode: 200, Header: make(http.Header), Body: http.NoBody}
	controlledResponse := plugin.NewResponse(response, e.options.BodyMemory)
	t.Cleanup(func() { _ = controlledResponse.Close() })
	if err := testProcessResponse(e, controlledResponse, nil); !errors.Is(err, errRegexBudget) || response.Header.Get("X-Response") != "" {
		t.Fatalf("response reset request budget: %v %v", err, response.Header)
	}
	if len(e.slots) != 0 || r.Context().Value(executionSlotKey{}) != nil {
		t.Fatal("failed response did not release its execution slot")
	}
}

func TestRegexAdmissionPrecedesMatching(t *testing.T) {
	e := testProxyEngine(t, "[Header Rewrite]\nhttp-request . header-add X-Rewrite yes", "")
	e.slots = make(chan struct{}, 1)
	e.slots <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, "GET", "https://example.test/", nil)
	controlledRequest := plugin.NewRequest(r, e.options.BodyMemory)
	t.Cleanup(func() { _ = controlledRequest.Body().Close() })
	if _, err := e.processRequest(&plugin.Exchange{Request: controlledRequest}); !errors.Is(err, context.DeadlineExceeded) || r.Header.Get("X-Rewrite") != "" {
		t.Fatalf("rules ran before admission: %v %v", err, r.Header)
	}
}

func TestRegexAggregateCPUIsBounded(t *testing.T) {
	// Use an ECMAScript lookahead so the backtracking regexp2 fallback runs and
	// proves the aggregate CPU budget bounds pathological patterns.
	text := "[MITM]\nhostname = example.test\n[Header Rewrite]\n" + strings.Repeat("http-request (a+)+(?=b) header-add X-Rewrite yes\n", 100)
	e := testProxyEngine(t, text, "")
	url := "https://example.test/" + strings.Repeat("a", 60)
	r := httptest.NewRequestWithContext(t.Context(), "GET", url, nil)
	start := time.Now()
	request := plugin.NewRequest(r, e.options.BodyMemory)
	defer request.Body().Close()
	_, err := e.processRequest(&plugin.Exchange{Request: request})
	if !errors.Is(err, errRegexBudget) || time.Since(start) > 2*time.Second {
		t.Fatalf("unbounded HTTP rule work: %v (%v)", err, time.Since(start))
	}
	start = time.Now()
	result := e.ExplainHTTP(t.Context(), plugin.HTTPExplainRequest{Flow: api.DiagnosticFlow{Destination: api.DiagnosticTarget{Port: 443}, HTTP: &api.DiagnosticHTTP{URL: url}}})
	if result.Complete || time.Since(start) > 2*time.Second {
		t.Fatalf("unbounded diagnostic work: complete=%v (%v)", result.Complete, time.Since(start))
	}
	if result.Steps[len(result.Steps)-1].Reason != "regex_budget" {
		t.Fatalf("budget exhaustion reported as a rule miss: %+v", result.Steps)
	}
}

func TestRegexRE2FastPathAndFallback(t *testing.T) {
	re2Cases := []struct {
		pattern string
		match   string
		miss    string
	}{
		{`^https?://api\.example\.com/v1/`, "https://api.example.com/v1/items", "https://other.example.com/v1/items"},
		{`^https?:\/\/api\.example\.com\/v1\/(?:foo|bar)\/\d+$`, "https://api.example.com/v1/foo/42", "https://api.example.com/v1/baz/42"},
		{`a.b`, "a-b", "a\rb"},
		{`(a+)+b`, strings.Repeat("a", 60) + "b", strings.Repeat("a", 60)},
		{`[\[:alpha:]]`, "[a]", "z"},
	}
	for _, tc := range re2Cases {
		p, err := compileMatcher(tc.pattern)
		if err != nil {
			t.Fatalf("compileMatcher(%q): %v", tc.pattern, err)
		}
		if p.re == nil || p.re2 != nil {
			t.Fatalf("pattern %q did not use RE2-only fast path: %+v", tc.pattern, p)
		}
		if !matchCompiled(t.Context(), p, tc.match) || matchCompiled(t.Context(), p, tc.miss) {
			t.Fatalf("RE2 match mismatch for %q", tc.pattern)
		}
	}

	fallbackCases := []struct {
		pattern string
		match   string
		miss    string
	}{
		{`^https://api\.example\.com/(?!ads/)\w+$`, "https://api.example.com/feed", "https://api.example.com/ads/"},
		{`([a-z]+)-\1`, "foo-foo", "foo-bar"},
		{`(?<seg>v\d+)`, "v2", "vx"},
		{`foo\s+bar`, "foo bar", "foobar"},
		{`/v[0-9]{02}/`, "/v12/", "/v1{02}/"},
		{`^a{1,02}$`, "aa", "aaa"},
	}
	for _, tc := range fallbackCases {
		p, err := compileMatcher(tc.pattern)
		if err != nil {
			t.Fatalf("compileMatcher(%q): %v", tc.pattern, err)
		}
		if p.re != nil || p.re2 == nil {
			t.Fatalf("pattern %q should fall back to regexp2: %+v", tc.pattern, p)
		}
		if !matchCompiled(t.Context(), p, tc.match) || matchCompiled(t.Context(), p, tc.miss) {
			t.Fatalf("regexp2 fallback match mismatch for %q", tc.pattern)
		}
	}
}

func TestModuleRegexRuleLimit(t *testing.T) {
	_, err := Parse("[Header Rewrite]\n"+strings.Repeat("http-request . header-add X-Rewrite yes\n", maxModuleRegexRules+1), nil)
	if err == nil {
		t.Fatal("module accepted an unbounded number of regex rules")
	}
}

func TestRegexUnicodeWordBoundaryFallback(t *testing.T) {
	for _, pattern := range []string{`\bcat\b`, `\Bcat\B`} {
		compiled, err := compileMatcher(pattern)
		if err != nil {
			t.Fatalf("compileMatcher(%q): %v", pattern, err)
		}
		if compiled.re != nil || compiled.re2 == nil {
			t.Fatalf("pattern %q should fall back to regexp2 for Unicode word boundaries: %+v", pattern, compiled)
		}
	}

	re2, err := compilePattern(`\bcat\b`)
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compileMatcher(`\bcat\b`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{"https://example.test/?word=écaté", false},
		{"https://example.test/?word=cat", true},
	} {
		re2Match, err := re2.MatchString(tc.input)
		if err != nil {
			t.Fatal(err)
		}
		got := matchCompiled(t.Context(), compiled, tc.input)
		if re2Match != tc.want || got != re2Match {
			t.Fatalf("input %q: regexp2=%v compiled=%v want=%v", tc.input, re2Match, got, tc.want)
		}
	}

	// Verify a Header Rewrite rule using \bcat\b does not falsely rewrite ?word=écaté.
	e := testProxyEngine(t, "[Header Rewrite]\nhttp-request \\bcat\\b header-add X-Cat yes", "")
	for _, tc := range []struct {
		url  string
		want string
	}{
		{"https://example.com/?word=écaté", ""},
		{"https://example.com/?word=cat", "yes"},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.url, nil)
		req := plugin.NewRequest(r, e.options.BodyMemory)
		if _, err := e.processRequest(&plugin.Exchange{Request: req}); err != nil {
			_ = req.Body().Close()
			t.Fatalf("url=%q err=%v", tc.url, err)
		}
		got := req.Head.Header.Get("X-Cat")
		_ = req.Body().Close()
		if got != tc.want {
			t.Fatalf("url=%q X-Cat=%q, want %q", tc.url, got, tc.want)
		}
	}
}

func TestRegexBudgetChargesRE2FastPath(t *testing.T) {
	re2Fast, err := compileMatcher(`^https://example\.test/a+b$`)
	if err != nil {
		t.Fatal(err)
	}
	if re2Fast.re == nil || re2Fast.re2 != nil {
		t.Fatalf("expected RE2-only fast path, got %+v", re2Fast)
	}
	fallback, err := compileMatcher(`^https://example\.test/(?!blocked/)a+b$`)
	if err != nil {
		t.Fatal(err)
	}
	if fallback.re != nil || fallback.re2 == nil {
		t.Fatalf("expected regexp2 fallback, got %+v", fallback)
	}

	// 1. Time budget: pre-charge to 1ns below regexWorkLimit; a single RE2 fast-path
	// match must charge elapsed time and trip errRegexBudget immediately.
	t.Run("time_budget", func(t *testing.T) {
		ctx, b := withRegexBudgetHandle(t.Context())
		b.spent = regexWorkLimit - time.Nanosecond
		input := "https://example.test/" + strings.Repeat("a", 4096) + "b"
		if matched := b.matchString(ctx, re2Fast, input); matched {
			t.Fatal("RE2 fast-path match succeeded after exhausting time budget")
		}
		if !errors.Is(b.currentErr(), errRegexBudget) || b.spent < regexWorkLimit {
			t.Fatalf("RE2 fast-path did not trip time budget: err=%v spent=%v", b.currentErr(), b.spent)
		}
	})

	// 2. Operation cap: pre-charge to regexOperationLimit-1 (4095) ops; the 4096th
	// RE2 match succeeds and the next match (RE2 or regexp2) trips immediately.
	t.Run("operation_cap_shared", func(t *testing.T) {
		ctx, b := withRegexBudgetHandle(t.Context())
		b.operations = regexOperationLimit - 1
		if !b.matchString(ctx, re2Fast, "https://example.test/ab") || b.currentErr() != nil {
			t.Fatalf("4096th RE2 op failed unexpectedly: ops=%d err=%v", b.operations, b.currentErr())
		}
		if b.operations != regexOperationLimit {
			t.Fatalf("operations=%d, want %d", b.operations, regexOperationLimit)
		}
		if b.matchString(ctx, re2Fast, "https://example.test/ab") || !errors.Is(b.currentErr(), errRegexBudget) {
			t.Fatalf("4097th RE2 op did not trip op budget: ops=%d err=%v", b.operations, b.currentErr())
		}

		// Also verify RE2 op charges count against subsequent regexp2 fallback ops.
		ctx2, b2 := withRegexBudgetHandle(t.Context())
		b2.operations = regexOperationLimit - 1
		if !b2.matchString(ctx2, re2Fast, "https://example.test/ab") {
			t.Fatal("expected RE2 match on op 4096")
		}
		if b2.matchString(ctx2, fallback, "https://example.test/ab") || !errors.Is(b2.currentErr(), errRegexBudget) {
			t.Fatalf("regexp2 fallback did not share RE2 op cap: ops=%d err=%v", b2.operations, b2.currentErr())
		}
	})

	// 3. Cross-direction sharing: request RE2 rule + nearly exhausted budget trips
	// response RE2 rule cleanly.
	t.Run("request_and_response_shared", func(t *testing.T) {
		e := testProxyEngine(t, "[Header Rewrite]\nhttp-request ^https://example\\.test/ header-add X-Req yes\nhttp-response ^https://example\\.test/ header-add X-Resp yes", "")
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.test/item", nil)
		controlledRequest, forward := newTestHostRequest(r, e.options.BodyMemory)
		t.Cleanup(func() { _ = controlledRequest.Body().Close() })
		if _, err := e.processRequest(&plugin.Exchange{Request: controlledRequest}); err != nil {
			t.Fatal(err)
		}
		r = forward(t)
		b := r.Context().Value(regexBudgetKey{}).(*regexBudget)
		if b.operations != 1 || b.spent <= 0 {
			t.Fatalf("request RE2 rule did not charge budget: ops=%d spent=%v", b.operations, b.spent)
		}
		b.operations = regexOperationLimit
		response := &http.Response{Request: r, StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
		controlledResponse := plugin.NewResponse(response, e.options.BodyMemory)
		t.Cleanup(func() { _ = controlledResponse.Close() })
		if err := testProcessResponse(e, controlledResponse, nil); !errors.Is(err, errRegexBudget) || response.Header.Get("X-Resp") != "" {
			t.Fatalf("response RE2 rule bypassed shared budget: err=%v header=%v", err, response.Header)
		}
	})
}
