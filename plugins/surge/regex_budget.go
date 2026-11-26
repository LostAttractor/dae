// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"errors"
	"iter"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dlclark/regexp2"
)

const (
	regexTimeout        = 50 * time.Millisecond
	regexWorkLimit      = 250 * time.Millisecond
	regexOperationLimit = 4096
)

var errRegexBudget = errors.New("Surge regular expression budget exhausted")

// compiledPattern accelerates RE2-compatible Surge patterns with Go's linear-time
// stdlib regexp while falling back to regexp2 for ECMAScript-only features
// (lookarounds, backreferences, Unicode/JS-specific escapes) and replacements.
type compiledPattern struct {
	re  *regexp.Regexp
	re2 *regexp2.Regexp
}

func (p compiledPattern) valid() bool {
	return p.re != nil || p.re2 != nil
}

// urlMatchInput caches the rune conversion of a URL across multiple regexp2
// fallback checks within a single HTTP phase.
type urlMatchInput struct {
	raw   string
	runes []rune
}

func (u *urlMatchInput) getRunes() []rune {
	if u.runes == nil && u.raw != "" {
		u.runes = []rune(u.raw)
	}
	return u.runes
}

type regexBudgetKey struct{}
type regexBudget struct {
	mu         sync.Mutex
	spent      time.Duration
	operations int
	err        error
}

func withRegexBudget(ctx context.Context) context.Context {
	ctx, _ = withRegexBudgetHandle(ctx)
	return ctx
}

func withRegexBudgetHandle(ctx context.Context) (context.Context, *regexBudget) {
	if b, ok := ctx.Value(regexBudgetKey{}).(*regexBudget); ok {
		return ctx, b
	}
	b := new(regexBudget)
	return context.WithValue(ctx, regexBudgetKey{}, b), b
}

func regexBudgetFor(ctx context.Context) *regexBudget {
	if b, ok := ctx.Value(regexBudgetKey{}).(*regexBudget); ok {
		return b
	}
	return new(regexBudget)
}

func regexBudgetError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if b, ok := ctx.Value(regexBudgetKey{}).(*regexBudget); ok {
		return b.currentErr()
	}
	return nil
}

func (b *regexBudget) currentErr() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	err := b.err
	b.mu.Unlock()
	return err
}

// Charge only time inside the regex engine, across both HTTP directions. The
// per-pattern timeout also bounds the final operation's possible overrun.
func (b *regexBudget) run[T any](ctx context.Context, run func() (T, error)) (value T, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return value, err
	}
	if b.err != nil {
		return value, b.err
	}
	if b.operations >= regexOperationLimit || b.spent >= regexWorkLimit {
		b.err = errRegexBudget
		return value, b.err
	}
	b.operations++
	started := time.Now()
	value, err = run()
	b.spent += time.Since(started)
	if err != nil {
		// A timed-out condition is unknown, not a definite miss. Stop the pass
		// so later rules cannot turn an expensive reject into an implicit allow.
		b.err = errors.Join(errRegexBudget, err)
	} else if b.spent >= regexWorkLimit {
		b.err = errRegexBudget
	}
	return value, b.err
}

func (b *regexBudget) matchInput(ctx context.Context, pattern compiledPattern, input *urlMatchInput) bool {
	if !pattern.valid() {
		return false
	}
	if b == nil {
		b = regexBudgetFor(ctx)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	if b.err != nil {
		return false
	}
	if b.operations >= regexOperationLimit || b.spent >= regexWorkLimit {
		b.err = errRegexBudget
		return false
	}
	b.operations++
	started := time.Now()
	if pattern.re != nil {
		matched := pattern.re.MatchString(input.raw)
		b.spent += time.Since(started)
		if b.spent >= regexWorkLimit {
			b.err = errRegexBudget
			return false
		}
		return matched
	}
	var (
		match *regexp2.Match
		err   error
	)
	if input.raw == "" {
		match, err = pattern.re2.FindRunesMatch(nil)
	} else {
		match, err = pattern.re2.FindRunesMatch(input.getRunes())
	}
	b.spent += time.Since(started)
	if err != nil {
		b.err = errors.Join(errRegexBudget, err)
		return false
	}
	if b.spent >= regexWorkLimit {
		b.err = errRegexBudget
		return false
	}
	return match != nil
}

func (b *regexBudget) matchString(ctx context.Context, pattern compiledPattern, value string) bool {
	if !pattern.valid() {
		return false
	}
	input := urlMatchInput{raw: value}
	return b.matchInput(ctx, pattern, &input)
}

// All replacement loops use this iterator, so every FindNextMatch consumes
// the same request budget rather than renewing the per-pattern timeout alone.
func (b *regexBudget) matches(ctx context.Context, pattern *regexp2.Regexp, text []rune, count int) iter.Seq2[*regexp2.Match, error] {
	return func(yield func(*regexp2.Match, error) bool) {
		match, err := b.run(ctx, func() (*regexp2.Match, error) { return pattern.FindRunesMatch(text) })
		for {
			if err != nil {
				yield(nil, err)
				return
			}
			if match == nil || !yield(match, nil) {
				return
			}
			count--
			if count == 0 {
				return
			}
			match, err = b.run(ctx, func() (*regexp2.Match, error) { return pattern.FindNextMatch(match) })
		}
	}
}

func compilePattern(pattern string) (*regexp2.Regexp, error) {
	re, err := regexp2.Compile(pattern, regexp2.ECMAScript)
	if err != nil {
		return nil, err
	}
	re.MatchTimeout = regexTimeout
	return re, nil
}

// compileMatcher compiles a match-only pattern, retaining only stdlib *regexp.Regexp
// when the ECMAScript pattern is provably RE2-equivalent.
func compileMatcher(pattern string) (compiledPattern, error) {
	re2, err := compilePattern(pattern)
	if err != nil {
		return compiledPattern{}, err
	}
	if re2Src, ok := ecmascriptToRE2(pattern); ok {
		if re, err := regexp.Compile(re2Src); err == nil {
			return compiledPattern{re: re}, nil
		}
	}
	return compiledPattern{re2: re2}, nil
}

// compileRewriteMatcher compiles a pattern used for both matching (RE2 fast path
// when equivalent) and ECMAScript capture replacement (regexp2).
func compileRewriteMatcher(pattern string) (compiledPattern, error) {
	re2, err := compilePattern(pattern)
	if err != nil {
		return compiledPattern{}, err
	}
	var re *regexp.Regexp
	if re2Src, ok := ecmascriptToRE2(pattern); ok {
		re, _ = regexp.Compile(re2Src)
	}
	return compiledPattern{re: re, re2: re2}, nil
}

// ecmascriptToRE2 translates the safe, RE2-equivalent subset of ECMAScript
// regular expressions (handling identity escapes like \/ that Surge modules use).
// Any ECMAScript-specific construct returns ok=false so the caller falls back to regexp2.
func ecmascriptToRE2(pattern string) (string, bool) {
	var b strings.Builder
	b.Grow(len(pattern))
	inClass := false
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '\\' {
			if i+1 >= len(pattern) {
				return "", false
			}
			next := pattern[i+1]
			i++
			switch next {
			case 'd', 'D', 'w', 'W', 't', 'n', 'r':
				b.WriteByte('\\')
				b.WriteByte(next)
			case '\\', '.', '+', '*', '?', '^', '$', '(', ')', '[', ']', '{', '}', '|', '-':
				if inClass && next != '\\' && next != '[' && next != ']' && next != '-' && next != '^' {
					b.WriteByte(next)
				} else {
					b.WriteByte('\\')
					b.WriteByte(next)
				}
			default:
				if next < 0x20 || next >= 0x7f || (next >= '0' && next <= '9') || (next >= 'A' && next <= 'Z') || (next >= 'a' && next <= 'z') {
					return "", false
				}
				// ECMAScript identity escape for ASCII punctuation (e.g. \/, \:, \_).
				b.WriteByte(next)
			}
			continue
		}
		if inClass {
			switch ch {
			case ']':
				inClass = false
				b.WriteByte(ch)
			case '[':
				// Avoid RE2 interpreting POSIX classes like [:alpha:] differently from ECMAScript.
				return "", false
			default:
				b.WriteByte(ch)
			}
			continue
		}
		// regexp2 accepts padded repeat counts such as {02} and {1,02}.
		// Go treats them as literal text.
		if (ch == '{' || ch == ',') && i+2 < len(pattern) && pattern[i+1] == '0' && pattern[i+2] >= '0' && pattern[i+2] <= '9' {
			return "", false
		}
		switch ch {
		case '.':
			b.WriteString(`[^\r\n]`)
		case '[':
			// Reject empty or leading-']' classes whose JS semantics differ from RE2.
			if i+1 >= len(pattern) || pattern[i+1] == ']' || (pattern[i+1] == '^' && (i+2 >= len(pattern) || pattern[i+2] == ']')) {
				return "", false
			}
			inClass = true
			b.WriteByte(ch)
		case '(':
			if i+1 < len(pattern) && pattern[i+1] == '?' {
				if i+2 >= len(pattern) || pattern[i+2] != ':' {
					return "", false
				}
			}
			b.WriteByte(ch)
		default:
			b.WriteByte(ch)
		}
	}
	if inClass {
		return "", false
	}
	return b.String(), true
}

func matchCompiled(ctx context.Context, pattern compiledPattern, value string) bool {
	if !pattern.valid() {
		return false
	}
	return regexBudgetFor(ctx).matchString(ctx, pattern, value)
}

func matchPattern(ctx context.Context, pattern *regexp2.Regexp, value string) bool {
	if pattern == nil {
		return false
	}
	matched, err := regexBudgetFor(ctx).run(ctx, func() (bool, error) { return pattern.MatchString(value) })
	return err == nil && matched
}
