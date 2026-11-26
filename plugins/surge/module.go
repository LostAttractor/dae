// SPDX-License-Identifier: AGPL-3.0-only

// Package surge implements Surge HTTP processing, background scripts and selected routing features.
package surge

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/dlclark/regexp2/syntax"
	"github.com/robfig/cron/v3"
)

const (
	DefaultScriptTimeout       = 5 * time.Second
	DefaultScriptMaxSize int64 = 1 << 20
)

// Module is an ordered collection of scripts and rewrite rules. Warnings
// report unexpected or behavior-changing limitations; Ignored lists documented
// unsupported options for trace logging.
type Module struct {
	scope            *plugin.Scope
	contentKey       string
	requirementKey   string
	disabled         bool
	Name             string
	Hostnames        []string
	Scripts          []Script // HTTP and DNS scripts invoked by intercepted traffic.
	TaskScripts      []Script // Cron and generic scripts owned by the background worker.
	URLRewrites      []URLRewrite
	HeaderRewrites   []HeaderRewrite
	MapLocals        []MapLocal
	BodyRewrites     []BodyRewrite
	Rules            []ModuleRule
	Hosts            plugin.DestinationRewrites
	DNSHosts         []HostEntry
	UseHostsForProxy bool
	Warnings         []string
	Ignored          []string
	source           string
	cacheState       string
}

type Script struct {
	Name, Type, Pattern, Path, Source, Argument string
	ArgumentSet                                 bool
	IsolateLAN, IsolateLANSet                   bool // Set only by dae module descriptors, not sgmodule parameters.
	FullHeaderMode                              bool
	CronExp                                     string
	RequiresBody, BinaryBodyMode                bool
	MaxSize                                     int64
	Timeout                                     time.Duration // Zero inherits the engine's default.
	UpdateInterval                              time.Duration
	Debug                                       bool
	pattern                                     compiledPattern
	schedule                                    cron.Schedule
}

func (s Script) Match(ctx context.Context, rawURL string) bool {
	return matchCompiled(ctx, s.pattern, rawURL)
}

type URLRewrite struct {
	Pattern, Replacement, Type string
	pattern                    compiledPattern
	replacer                   *syntax.ReplacerData
}

func (r URLRewrite) Match(ctx context.Context, rawURL string) bool {
	return matchCompiled(ctx, r.pattern, rawURL)
}

// Rewrite substitutes the first match, preserving the unmatched URL suffix.
func (r URLRewrite) Rewrite(ctx context.Context, rawURL string) (string, error) {
	return r.rewriteWith(ctx, regexBudgetFor(ctx), rawURL)
}

func (r URLRewrite) rewriteWith(ctx context.Context, budget *regexBudget, rawURL string) (string, error) {
	if r.pattern.re2 == nil {
		return rawURL, fmt.Errorf("URL rewrite is not compiled")
	}
	return replacePatternCompiled(ctx, budget, r.pattern.re2, r.replacer, rawURL, r.Replacement, 1)
}

type HeaderRewrite struct {
	Type, Pattern, Action, Field, Value, Replacement string
	pattern, valuePattern                            compiledPattern
	replacer                                         *syntax.ReplacerData
}

func (r HeaderRewrite) Match(ctx context.Context, rawURL string) bool {
	return matchCompiled(ctx, r.pattern, rawURL)
}

// Apply modifies a header after the caller has matched the direction and URL.
// header-replace, like Surge, only changes an already present header field.
func (r HeaderRewrite) Apply(ctx context.Context, header http.Header) error {
	return r.applyWith(ctx, regexBudgetFor(ctx), header)
}

func (r HeaderRewrite) applyWith(ctx context.Context, budget *regexBudget, header http.Header) error {
	field := http.CanonicalHeaderKey(r.Field)
	switch r.Action {
	case "header-add":
		header.Add(field, r.Value)
	case "header-del":
		header.Del(field)
	case "header-replace":
		if _, exists := header[field]; exists {
			header.Set(field, r.Value)
		}
	case "header-replace-regex":
		if r.valuePattern.re2 == nil {
			return fmt.Errorf("header rewrite is not compiled")
		}
		values := slices.Clone(header[field])
		for i, value := range values {
			replaced, err := replacePatternCompiled(ctx, budget, r.valuePattern.re2, r.replacer, value, r.Replacement, -1)
			if err != nil {
				return err
			}
			if strings.ContainsAny(replaced, "\r\n\x00") {
				return fmt.Errorf("header replacement contains a control character")
			}
			values[i] = replaced
		}
		if len(values) != 0 {
			header[field] = values
		}
	default:
		return fmt.Errorf("unsupported header action %q", r.Action)
	}
	return nil
}

// matchConnection applies this module's allowlist without borrowing another
// module's hosts or exclusions. Plain HTTP uses the same host scope as TLS.
func (m *Module) matchConnection(host string, port uint16) bool {
	if m.scope != nil {
		return m.scope.Match(host, port)
	}
	// Standalone parsed modules can be inspected before engine preparation.
	scope, err := moduleScope(m.Hostnames)
	return err == nil && scope.Match(host, port)
}

// MatchHostname accepts a sniffed hostname or an explicit host:port pair.
func (m *Module) MatchHostname(host string) bool {
	if name, port, err := net.SplitHostPort(host); err == nil {
		n, err := strconv.ParseUint(port, 10, 16)
		return err == nil && m.matchConnection(name, uint16(n))
	}
	return m.matchConnection(host, 80)
}
