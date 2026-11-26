package surge

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/membuffer"
	log "github.com/sirupsen/logrus"
)

// Message is the request or response exposed to a Surge script. Empty bodies
// omit the body property; nil also represents requires-body being disabled.
type Message struct {
	URL, Method, ID string
	Headers         http.Header
	Trailers        http.Header
	Body            []byte
	Status          int
}

type runtimeHeaderField struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

func messageHeaders(header http.Header) map[string]string {
	result := make(map[string]string, len(header))
	for key, values := range header {
		separator := ", "
		if strings.EqualFold(key, "Cookie") {
			separator = "; "
		}
		result[key] = strings.Join(values, separator)
	}
	return result
}

// net/http preserves duplicate values, but not wire order across field names.
func runtimeHeaders(header http.Header, full bool) any {
	if !full {
		return messageHeaders(header)
	}
	fields := make([]runtimeHeaderField, 0, len(header))
	for _, name := range slices.Sorted(maps.Keys(header)) {
		for _, value := range header[name] {
			fields = append(fields, runtimeHeaderField{name, value})
		}
	}
	return fields
}

// runtimeTrailers encodes only populated trailer fields directly without
// allocating an intermediate http.Header map. Returns nil if none are populated.
func runtimeTrailers(trailers http.Header, full bool) any {
	if len(trailers) == 0 {
		return nil
	}
	if !full {
		var result map[string]string
		for key, values := range trailers {
			if len(values) == 0 {
				continue
			}
			if result == nil {
				result = make(map[string]string, len(trailers))
			}
			separator := ", "
			if strings.EqualFold(key, "Cookie") {
				separator = "; "
			}
			result[key] = strings.Join(values, separator)
		}
		if len(result) == 0 {
			return nil
		}
		return result
	}
	var fields []runtimeHeaderField
	for _, name := range slices.Sorted(maps.Keys(trailers)) {
		values := trailers[name]
		if len(values) == 0 {
			continue
		}
		for _, value := range values {
			fields = append(fields, runtimeHeaderField{name, value})
		}
	}
	if len(fields) == 0 {
		return nil
	}
	return fields
}

type Invocation struct {
	// Scope comes from the host source and isolation policy, never scripts or HTTP headers.
	Scope                            ScriptScope
	Domain                           string
	CronExp                          string
	Trigger                          string
	Request, Response                *Message
	ScriptName, ScriptType, Argument string
	ScriptPath                       string
	ArgumentSet                      bool
	ModuleName                       string
	BinaryBodyMode                   bool
	FullHeaderMode                   bool
	Timeout                          time.Duration
	HTTPClient                       *http.Client
	BodyMemory                       *membuffer.Budget
	BodyLimit                        int64
}

// Result distinguishes an omitted body from replacing the body with empty data.
type Result struct {
	DNS             DNSResult
	URL             *string
	Headers         http.Header
	Trailers        http.Header
	Body            *membuffer.View
	Status          int
	Response        *Result
	Abort           bool
	Output          string
	OutputTruncated bool
}

type DNSResult struct {
	Address   string   `json:"address,case:ignore"`
	Addresses []string `json:"addresses,case:ignore"`
	Server    string   `json:"server,case:ignore"`
	Servers   []string `json:"servers,case:ignore"`
	TTL       *uint32  `json:"ttl,case:ignore"`
}

type RuntimeOptions struct {
	NodePath      string
	NodeWorkers   int
	MemoryLimit   int64
	Timeout       time.Duration
	StorePath     string
	AllowInsecure bool
	GeoIP         plugin.GeoIPService
	Logger        *log.Entry
}

// The engine transfers body ownership to the exchange before releasing results.
func (r *Result) Close() {
	if r != nil {
		r.Body.Close()
		r.Response.Close()
	}
}
