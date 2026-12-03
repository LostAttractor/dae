// SPDX-License-Identifier: AGPL-3.0-only

package apiserver

import (
	"compress/gzip"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"

	"github.com/daeuniverse/dae/internal/httpencoding"
)

var gzipWriterPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return w
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz            *gzip.Writer
	headerWritten bool
}

func wrapGzipResponse(w http.ResponseWriter, r *http.Request) (http.ResponseWriter, func()) {
	if !acceptsGzip(r) {
		return w, func() {}
	}
	gw := &gzipResponseWriter{ResponseWriter: w}
	return gw, gw.Close
}

func (g *gzipResponseWriter) WriteHeader(status int) {
	if g.headerWritten {
		return
	}
	g.headerWritten = true
	if status != http.StatusNoContent && status != http.StatusNotModified && (status < 100 || status >= 200) &&
		g.Header().Get("Content-Encoding") == "" && isCompressibleContentType(g.Header().Get("Content-Type")) {
		addVaryAcceptEncoding(g.Header())
		g.Header().Del("Content-Length")
		g.Header().Set("Content-Encoding", "gzip")
		gz := gzipWriterPool.Get().(*gzip.Writer)
		gz.Reset(g.ResponseWriter)
		g.gz = gz
	}
	g.ResponseWriter.WriteHeader(status)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.headerWritten {
		if g.Header().Get("Content-Type") == "" {
			g.Header().Set("Content-Type", http.DetectContentType(p))
		}
		g.WriteHeader(http.StatusOK)
	}
	if g.gz != nil {
		return g.gz.Write(p)
	}
	return g.ResponseWriter.Write(p)
}

func (g *gzipResponseWriter) FlushError() error {
	if g.gz != nil {
		if err := g.gz.Flush(); err != nil {
			return err
		}
	}
	return http.NewResponseController(g.ResponseWriter).Flush()
}

func (g *gzipResponseWriter) Flush() {
	_ = g.FlushError()
}

func (g *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return g.ResponseWriter
}

func (g *gzipResponseWriter) Close() {
	if g.gz == nil {
		return
	}
	_ = g.gz.Close()
	g.gz.Reset(io.Discard)
	gzipWriterPool.Put(g.gz)
	g.gz = nil
}

func acceptsGzip(r *http.Request) bool {
	if r == nil || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return false
	}
	if r.Header.Get("Range") != "" || strings.HasPrefix(r.URL.Path, "/api/moon/keylog") {
		return false
	}
	gzQ, idQ := httpencoding.Qualities(r.Header)
	return gzQ > 0 && gzQ >= idQ
}

func isCompressibleContentType(contentType string) bool {
	if contentType == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	}
	switch strings.ToLower(mt) {
	case "application/json",
		"text/event-stream",
		"text/plain",
		"text/html",
		"text/css",
		"text/csv",
		"application/javascript",
		"text/javascript",
		"image/svg+xml",
		"application/x-ndjson",
		"application/jsonl":
		return true
	default:
		return false
	}
}

func addVaryAcceptEncoding(h http.Header) {
	for _, existing := range h.Values("Vary") {
		for token := range strings.SplitSeq(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "Accept-Encoding") {
				return
			}
		}
	}
	h.Add("Vary", "Accept-Encoding")
}
