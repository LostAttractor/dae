// SPDX-License-Identifier: AGPL-3.0-only

package apiserver

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/component/ca"
	"github.com/daeuniverse/dae/internal/webui"
)

func setupHTTP2TestServer(t *testing.T, opts Options, webDir string) (*tls.Config, string) {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	if err := ca.Generate(certPath, keyPath, "test h2 CA", time.Hour); err != nil {
		t.Fatal(err)
	}
	authority, err := ca.Load(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ca.ReadCertificate(certPath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)

	srv, err := Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)

	if opts.Certificates == nil {
		opts.Certificates = &Certificates{Identity: authority.Identity(), Handler: authority.Handler()}
	}
	apiHandler := NewHandler(opts)
	var handler http.Handler = apiHandler
	if webDir != "" {
		handler = apiHandler.WithWeb(webui.Handler(webDir))
	}
	srv.Configure(handler, authority, t.TempDir())
	return &tls.Config{RootCAs: roots}, srv.Addr().String()
}

func TestServerHTTP2ALPNAndGzipSSEStreaming(t *testing.T) {
	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "dae-web.json"), []byte(`{"api_origin":""}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<!doctype html><html><body>dae panel</body></html>"), 0644); err != nil {
		t.Fatal(err)
	}

	events := make(chan api.ObserveStreamEvent, 4)
	subscribed := make(chan struct{}, 1)
	store := &stubObserveStore{
		subscribeFn: func(ctx context.Context, _ api.ObserveStreamRequest, _ string) (<-chan api.ObserveStreamEvent, error) {
			select {
			case subscribed <- struct{}{}:
			default:
			}
			return events, nil
		},
	}

	statusSnapshot := &api.StatusSnapshot{
		Schema:  api.StatusSchemaVersion,
		Version: "test-h2",
	}
	opts := Options{
		AdminKey:      "admin-secret",
		MoonEnabled:   true,
		Observe:       store,
		ResolveClient: verifiedTestLAN,
		Status:        func() *api.StatusSnapshot { return statusSnapshot },
	}
	tlsCfg, addr := setupHTTP2TestServer(t, opts, webDir)

	h2Transport := &http.Transport{
		TLSClientConfig:    tlsCfg,
		ForceAttemptHTTP2:  true,
		DisableCompression: true,
	}
	defer h2Transport.CloseIdleConnections()
	client := &http.Client{Transport: h2Transport, Timeout: 5 * time.Second}

	// 1. HTML shell over HTTPS negotiates HTTP/2 and uses Cache-Control: no-cache (BFCache-friendly).
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		t.Fatalf("GET / got status=%d proto=%s, want 200 HTTP/2", resp.StatusCode, resp.Proto)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("GET / Cache-Control = %q, want no-cache", cc)
	}

	// 2. JSON API (/api/status) negotiates HTTP/2 and returns gzip-compressed response.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/api/status", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	req.Header.Set("Authorization", "Bearer admin-secret")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rawStatus, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		t.Fatalf("GET /api/status got status=%d proto=%s, want 200 HTTP/2", resp.StatusCode, resp.Proto)
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("GET /api/status Content-Encoding = %q, want gzip", ce)
	}
	if !strings.Contains(strings.Join(resp.Header.Values("Vary"), ","), "Accept-Encoding") {
		t.Fatalf("GET /api/status missing Vary: Accept-Encoding (%v)", resp.Header.Values("Vary"))
	}
	gzr, err := gzip.NewReader(bytes.NewReader(rawStatus))
	if err != nil {
		t.Fatalf("gzip.NewReader(/api/status): %v", err)
	}
	decodedStatus, err := io.ReadAll(gzr)
	_ = gzr.Close()
	if err != nil {
		t.Fatalf("decompress /api/status: %v", err)
	}
	var parsedStatus api.StatusSnapshot
	if err := json.Unmarshal(decodedStatus, &parsedStatus, jsonv1.FormatDurationAsNano(true)); err != nil || parsedStatus.Version != "test-h2" {
		t.Fatalf("decoded /api/status invalid: err=%v parsed=%+v", err, parsedStatus)
	}

	// 3. Sensitive keylog endpoint stays uncompressed and Cache-Control: no-store.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/api/moon/keylog", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("Authorization", "Bearer admin-secret")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /api/moon/keylog got status=%d ce=%q cc=%q", resp.StatusCode, resp.Header.Get("Content-Encoding"), resp.Header.Get("Cache-Control"))
	}

	// 4. SSE /api/moon/stream negotiates HTTP/2 + gzip and flushes each frame incrementally with zero stall.
	streamCtx, cancelStream := context.WithCancel(t.Context())
	defer cancelStream()
	streamClient := &http.Client{Transport: h2Transport}
	streamReq, _ := http.NewRequestWithContext(streamCtx, http.MethodPost, "https://"+addr+"/api/moon/stream", strings.NewReader(`{"channels":["flows"]}`))
	streamReq.Header.Set("Content-Type", "application/json")
	streamReq.Header.Set("Accept", "text/event-stream")
	streamReq.Header.Set("Accept-Encoding", "gzip")
	streamReq.Header.Set("Authorization", "Bearer admin-secret")
	streamReq.Header.Set("X-Dae-API", "1")
	streamResp, err := streamClient.Do(streamReq)
	if err != nil {
		t.Fatal(err)
	}
	defer streamResp.Body.Close()
	if streamResp.StatusCode != http.StatusOK || streamResp.ProtoMajor != 2 || streamResp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("POST /api/moon/stream got status=%d proto=%s ce=%q", streamResp.StatusCode, streamResp.Proto, streamResp.Header.Get("Content-Encoding"))
	}
	select {
	case <-subscribed:
	case <-time.After(time.Second):
		t.Fatal("Subscribe was not called")
	}

	streamGZR, err := gzip.NewReader(streamResp.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader(stream): %v", err)
	}
	defer streamGZR.Close()
	reader := bufio.NewReader(streamGZR)

	readFrame := func() string {
		t.Helper()
		done := make(chan string, 1)
		errCh := make(chan error, 1)
		go func() {
			var b strings.Builder
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					errCh <- err
					return
				}
				b.WriteString(line)
				if line == "\n" {
					done <- b.String()
					return
				}
			}
		}()
		select {
		case frame := <-done:
			return frame
		case err := <-errCh:
			t.Fatalf("stream read failed: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for incrementally flushed gzip SSE frame")
		}
		return ""
	}

	// Push frame 1 and assert it arrives immediately before frame 2 is sent.
	events <- api.ObserveStreamEvent{Seq: 1, Type: "flow_open", Timestamp: time.Now()}
	frame1 := readFrame()
	if !strings.Contains(frame1, "event: flow_open") || !strings.Contains(frame1, "id: 1") {
		t.Fatalf("unexpected frame 1: %q", frame1)
	}
	events <- api.ObserveStreamEvent{Seq: 2, Type: "flow_close", Timestamp: time.Now()}
	frame2 := readFrame()
	if !strings.Contains(frame2, "event: flow_close") || !strings.Contains(frame2, "id: 2") {
		t.Fatalf("unexpected frame 2: %q", frame2)
	}
	cancelStream()

	// 5. HTTP/1.1 fallback continues working on the same TLS listener.
	h1TLS := tlsCfg.Clone()
	h1TLS.NextProtos = []string{"http/1.1"}
	h1Transport := &http.Transport{TLSClientConfig: h1TLS, ForceAttemptHTTP2: false}
	defer h1Transport.CloseIdleConnections()
	h1Client := &http.Client{Transport: h1Transport, Timeout: 5 * time.Second}
	h1Req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/api/status", nil)
	h1Req.Header.Set("Accept-Encoding", "gzip;q")
	h1Req.Header.Set("Authorization", "Bearer admin-secret")
	h1Resp, err := h1Client.Do(h1Req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(h1Resp.Body)
	h1Resp.Body.Close()
	if got := h1Resp.Header.Get("Content-Encoding"); got != "" {
		t.Fatalf("malformed gzip weight selected %q", got)
	}
	if h1Resp.StatusCode != http.StatusOK || h1Resp.ProtoMajor != 1 {
		t.Fatalf("HTTP/1.1 fallback got status=%d proto=%s", h1Resp.StatusCode, h1Resp.Proto)
	}
}

func TestCertificateChallengeOverHTTP2(t *testing.T) {
	finish := make(chan struct{})
	opts := Options{
		AllowLANAnonymous: true,
		ResolveClient:     verifiedTestLAN,
		Metrics: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "6")
			io.WriteString(w, "start")
			http.NewResponseController(w).Flush()
			select {
			case <-finish:
				io.WriteString(w, "!")
			case <-r.Context().Done():
			}
		}),
	}
	tlsCfg, addr := setupHTTP2TestServer(t, opts, "")
	newClient := func() *http.Client {
		tr := &http.Transport{TLSClientConfig: tlsCfg, ForceAttemptHTTP2: true}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}
	client := newClient()
	stream, err := client.Get("https://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	if stream.StatusCode != http.StatusOK || stream.ProtoMajor != 2 {
		t.Fatalf("GET /metrics got %s %s", stream.Proto, stream.Status)
	}
	// Create the challenge on a separate connection so the stream's handshake is stale.
	postReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+addr+"/api/certificate/tests", nil)
	postReq.Header.Set("X-Dae-API", "1")
	postResp, err := newClient().Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusCreated || postResp.ProtoMajor != 2 {
		t.Fatalf("POST /api/certificate/tests got status=%d proto=%s body=%s", postResp.StatusCode, postResp.Proto, postBody)
	}
	var test api.CertificateTest
	if err := json.Unmarshal(postBody, &test); err != nil {
		t.Fatal(err)
	}

	for _, want := range []int{http.StatusConflict, http.StatusOK} {
		resp, err := client.Get("https://" + addr + "/api/certificate/tests/" + test.ID)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != want || resp.ProtoMajor != 2 {
			t.Fatalf("GET proof got %s %s body=%q err=%v, want HTTP/2 %d", resp.Proto, resp.Status, body, err, want)
		}
		if want == http.StatusOK {
			var proof api.CertificateTest
			if err := json.Unmarshal(body, &proof); err != nil || proof != test {
				t.Fatalf("unexpected proof: %+v err=%v", proof, err)
			}
		}
	}
	// Keep the stream active beyond the former 10ms forced-close timer.
	time.Sleep(50 * time.Millisecond)
	close(finish)
	body, err := io.ReadAll(stream.Body)
	if err != nil || string(body) != "start!" {
		t.Fatalf("concurrent HTTP/2 stream got %q, %v", body, err)
	}
}
