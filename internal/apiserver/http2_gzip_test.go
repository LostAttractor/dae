// SPDX-License-Identifier: AGPL-3.0-only

package apiserver

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/component/ca"
)

func setupHTTP2TestServer(t *testing.T, opts Options) (*tls.Config, string) {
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
	srv.Configure(NewHandler(opts), authority, t.TempDir())
	return &tls.Config{RootCAs: roots}, srv.Addr().String()
}

func TestServerHTTP2ALPNAndGzipResponses(t *testing.T) {
	statusSnapshot := &api.StatusSnapshot{
		Schema:  api.StatusSchemaVersion,
		Version: "test-h2",
	}
	opts := Options{
		AdminKey:      "admin-secret",
		ResolveClient: verifiedTestLAN,
		Status:        func() *api.StatusSnapshot { return statusSnapshot },
	}
	tlsCfg, addr := setupHTTP2TestServer(t, opts)

	h2Transport := &http.Transport{
		TLSClientConfig:    tlsCfg,
		ForceAttemptHTTP2:  true,
		DisableCompression: true,
	}
	defer h2Transport.CloseIdleConnections()
	client := &http.Client{Transport: h2Transport, Timeout: 5 * time.Second}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/api/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	req.Header.Set("Authorization", "Bearer admin-secret")
	resp, err := client.Do(req)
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

	// HTTP/1.1 fallback continues working on the same TLS listener.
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
	tlsCfg, addr := setupHTTP2TestServer(t, opts)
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
