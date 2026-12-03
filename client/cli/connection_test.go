// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/api/client"
	"github.com/spf13/pflag"
)

func TestConnectionTimeoutFlags(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want time.Duration
	}{
		{name: "default", want: client.DefaultTimeout},
		{name: "explicit", args: []string{"--timeout=250ms"}, want: 250 * time.Millisecond},
		{name: "zero", args: []string{"--timeout=0s"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var connection Connection
			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			connection.Bind(flags)
			if err := flags.Parse(test.args); err != nil {
				t.Fatal(err)
			}
			if connection.timeout != test.want {
				t.Fatalf("timeout = %v, want %v", connection.timeout, test.want)
			}
			if got := flags.Lookup("timeout").DefValue; got != client.DefaultTimeout.String() {
				t.Fatalf("flag default = %q, want %q", got, client.DefaultTimeout.String())
			}
		})
	}
}

func TestConnectionExplicitTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()
	var connection Connection
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	connection.Bind(flags)
	if err := flags.Parse([]string{"--api=" + server.URL, "--timeout=20ms"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := connection.Status(ctx); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("request error = %v, context error = %v; want the API timeout first", err, ctx.Err())
	}
}

func TestConnectionErrorsAndHints(t *testing.T) {
	var connection Connection
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	connection.Bind(flags)
	if usage := flags.Lookup("api-key-file").Usage; !strings.Contains(usage, "DAE_API_KEY") {
		t.Fatalf("api-key-file help missing DAE_API_KEY: %q", usage)
	}

	dir := t.TempDir()
	emptyKey := filepath.Join(dir, "empty.key")
	if err := os.WriteFile(emptyKey, []byte(" \n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := Connection{endpoint: "https://127.0.0.1:9443", keyFile: emptyKey}
	if _, err := c.Open(); err == nil || !strings.Contains(err.Error(), emptyKey) {
		t.Fatalf("empty key error missing path: %v", err)
	}

	emptyCA := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(emptyCA, []byte("not pem"), 0600); err != nil {
		t.Fatal(err)
	}
	c = Connection{endpoint: "https://127.0.0.1:9443", caFile: emptyCA}
	if _, err := c.Open(); err == nil || !strings.Contains(err.Error(), emptyCA) {
		t.Fatalf("bad CA error missing path: %v", err)
	}

	unixConn := Connection{endpoint: "unix:///run/test-dae.sock"}
	permErr := unixConn.wrapError(fmt.Errorf("dial: %w", os.ErrPermission))
	if !errors.Is(permErr, os.ErrPermission) || !strings.Contains(permErr.Error(), "/run/test-dae.sock") {
		t.Fatalf("permission hint lost error or path: %v", permErr)
	}
	missingErr := unixConn.wrapError(fmt.Errorf("dial: %w", os.ErrNotExist))
	if !errors.Is(missingErr, os.ErrNotExist) || !strings.Contains(missingErr.Error(), "is dae running?") {
		t.Fatalf("missing socket hint lost error: %v", missingErr)
	}
	refusedErr := unixConn.wrapError(errors.New("dial unix /run/test-dae.sock: connect: connection refused"))
	if !strings.Contains(refusedErr.Error(), "is dae running?") || !strings.Contains(refusedErr.Error(), "/run/test-dae.sock") {
		t.Fatalf("connection-refused hint missing: %v", refusedErr)
	}
	apiErr := &client.Error{StatusCode: 401, Message: "unauthorized"}
	if got := unixConn.wrapError(apiErr); got != apiErr {
		t.Fatalf("wrapError altered API error: %v", got)
	}
	apiErr.Message = "unauthorized\x07"
	if got := unixConn.wrapError(apiErr); !errors.Is(got, apiErr) || strings.ContainsRune(got.Error(), '\a') {
		t.Fatalf("wrapError lost the API error or emitted a control character: %q", got)
	}
}
