// SPDX-License-Identifier: AGPL-3.0-only

package devicebench

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"

	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/component/pluginhost"
	"github.com/daeuniverse/dae/pkg/config_parser"
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	log "github.com/sirupsen/logrus"
)

const (
	mitmBenchName = "dae-device-bench.test"
	mitmBenchSize = 256 << 10
)

// MITM shares one Surge instance across concurrent in-memory rewrites.
type MITM struct {
	Backend string
	Rewrite Operation
	Close   func() error
}

func NewMITM(ctx context.Context, surge plugin.Definition, warnings io.Writer) (_ *MITM, err error) {
	if surge.Configure == nil {
		return nil, errors.New("MITM benchmark requires Surge in the compiled plugin registry")
	}
	dir, err := os.MkdirTemp("", "dae-mitm-bench-")
	if err != nil {
		return nil, err
	}
	var instance *pluginhost.Instance
	cleanup := sync.OnceValue(func() error {
		var closeErr error
		if instance != nil {
			closeErr = instance.Release()
		}
		return errors.Join(closeErr, os.RemoveAll(dir))
	})
	defer func() {
		if err != nil {
			err = errors.Join(err, cleanup())
		}
	}()

	config, err := mitmBenchSurge(surge, dir)
	if err != nil {
		return nil, err
	}
	if err := config.Preflight(ctx); err != nil {
		return nil, err
	}
	logger := log.New()
	logger.SetOutput(warnings)
	logger.SetLevel(log.WarnLevel)
	entry := log.NewEntry(logger)
	client := &http.Client{Transport: mitmBenchNoNetwork{}}
	budget := mitm.NewBodyMemoryBudget()
	instances, err := config.Prepare(ctx,
		plugin.ResourceServices{BaseDir: dir, Logger: entry, HTTPClient: client},
		plugin.RuntimeServices{BaseDir: dir, Logger: entry, HTTPClient: client, BodyMemory: budget}, nil)
	if err != nil {
		return nil, fmt.Errorf("initialize Surge for MITM benchmark: %w", err)
	}
	prepared := instances[0]
	instance = prepared.Instance
	middleware, ok := instance.Plugin.(interface {
		plugin.HTTPPlugin
		Status() surgeapi.SurgeStatus
	})
	if !ok {
		return nil, errors.New("MITM benchmark requires Surge HTTP middleware with runtime status")
	}
	flow := plugin.Flow{Host: mitmBenchName, Port: 443, SourceOrigin: plugin.SourceLocal}
	if !slices.ContainsFunc(instance.Plan.HTTP, func(scope plugin.HTTPScope) bool {
		return scope.Match(flow.Host, flow.Port)
	}) {
		return nil, errors.New("Surge did not register the MITM benchmark host")
	}
	if _, _, err := instance.Activate(ctx); err != nil {
		return nil, err
	}
	prepared.CommitResources()
	runtimes := middleware.Status().Runtimes
	if len(runtimes) != 1 || runtimes[0].Backend == "" {
		return nil, errors.New("MITM benchmark expected one active Surge runtime")
	}

	source := bytes.Repeat([]byte{'a'}, mitmBenchSize)
	expected := bytes.Clone(source)
	expected[0] = 'X'
	length := strconv.Itoa(len(source))
	rewrite := middleware.Wrap(flow, func(ex *plugin.Exchange) (*plugin.Response, error) {
		return ex.NewResponse(&http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": {"text/plain"}, "Content-Length": {length}},
			ContentLength: int64(len(source)),
			Body:          io.NopCloser(bytes.NewReader(source)),
		}), nil
	})
	request, err := http.NewRequest(http.MethodGet, "https://"+mitmBenchName+"/", nil)
	if err != nil {
		return nil, err
	}
	buffers := sync.Pool{New: func() any { return new([32 << 10]byte) }}
	run := func(ctx context.Context) (int64, error) {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		req := plugin.NewRequest(request.Clone(ctx), budget)
		defer req.Body().Close()
		response, err := rewrite(&plugin.Exchange{Request: req, Client: client})
		if response != nil {
			defer response.Close()
		}
		if err != nil {
			return 0, err
		}
		wire, _, err := plugin.TakeHTTPResponse(response)
		if err != nil {
			return 0, err
		}
		if wire.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("MITM benchmark expected status %d, got %d", http.StatusOK, wire.StatusCode)
		}
		scratch := buffers.Get().(*[32 << 10]byte)
		defer buffers.Put(scratch)
		sink := mitmBenchSink{expected: expected}
		n, err := io.CopyBuffer(&sink, wire.Body, scratch[:])
		if err == nil && n != int64(len(expected)) {
			err = fmt.Errorf("MITM benchmark expected %d bytes, got %d", len(expected), n)
		}
		return n, err
	}
	return &MITM{Backend: runtimes[0].Backend, Rewrite: run, Close: cleanup}, nil
}

type mitmBenchSink struct {
	expected []byte
	offset   int
}

func (s *mitmBenchSink) Write(p []byte) (int, error) {
	if len(p) > len(s.expected)-s.offset || !bytes.Equal(p, s.expected[s.offset:s.offset+len(p)]) {
		return 0, fmt.Errorf("MITM benchmark Surge rewrite mismatch at offset %d", s.offset)
	}
	s.offset += len(p)
	return len(p), nil
}

type mitmBenchNoNetwork struct{}

func (mitmBenchNoNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("benchmark plugin auxiliary network is disabled")
}

func mitmBenchSurge(definition plugin.Definition, dir string) (*pluginhost.Configuration, error) {
	module := "[MITM]\nhostname = " + mitmBenchName + "\n[Script]\n" +
		"rewrite = type=http-response,pattern=.,requires-body=true,script-path=rewrite.js\n"
	if err := os.WriteFile(filepath.Join(dir, "rewrite.sgmodule"), []byte(module), 0600); err != nil {
		return nil, err
	}
	script := `$done({body: "X" + $response.body.slice(1)});`
	if err := os.WriteFile(filepath.Join(dir, "rewrite.js"), []byte(script), 0600); err != nil {
		return nil, err
	}
	sections, err := config_parser.Parse(`bench { store: false module { local: 'file:rewrite.sgmodule' } }`)
	if err != nil {
		return nil, err
	}
	return pluginhost.Configure(map[string]plugin.Definition{"surge": definition},
		[]plugin.Spec{{ID: "device-bench", Type: "surge", Config: sections[0]}})
}
