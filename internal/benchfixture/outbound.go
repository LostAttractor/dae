// SPDX-License-Identifier: AGPL-3.0-only

// Package benchfixture prepares local benchmark peers and outbound paths.
package benchfixture

import (
	"context"
	"fmt"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/daeuniverse/dae/pkg/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/direct"
)

// ReadOutboundNodes reads a dae node section ordered from entry to exit.
func ReadOutboundNodes(t testing.TB, path string) []outbound.NodeDescriptor {
	t.Helper()
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sections, err := config_parser.Parse("global {}\nrouting { fallback: direct }\n" + string(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(sections) != 3 || sections[2].Name != "node" {
		t.Fatal("outbound file must contain one dae node section")
	}
	cfg, err := config.New(sections)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Node) == 0 {
		t.Fatal("outbound file has no nodes")
	}
	nodes := make([]outbound.NodeDescriptor, 0, len(cfg.Node))
	for _, node := range cfg.Node {
		nodes = append(nodes, outbound.NodeDescriptor{Link: node.Link, Options: node.Options})
	}
	return nodes
}

// ConfiguredOutbound returns the benchmark's optional configured proxy chain.
func ConfiguredOutbound(t testing.TB) netproxy.Dialer {
	t.Helper()
	path := os.Getenv("DAE_BENCH_OUTBOUND_FILE")
	if path == "" {
		return nil
	}
	return NewOutbound(t, ReadOutboundNodes(t, path))
}

// NewOutbound prepares the normal node builders and their sessions, without
// starting the daemon's health probes. An empty chain uses direct sockets.
func NewOutbound(t testing.TB, nodes []outbound.NodeDescriptor) netproxy.Dialer {
	t.Helper()
	var opts direct.Option
	if os.Getenv("DAE_BENCH_OUTBOUND_FILE") != "" {
		// A user-supplied peer may use DNS even when TestMain isolates the default resolver.
		opts.Resolver = new(net.Resolver)
	}
	entry := direct.NewDirectDialer(opts)
	if len(nodes) == 0 {
		return entry
	}
	nodes = slices.Clone(nodes)
	for i := range nodes {
		nodes[i].Name = fmt.Sprintf("bench-hop-%d", i+1)
		nodes[i].Required = true
	}
	set, err := outbound.NewDialerSet(nodes)
	if err != nil {
		t.Fatal(err)
	}
	var chain []dialer.Builder
	for _, node := range nodes {
		chain = append(chain, set.NodesNamed(node.Name)[0].Dialers...)
	}
	runtime, err := dialer.BuildRuntime(netproxy.Layer{Data: entry}, &dialer.ExtraOption{TlsImplementation: "tls"}, chain...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		runtime.Retire()
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(len(chain)+1)*netproxy.CloseLinger)
		defer cancel()
		if err := runtime.Wait(ctx); err != nil {
			t.Errorf("close outbound fixture: %v", err)
		}
	})
	if session := runtime.Session(); session != nil {
		ctx, cancel := netproxy.NewDialTimeoutContextFrom(t.Context())
		defer cancel()
		if err := session.Connect(ctx); err != nil {
			t.Fatalf("connect outbound fixture: %v", err)
		}
	}
	return runtime.Dialer()
}
