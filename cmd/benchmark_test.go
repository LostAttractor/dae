// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/vless/encryption"
)

func TestDeviceBenchmarkCommand(t *testing.T) {
	run := func(args ...string) (string, error) {
		cmd := newBenchmarkCommand(plugin.Definition{})
		var output bytes.Buffer
		cmd.SetOut(&output)
		cmd.SetErr(&output)
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(t.Context())
		return output.String(), err
	}
	for _, args := range [][]string{{"other"}, {"relay", "mitm"}, {"--duration=0"}, {"--parallel=0"}} {
		if _, err := run(args...); err == nil {
			t.Fatalf("expected invalid arguments: %v", args)
		}
	}
	if _, err := run("mitm"); err == nil || !strings.Contains(err.Error(), "Surge") {
		t.Fatalf("missing Surge: %v", err)
	}
	out, err := run("--duration=10ms", "--parallel=1")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Median Mbit/s", "relay userspace copy", "ss2022 AES-GCM encrypt", "ss2022 AES-GCM decrypt", "vless-encryption " + encryption.RecordCipherName() + " decrypt", "mitm skipped"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
	want := map[string]int{
		"relay": 1, "http": 4, "socks5": 4, "ss": 2, "ss-stream": 2, "ss2022": 2, "ssr": 2,
		"vmess": 2, "vless": 2, "vless-encryption": 2, "vless-vision": 2, "trojan": 4,
		"anytls": 2, "hysteria2": 2, "tuic": 2, "juicity": 2,
	}
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if _, ok := want[fields[0]]; !ok {
			continue
		}
		want[fields[0]]--
		for _, field := range fields[len(fields)-3:] {
			if rate, err := strconv.ParseFloat(field, 64); err != nil || !(rate > 0) {
				t.Fatalf("invalid payload rate in %q", line)
			}
		}
	}
	for profile, missing := range want {
		if missing != 0 {
			t.Errorf("%s missing %d measurements", profile, missing)
		}
	}
	out, err = run("http", "--duration=10ms", "--parallel=2")
	if err != nil || !strings.Contains(out, "http x/net HTTP/2 DATA decode") || strings.Contains(out, "socks5") {
		t.Fatalf("select HTTP: %v\n%s", err, out)
	}
}
