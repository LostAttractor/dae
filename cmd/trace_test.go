//go:build trace && (amd64 || arm64 || riscv64 || loong64 || ppc64 || ppc64le)

package cmd

import (
	"strings"
	"syscall"
	"testing"
)

func TestTraceRejectsInvalidFlagsWithoutExiting(t *testing.T) {
	command, _, err := rootCmd.Find([]string{"trace"})
	if err != nil || command.RunE == nil {
		t.Fatalf("trace command is unavailable: %v", err)
	}
	previousIPv4, previousIPv6, previousProto, previousPort := IPv4, IPv6, L4Proto, Port
	t.Cleanup(func() { IPv4, IPv6, L4Proto, Port = previousIPv4, previousIPv6, previousProto, previousPort })
	IPv4, IPv6, L4Proto, Port = true, true, "tcp", 80
	if err := command.RunE(command, nil); err == nil || !strings.Contains(err.Error(), "cannot be set at the same time") {
		t.Fatalf("conflicting flags error: %v", err)
	}
	IPv4, IPv6, L4Proto, Port = false, false, "icmp", 80
	if err := command.RunE(command, nil); err == nil || !strings.Contains(err.Error(), "use tcp or udp") {
		t.Fatalf("unsupported protocol error: %v", err)
	}
	IPv4, IPv6, L4Proto, Port = false, false, "tcp", 70000
	if err := command.RunE(command, nil); err == nil || !strings.Contains(err.Error(), "1 and 65535") {
		t.Fatalf("out-of-range port error: %v", err)
	}
	IPv4, IPv6, L4Proto, Port = false, false, "tcp", 0
	if err := command.RunE(command, nil); err == nil || !strings.Contains(err.Error(), "1 and 65535") {
		t.Fatalf("zero port error: %v", err)
	}
	if proto, err := parseTraceL4Proto("TCP"); err != nil || proto != syscall.IPPROTO_TCP {
		t.Fatalf("uppercase TCP protocol failed: %v %v", proto, err)
	}
	if proto, err := parseTraceL4Proto(" UDP "); err != nil || proto != syscall.IPPROTO_UDP {
		t.Fatalf("uppercase UDP protocol failed: %v %v", proto, err)
	}
	if err := command.Args(command, []string{"unexpected"}); err == nil {
		t.Fatal("trace accepted unexpected positional argument")
	}
}
