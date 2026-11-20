//go:build trace && (amd64 || arm64 || riscv64 || loong64 || ppc64 || ppc64le)
// +build trace
// +build amd64 arm64 riscv64 loong64 ppc64 ppc64le

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"fmt"
	"os/signal"
	"strings"
	"syscall"

	"github.com/daeuniverse/dae/cmd/internal"
	"github.com/daeuniverse/dae/trace"
	"github.com/spf13/cobra"
)

var (
	IPv4, IPv6 bool
	L4Proto    string
	Port       int
	OutputFile string
	DropOnly   bool
)

func parseTraceL4Proto(proto string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "tcp":
		return syscall.IPPROTO_TCP, nil
	case "udp":
		return syscall.IPPROTO_UDP, nil
	default:
		return 0, fmt.Errorf("unknown L4 protocol %q; use tcp or udp", proto)
	}
}

func init() {
	traceCmd := &cobra.Command{
		Use:   "trace",
		Short: "Trace kernel packet paths and drop reasons with eBPF.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if IPv4 && IPv6 {
				return fmt.Errorf("IPv4 and IPv6 cannot be set at the same time")
			}
			if Port < 1 || Port > 65535 {
				return fmt.Errorf("port must be between 1 and 65535 (got %d)", Port)
			}
			IPVersion := 4
			if IPv6 {
				IPVersion = 6
			}

			L4ProtoNo, err := parseTraceL4Proto(L4Proto)
			if err != nil {
				return err
			}
			cmd.SilenceUsage = true
			if err := internal.AutoSu(); err != nil {
				return err
			}
			if err := trace.ReadKallsyms(); err != nil {
				return err
			}

			ctx, cancel := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()
			return trace.StartTrace(ctx, IPVersion, L4ProtoNo, Port, DropOnly, OutputFile)
		},
	}

	traceCmd.PersistentFlags().BoolVarP(&IPv4, "ipv4", "4", false, "Capture IPv4 traffic (default)")
	traceCmd.PersistentFlags().BoolVarP(&IPv6, "ipv6", "6", false, "Capture IPv6 traffic")
	traceCmd.PersistentFlags().StringVarP(&L4Proto, "l4-proto", "p", "tcp", "Layer 4 protocol (tcp or udp)")
	traceCmd.PersistentFlags().IntVarP(&Port, "port", "P", 80, "Source or destination port to match (1-65535)")
	traceCmd.PersistentFlags().BoolVarP(&DropOnly, "drop-only", "", false, "Only emit traces for dropped packets")
	traceCmd.PersistentFlags().StringVarP(&OutputFile, "output", "o", "/dev/stdout", "Output file path")
	_ = traceCmd.RegisterFlagCompletionFunc("l4-proto", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return []string{"tcp", "udp"}, cobra.ShellCompDirectiveNoFileComp
	})

	rootCmd.AddCommand(traceCmd)
}
