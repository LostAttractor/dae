// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/internal/devicebench"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/vless/encryption"
	"github.com/spf13/cobra"
)

type deviceWorkload struct {
	profile, upload, download string
	open                      func(string, bool) (devicebench.Operation, func(), error)
}

func deviceWorkloads(ctx context.Context) []deviceWorkload {
	relay := func(profile string, down bool) (devicebench.Operation, func(), error) {
		return devicebench.NewRelayStream(ctx, profile == "ss2022", down)
	}
	stream := func(profile string, down bool) (devicebench.Operation, func(), error) {
		return devicebench.NewProxyStream(ctx, profile, down)
	}
	h2 := func(_ string, down bool) (devicebench.Operation, func(), error) {
		return devicebench.NewHTTP2Data(down)
	}
	recordCipher := encryption.RecordCipherName()
	return []deviceWorkload{
		{"relay", "userspace copy", "", relay},
		{"http", "HTTP/1.1 upload", "HTTP/1.1 download", stream},
		{"http", "x/net HTTP/2 DATA encode", "x/net HTTP/2 DATA decode", h2},
		{"socks5", "TCP upload", "TCP download", stream},
		{"socks5", "UDP encode", "UDP decode", devicebench.NewProxyPacket},
		{"ss", "AES-GCM encrypt", "AES-GCM decrypt", devicebench.NewLegacyFlow},
		{"ss-stream", "AES-CFB encrypt", "AES-CFB decrypt", devicebench.NewLegacyFlow},
		{"ss2022", "AES-GCM encrypt", "AES-GCM decrypt", relay},
		{"ssr", "auth+CFB encode", "auth+CFB decode", devicebench.NewLegacyFlow},
		{"vmess", "AEAD encrypt", "AEAD decrypt", devicebench.NewLegacyFlow},
		{"vless", "TCP upload", "TCP download", stream},
		{"vless-vision", "initial padding encode", "initial padding decode", devicebench.NewTunnelFlow},
		{"vless-encryption", recordCipher + " encrypt", recordCipher + " decrypt", devicebench.NewTunnelFlow},
		{"trojan", "TCP upload", "TCP download", stream},
		{"trojan", "UDP encode", "UDP decode", devicebench.NewProxyPacket},
		{"anytls", "PSH upload", "PSH download", devicebench.NewTunnelFlow},
		{"hysteria2", "UDP fragment", "UDP reassemble", devicebench.NewDatagramFlow},
		{"tuic", "UDP fragment", "UDP reassemble", devicebench.NewDatagramFlow},
		{"juicity", "UDP stream encode", "UDP stream decode", devicebench.NewDatagramFlow},
		{"mitm", "Surge body rewrite", "", nil},
	}
}

func newBenchmarkCommand(surge plugin.Definition) *cobra.Command {
	var profiles []string
	for _, work := range deviceWorkloads(context.Background()) {
		if !slices.Contains(profiles, work.profile) {
			profiles = append(profiles, work.profile)
		}
	}
	var duration time.Duration
	var parallel int
	command := &cobra.Command{
		Use:   "benchmark [profile]",
		Short: "Measure local processing throughput with always-ready input and output.",
		Long: "Run one profile or the entire suite in memory, without a network peer. Each row measures " +
			"the named client-side stage, excluding outer transports, congestion control and socket I/O. " +
			"Rates count application payload bytes.\n\nProfiles: " + strings.Join(profiles, ", "),
		ValidArgs: profiles,
		Args:      cobra.MatchAll(cobra.MaximumNArgs(1), cobra.OnlyValidArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			if duration <= 0 || parallel < 1 || parallel > 64 {
				return errors.New("--duration must be positive and --parallel must be between 1 and 64")
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			out := cmd.OutOrStdout()
			if _, err := fmt.Fprintf(out, "Client-side stages only (in-memory I/O, excludes outer TLS and QUIC), %s/%s, GOMAXPROCS=%d, %d parallel, 3 samples targeting %s each\n",
				runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0), parallel, duration); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(out, "%-44s %15s %15s %15s\n", "Workload", "Median Mbit/s", "Min Mbit/s", "Max Mbit/s"); err != nil {
				return err
			}
			for _, work := range deviceWorkloads(ctx) {
				if len(args) != 0 && args[0] != work.profile {
					continue
				}
				if len(args) == 0 && work.profile == "mitm" && surge.Configure == nil {
					if _, err := fmt.Fprintln(out, "mitm skipped (Surge is not compiled into this build)"); err != nil {
						return err
					}
					continue
				}
				for i, stage := range []string{work.upload, work.download} {
					if stage == "" {
						continue
					}
					row := work.profile + " " + stage
					rates, backend, err := measureDeviceWorkload(ctx, work, i == 1, duration, parallel, surge, cmd.ErrOrStderr())
					if backend != "" {
						row += " (" + backend + ")"
					}
					if err != nil {
						return fmt.Errorf("%s: %w", row, err)
					}
					if _, err := fmt.Fprintf(out, "%-44s %15.1f %15.1f %15.1f\n", row, rates[1], rates[0], rates[2]); err != nil {
						return err
					}
				}
			}
			return nil
		},
	}
	command.Flags().DurationVar(&duration, "duration", time.Second, "Time to start operations per sample, followed by completion of in-flight work")
	command.Flags().IntVar(&parallel, "parallel", min(4, runtime.GOMAXPROCS(0)), "Concurrent processing flows (1–64)")
	return command
}

func measureDeviceWorkload(ctx context.Context, work deviceWorkload, download bool, duration time.Duration, parallel int, surge plugin.Definition, warnings io.Writer) ([3]float64, string, error) {
	if work.profile == "mitm" {
		mitm, err := devicebench.NewMITM(ctx, surge, warnings)
		if err != nil {
			return [3]float64{}, "", err
		}
		flows := slices.Repeat([]devicebench.Operation{mitm.Rewrite}, parallel)
		samples, err := devicebench.Measure(ctx, duration, flows)
		return samples, mitm.Backend, errors.Join(err, mitm.Close())
	}
	flows := make([]devicebench.Operation, 0, parallel)
	for range parallel {
		if err := ctx.Err(); err != nil {
			return [3]float64{}, "", err
		}
		run, closeFlow, err := work.open(work.profile, download)
		if err != nil {
			return [3]float64{}, "", err
		}
		defer closeFlow()
		flows = append(flows, run)
	}
	samples, err := devicebench.Measure(ctx, duration, flows)
	return samples, "", err
}
