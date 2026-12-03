// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/daeuniverse/dae/api"
	apiclient "github.com/daeuniverse/dae/api/client"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/spf13/cobra"
)

var (
	observeReconnectInitialBackoff = 250 * time.Millisecond
	observeReconnectMaxBackoff     = 5 * time.Second
)

func newObserveKeylogCommand(connection *Connection, raw *bool, colorMode *string) *cobra.Command {
	runStatus := func(cmd *cobra.Command, _ []string) error {
		theme, err := clitable.NewTheme(cmd.OutOrStdout(), *colorMode)
		if err != nil {
			return err
		}
		remote, err := connection.Open()
		if err != nil {
			return err
		}
		defer remote.Close()
		status, err := WithProgress(cmd, "Fetching TLS keylog status...", func() (*api.KeylogStatus, error) {
			return remote.KeylogStatus(cmd.Context())
		})
		if err != nil {
			return connection.wrapError(err)
		}
		if *raw {
			return WriteJSON(cmd.OutOrStdout(), status)
		}
		return printKeylogStatus(cmd.OutOrStdout(), status, theme)
	}

	root := &cobra.Command{
		Use:          "keylog",
		Aliases:      []string{"sslkeylog"},
		Short:        "Manage TLS keylog capture, export NSS Key Log files, or stream live keys for Wireshark.",
		Example:      "  observe keylog status\n  observe keylog enable --legs mitm_downstream,mitm_upstream,proxy_outbound\n  observe keylog pull -o sslkeylog.log --auto-enable\n  observe keylog dump -o sslkeylog.txt\n  observe keylog disable --purge",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE:         runStatus,
	}

	statusCmd := &cobra.Command{
		Use:          "status",
		Short:        "Show TLS keylog state, enabled legs, active streams, and ring buffer usage.",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE:         runStatus,
	}

	var enableLegs []string
	enableCmd := &cobra.Command{
		Use:          "enable",
		Short:        "Enable TLS keylog capture at runtime.",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), *colorMode)
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			status, err := WithProgress(cmd, "Enabling TLS keylog...", func() (*api.KeylogStatus, error) {
				return remote.UpdateKeylog(cmd.Context(), api.KeylogUpdateRequest{Enabled: new(true), Legs: enableLegs})
			})
			if err != nil {
				return connection.wrapError(err)
			}
			if *raw {
				return WriteJSON(cmd.OutOrStdout(), status)
			}
			return printKeylogStatus(cmd.OutOrStdout(), status, theme)
		},
	}
	enableCmd.Flags().StringSliceVar(&enableLegs, "legs", nil, "TLS legs to capture (mitm_downstream, mitm_upstream, proxy_outbound, dns_upstream, all)")

	var purge bool
	disableCmd := &cobra.Command{
		Use:          "disable",
		Short:        "Disable TLS keylog capture at runtime.",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), *colorMode)
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			status, err := WithProgress(cmd, "Disabling TLS keylog...", func() (*api.KeylogStatus, error) {
				return remote.UpdateKeylog(cmd.Context(), api.KeylogUpdateRequest{Enabled: new(false), Purge: purge})
			})
			if err != nil {
				return connection.wrapError(err)
			}
			if *raw {
				return WriteJSON(cmd.OutOrStdout(), status)
			}
			return printKeylogStatus(cmd.OutOrStdout(), status, theme)
		},
	}
	disableCmd.Flags().BoolVar(&purge, "purge", false, "Erase TLS secrets retained in the in-memory keylog ring")

	clearCmd := &cobra.Command{
		Use:          "clear",
		Short:        "Erase TLS secrets retained in the in-memory keylog ring.",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), *colorMode)
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			status, err := WithProgress(cmd, "Clearing the in-memory keylog ring...", func() (*api.KeylogStatus, error) {
				return remote.ClearKeylog(cmd.Context())
			})
			if err != nil {
				return connection.wrapError(err)
			}
			if *raw {
				return WriteJSON(cmd.OutOrStdout(), status)
			}
			return printKeylogStatus(cmd.OutOrStdout(), status, theme)
		},
	}

	var output, connID, clientRandom string
	var flowID uint64
	var dumpLegs []string
	dumpCmd := &cobra.Command{
		Use:          "dump",
		Aliases:      []string{"export"},
		Short:        "Export buffered TLS handshakes in NSS Key Log format.",
		Example:      "  observe keylog dump -o sslkeylog.txt\n  observe keylog dump --flow-id 42 -o flow-42.keylog",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			req := &api.KeylogExportRequest{
				FlowID:       flowID,
				ConnID:       connID,
				ClientRandom: clientRandom,
				Legs:         dumpLegs,
			}
			_, err = WithProgress(cmd, "Exporting TLS keylog...", func() (struct{}, error) {
				return struct{}{}, downloadKeylogOutput(output, cmd.OutOrStdout(), func(out io.Writer) error {
					return remote.ExportKeylog(cmd.Context(), req, out)
				})
			})
			return connection.wrapError(err)
		},
	}
	dumpCmd.Flags().StringVarP(&output, "output", "o", "", "Private output file (default stdout)")
	dumpCmd.Flags().Uint64Var(&flowID, "flow-id", 0, "Export secrets for a specific flow ID")
	dumpCmd.Flags().StringVar(&connID, "conn-id", "", "Export secrets for a specific MITM connection ID")
	dumpCmd.Flags().StringVar(&clientRandom, "client-random", "", "Export secrets for a specific 64-hex TLS ClientRandom")
	dumpCmd.Flags().StringSliceVar(&dumpLegs, "legs", nil, "Filter exported secrets by TLS leg")

	root.AddCommand(statusCmd, enableCmd, disableCmd, clearCmd, dumpCmd, newObserveKeylogPullCommand(connection, raw))
	return root
}

func newObserveKeylogPullCommand(connection *Connection, raw *bool) *cobra.Command {
	var (
		output       string
		toStdout     bool
		truncate     bool
		fifo         bool
		backfill     bool
		autoEnable   bool
		purgeOnExit  bool
		reconnect    bool
		quiet        bool
		flowID       uint64
		connID       string
		clientRandom string
		sinceRaw     string
		legs         []string
		hosts        []string
	)
	cmd := &cobra.Command{
		Use:     "pull",
		Aliases: []string{"follow", "stream", "tail"},
		Short:   "Stream live NSS TLS keylog lines in real time for Wireshark decryption.",
		Long: "Stream live NSS Key Log lines from Moon into a private file, Unix FIFO, or stdout with immediate line flushing, deduplication, and automatic reconnect. Files use mode 0600 on Unix and an owner-only ACL on Windows.\n\n" +
			"Wireshark live decryption example:\n" +
			"  1. dae observe keylog pull -o /tmp/dae-sslkeylog.log --auto-enable\n" +
			"  2. wireshark -o tls.keylog_file:/tmp/dae-sslkeylog.log\n" +
			"  or tshark -o tls.keylog_file:/tmp/dae-sslkeylog.log -i any -Y tls",
		Example: "  observe keylog pull -o /tmp/sslkeylog.log --auto-enable\n" +
			"  SSLKEYLOGFILE=/tmp/sslkeylog.log observe keylog pull\n" +
			"  observe keylog pull --stdout --legs mitm_downstream,proxy_outbound\n" +
			"  observe keylog pull -o /tmp/sslkeylog.fifo --fifo --host '*.example.com'",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			since, err := parseObserveTimeFlag("--since", sinceRaw)
			if err != nil {
				return err
			}
			if purgeOnExit && !autoEnable {
				return fmt.Errorf("--purge-on-exit requires --auto-enable")
			}
			if purgeOnExit && reconnect && cmd.Flags().Changed("reconnect") {
				return fmt.Errorf("--purge-on-exit ends capture on disconnect and cannot be combined with --reconnect=true")
			}
			if fifo && (toStdout || output == "-") {
				return fmt.Errorf("--fifo requires a filesystem path via --output")
			}

			targetPath := strings.TrimSpace(output)
			if toStdout || targetPath == "-" {
				targetPath = ""
			} else if targetPath == "" {
				if envPath := strings.TrimSpace(os.Getenv("SSLKEYLOGFILE")); envPath != "" {
					targetPath = envPath
				}
			}
			if fifo && targetPath == "" {
				return fmt.Errorf("--fifo requires --output PATH (or SSLKEYLOGFILE)")
			}

			ctx, stopSig := withInterruptContext(cmd.Context())
			defer stopSig()

			// Prepare and validate output sink (including cancellable FIFO reader wait)
			// BEFORE enabling capture on the daemon.
			sink, err := openKeylogPullSink(ctx, targetPath, truncate, fifo, cmd.OutOrStdout(), quiet, cmd.ErrOrStderr())
			if err != nil {
				if errors.Is(err, context.Canceled) {
					return nil
				}
				return err
			}
			defer sink.Close()

			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()

			if !quiet {
				if autoEnable {
					fmt.Fprintln(cmd.ErrOrStderr(), "Requesting daemon-managed TLS keylog lease (--auto-enable); auto-released on disconnect.")
				}
				if targetPath != "" {
					absPath := targetPath
					if p, err := filepath.Abs(targetPath); err == nil {
						absPath = p
					}
					kind := "private file"
					if fifo {
						kind = "FIFO mode 0600"
					}
					fmt.Fprintf(cmd.ErrOrStderr(), "Streaming TLS keylog -> %s (%s)\n", absPath, kind)
					fmt.Fprintf(cmd.ErrOrStderr(), "Wireshark: wireshark -o tls.keylog_file:%s\n", absPath)
					fmt.Fprintf(cmd.ErrOrStderr(), "tshark:    tshark -o tls.keylog_file:%s -i any -Y tls\n", absPath)
				} else {
					fmt.Fprintln(cmd.ErrOrStderr(), "Streaming TLS keylog -> stdout (Press Ctrl+C to stop)")
				}
			}

			req := api.KeylogStreamRequest{
				FlowID:       flowID,
				ConnID:       connID,
				ClientRandom: clientRandom,
				Legs:         legs,
				Hosts:        hosts,
				Backfill:     new(backfill),
				Since:        since,
				AutoEnable:   autoEnable,
				PurgeOnExit:  autoEnable && purgeOnExit,
			}
			stats, err := pullKeylogStream(ctx, remote, req, sink, *raw, reconnect, quiet, cmd.ErrOrStderr())
			if !quiet {
				fmt.Fprintf(cmd.ErrOrStderr(), "Keylog stream finished: %d line(s) written (%d duplicate(s) skipped, %d dropped)\n",
					stats.written, stats.deduped, stats.dropped)
			}
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return connection.wrapError(err)
		},
	}

	cmd.Flags().StringVarP(&output, "output", "o", "", "Private output file (defaults to $SSLKEYLOGFILE, or stdout if unset; '-' for stdout)")
	cmd.Flags().BoolVar(&toStdout, "stdout", false, "Write NSS keylog lines to stdout even when $SSLKEYLOGFILE is set")
	cmd.Flags().BoolVar(&truncate, "truncate", false, "Truncate existing output file before streaming (default appends)")
	cmd.Flags().BoolVar(&fifo, "fifo", false, "Create/open output path as a mode-0600 named pipe (FIFO)")
	cmd.Flags().BoolVar(&backfill, "backfill", true, "Replay matching buffered handshakes before streaming live lines")
	cmd.Flags().BoolVar(&autoEnable, "auto-enable", false, "Acquire a daemon-managed TLS keylog capture lease for this stream (auto-released on disconnect)")
	cmd.Flags().BoolVar(&purgeOnExit, "purge-on-exit", false, "With --auto-enable, stop on disconnect and clear the in-memory keylog ring if releasing the last lease disables capture")
	cmd.Flags().BoolVar(&reconnect, "reconnect", true, "Automatically reconnect with Last-Event-ID on disconnects and clean EOF")
	cmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "Suppress status and Wireshark usage hints on stderr")
	cmd.Flags().Uint64Var(&flowID, "flow-id", 0, "Filter live secrets to a specific flow ID")
	cmd.Flags().StringVar(&connID, "conn-id", "", "Filter live secrets to a specific MITM connection ID")
	cmd.Flags().StringVar(&clientRandom, "client-random", "", "Filter live secrets to a specific 64-hex TLS ClientRandom")
	cmd.Flags().StringSliceVar(&legs, "legs", nil, "Filter (and lease with --auto-enable) TLS legs")
	cmd.Flags().StringSliceVar(&hosts, "host", nil, "Filter by SNI/host domain (including subdomains) or *.domain (subdomains only)")
	cmd.Flags().StringVar(&sinceRaw, "since", "", "Backfill handshakes updated at or after RFC3339 or relative duration (e.g. 5m)")
	return cmd
}

type keylogPullStats struct {
	written uint64
	deduped uint64
	dropped uint64
}

type keylogPullSink interface {
	WriteLine(ctx context.Context, line string) error
	WriteRaw(ctx context.Context, data []byte) error
	Close() error
}

type stdoutKeylogSink struct {
	w io.Writer
}

func (s *stdoutKeylogSink) WriteLine(ctx context.Context, line string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !strings.HasSuffix(line, "\n") {
		line += "\n"
	}
	_, err := io.WriteString(s.w, line)
	return err
}

func (s *stdoutKeylogSink) WriteRaw(ctx context.Context, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := s.w.Write(data)
	return err
}

func (s *stdoutKeylogSink) Close() error { return nil }

type fileKeylogSink struct {
	f      *os.File
	sync   bool
	isFIFO bool
}

func (s *fileKeylogSink) writeWithContext(ctx context.Context, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.isFIFO {
		// Unblock a full-pipe FIFO write immediately if ctx is canceled.
		_ = s.f.SetWriteDeadline(time.Time{})
		stop := context.AfterFunc(ctx, func() {
			_ = s.f.SetWriteDeadline(time.Now())
		})
		defer stop()
	}
	_, err := s.f.Write(data)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if s.sync {
		return s.f.Sync()
	}
	return nil
}

func (s *fileKeylogSink) WriteLine(ctx context.Context, line string) error {
	if !strings.HasSuffix(line, "\n") {
		line += "\n"
	}
	return s.writeWithContext(ctx, []byte(line))
}

func (s *fileKeylogSink) WriteRaw(ctx context.Context, data []byte) error {
	return s.writeWithContext(ctx, data)
}

func (s *fileKeylogSink) Close() error {
	if s.f == nil {
		return nil
	}
	return s.f.Close()
}

// An NSS text event carries one line. Preserve printable comments, tabs and its optional line ending.
func isKeylogTextLine(s string) bool {
	if line, ok := strings.CutSuffix(s, "\n"); ok {
		s = strings.TrimSuffix(line, "\r")
	}
	return strings.IndexFunc(s, func(r rune) bool { return r != '\t' && unicode.IsControl(r) }) < 0
}

// keylogDedup maintains a bounded FIFO set of normalized NSS keylog lines so
// backfill + Last-Event-ID reconnects never duplicate secrets in the output file.
type keylogDedup struct {
	limit int
	order []string
	seen  map[string]struct{}
}

func newKeylogDedup(limit int) *keylogDedup {
	return &keylogDedup{
		limit: limit,
		seen:  make(map[string]struct{}, min(limit, 1024)),
	}
}

func (d *keylogDedup) Add(line string) bool {
	key := strings.TrimSpace(line)
	if key == "" {
		return false
	}
	if _, exists := d.seen[key]; exists {
		return false
	}
	if len(d.order) >= d.limit {
		evict := d.order[0]
		d.order = d.order[1:]
		delete(d.seen, evict)
	}
	d.order = append(d.order, key)
	d.seen[key] = struct{}{}
	return true
}

func pullKeylogStream(
	ctx context.Context,
	remote *apiclient.Client,
	req api.KeylogStreamRequest,
	sink keylogPullSink,
	rawJSON bool,
	reconnect bool,
	quiet bool,
	errOut io.Writer,
) (keylogPullStats, error) {
	var stats keylogPullStats
	dedup := newKeylogDedup(16384)
	backoff := observeReconnectInitialBackoff
	lastID := ""
	warnedDisabled := false

	for {
		if ctx.Err() != nil {
			return stats, ctx.Err()
		}
		stream, err := remote.StreamKeylogWithLastID(ctx, req, lastID)
		if err != nil {
			if !reconnect || req.PurgeOnExit || ctx.Err() != nil || !retryObserveStream(err) {
				return stats, err
			}
			if !quiet {
				fmt.Fprintf(errOut, "%s keylog stream connect failed (%v); retrying in %s...\n",
					time.Now().Format("15:04:05"), terminaltext.Compact(err.Error()), backoff)
			}
			select {
			case <-ctx.Done():
				return stats, ctx.Err()
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, observeReconnectMaxBackoff)
			continue
		}
		for {
			ev, err := stream.Next()
			if err != nil {
				if id := stream.LastEventID(); id != "" {
					lastID = id
				}
				_ = stream.Close()
				if ctx.Err() != nil {
					return stats, ctx.Err()
				}
				if reconnect && req.PurgeOnExit {
					return stats, fmt.Errorf("keylog capture lease disconnected with --purge-on-exit: %w", err)
				}
				if !reconnect || !retryObserveStream(err) {
					if errors.Is(err, io.EOF) {
						return stats, nil
					}
					return stats, err
				}
				if !quiet {
					fmt.Fprintf(errOut, "%s keylog stream interrupted (%v); reconnecting...\n",
						time.Now().Format("15:04:05"), terminaltext.Compact(err.Error()))
				}
				select {
				case <-ctx.Done():
					return stats, ctx.Err()
				case <-time.After(backoff):
				}
				backoff = min(backoff*2, observeReconnectMaxBackoff)
				break
			}
			backoff = observeReconnectInitialBackoff
			if id := stream.LastEventID(); id != "" {
				lastID = id
			}

			switch ev.Type {
			case "keylog":
				if ev.Line == "" {
					continue
				}
				if !rawJSON && !isKeylogTextLine(ev.Line) {
					_ = stream.Close()
					return stats, errors.New("keylog stream returned a line with control characters")
				}
				if !dedup.Add(ev.Line) {
					stats.deduped++
					continue
				}
				if rawJSON {
					var buf strings.Builder
					if err := WriteJSON(&buf, ev); err != nil {
						_ = stream.Close()
						return stats, err
					}
					if err := sink.WriteRaw(ctx, []byte(buf.String())); err != nil {
						_ = stream.Close()
						return stats, err
					}
				} else {
					if err := sink.WriteLine(ctx, ev.Line); err != nil {
						_ = stream.Close()
						return stats, err
					}
				}
				stats.written++
			case "keylog_status":
				if ev.KeylogStatus != nil && !ev.KeylogStatus.Enabled && !warnedDisabled && !quiet {
					warnedDisabled = true
					fmt.Fprintln(errOut, "Warning: daemon TLS keylog capture is currently disabled (use --auto-enable or 'observe keylog enable').")
				} else if ev.KeylogStatus != nil && ev.KeylogStatus.Enabled {
					warnedDisabled = false
				}
			case "dropped":
				stats.dropped += ev.Dropped
				if !quiet {
					switch ev.Reason {
					case "epoch_mismatch":
						fmt.Fprintf(errOut, "%s notice: daemon keylog epoch changed (%s); resynced buffered secrets (history gap possible)\n",
							time.Now().Format("15:04:05"), cmp.Or(terminaltext.Compact(ev.Epoch), "new"))
					case "evicted":
						fmt.Fprintf(errOut, "%s warning: %d keylog line(s) evicted from daemon ring before reconnect\n",
							time.Now().Format("15:04:05"), ev.Dropped)
					default:
						fmt.Fprintf(errOut, "%s warning: server dropped %d keylog line(s) under backpressure\n",
							time.Now().Format("15:04:05"), ev.Dropped)
					}
				}
			case "reload":
				if !quiet {
					fmt.Fprintf(errOut, "%s daemon reloaded; keylog stream remains active\n", time.Now().Format("15:04:05"))
				}
			}
		}
	}
}

func printKeylogStatus(w io.Writer, status *api.KeylogStatus, theme clitable.Theme) error {
	state := theme.Dim("disabled")
	if status.Enabled {
		state = theme.Warn("enabled")
	}
	fileDesc := theme.Dim("not configured")
	if status.FileConfigured {
		fileDesc = cmp.Or(terminaltext.Compact(status.FilePath), "configured")
		if status.FileActive {
			fileDesc += " (active)"
		}
	}
	streamsDesc := fmt.Sprintf("%d", status.ActiveStreams)
	if status.ActiveLeases > 0 {
		streamsDesc = fmt.Sprintf("%d (%d auto-enable lease(s))", status.ActiveStreams, status.ActiveLeases)
	}
	pairs := [][2]string{
		{"Status", state},
		{"Legs", cmp.Or(terminaltext.Compact(strings.Join(status.Legs, ", ")), "-")},
		{"File", fileDesc},
		{"Active streams", streamsDesc},
		{"Ring", fmt.Sprintf("%d / %d handshakes (%s / %s)", status.RingUsed, status.RingCapacity, formatBytes(uint64(max(0, status.RingBytes))), formatBytes(uint64(max(0, status.RingMaxBytes))))},
		{"Totals", fmt.Sprintf("%d handshakes · %d lines · %d dropped", status.HandshakesTotal, status.LinesTotal, status.DroppedTotal)},
	}
	if status.LastError != "" {
		pairs = append(pairs, [2]string{"Last error", theme.Error(terminaltext.Compact(status.LastError))})
	}
	_, err := fmt.Fprintln(w, theme.KV(pairs))
	return err
}
