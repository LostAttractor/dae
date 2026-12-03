// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"cmp"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/spf13/cobra"
)

func NewCertificateCommand() *cobra.Command {
	var connection Connection
	root := &cobra.Command{
		Use:          "certificate",
		Short:        "Download the daemon CA or verify trust and MITM from this client.",
		Example:      "  certificate info\n  certificate download -o dae-ca.pem\n  certificate verify --api https://router:9443\n  certificate verify-mitm --api https://router:9443",
		SilenceUsage: true,
	}
	connection.Bind(root.PersistentFlags())

	specs := []struct {
		action, short, example, progress string
	}{
		{
			action:   "info",
			short:    "Show the daemon CA name, fingerprint, and MITM test origins.",
			example:  "  certificate info\n  certificate info --json",
			progress: "Fetching CA certificate info...",
		},
		{
			action:   "download",
			short:    "Download the daemon CA certificate as PEM, CER, or mobileconfig.",
			example:  "  certificate download -o dae-ca.pem\n  certificate download --format mobileconfig -o dae.mobileconfig",
			progress: "Downloading CA certificate...",
		},
		{
			action:   "verify",
			short:    "Verify that this client trusts the daemon CA over HTTPS.",
			example:  "  certificate verify --api https://router:9443",
			progress: "Verifying CA trust...",
		},
		{
			action:   "verify-mitm",
			short:    "Verify end-to-end HTTPS MITM interception from this client.",
			example:  "  certificate verify-mitm --api https://router:9443",
			progress: "Verifying MITM interception...",
		},
	}

	for _, spec := range specs {
		var format, output string
		var raw bool
		var colorMode string
		command := &cobra.Command{
			Use:          spec.action,
			Short:        spec.short,
			Example:      spec.example,
			Args:         cobra.NoArgs,
			SilenceUsage: true,
			RunE: func(cmd *cobra.Command, _ []string) error {
				if spec.action == "download" {
					remote, err := connection.Open()
					if err != nil {
						return err
					}
					defer remote.Close()
					_, err = WithProgress(cmd, spec.progress, func() (struct{}, error) {
						return struct{}{}, downloadOutput(output, 0644, cmd.OutOrStdout(), func(out io.Writer) error {
							return remote.DownloadCertificate(cmd.Context(), format, out)
						})
					})
					return connection.wrapError(err)
				}
				theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
				if err != nil {
					return err
				}
				remote, err := connection.Open()
				if err != nil {
					return err
				}
				defer remote.Close()
				value, err := WithProgress(cmd, spec.progress, func() (any, error) {
					switch spec.action {
					case "info":
						return remote.Certificate(cmd.Context())
					case "verify":
						return remote.VerifyCertificate(cmd.Context())
					case "verify-mitm":
						return remote.VerifyMITM(cmd.Context())
					default:
						return nil, fmt.Errorf("unknown certificate action %q", spec.action)
					}
				})
				if err != nil {
					return connection.wrapError(err)
				}
				return printCertificate(cmd.OutOrStdout(), value, raw, theme)
			},
		}
		if spec.action == "download" {
			command.Flags().StringVar(&format, "format", "pem", "Download format: pem, cer, or mobileconfig")
			command.Flags().StringVarP(&output, "output", "o", "", "Output file (default stdout)")
		} else {
			command.Flags().BoolVar(&raw, "json", false, "Print the API response as JSON")
			BindColorFlag(command, &colorMode)
		}
		root.AddCommand(command)
	}
	return root
}

func printCertificate(w io.Writer, value any, raw bool, theme clitable.Theme) error {
	if raw {
		return WriteJSON(w, value)
	}
	var pairs [][2]string
	var heading string
	switch v := value.(type) {
	case *api.Certificate:
		pairs = [][2]string{
			{"Name", cmp.Or(terminaltext.Compact(v.Name), "-")},
			{"SHA-256", cmp.Or(terminaltext.Compact(v.Fingerprint), "-")},
		}
		if v.MITMTestGeneration != "" {
			pairs = append(pairs, [2]string{"MITM test", terminaltext.Compact(v.MITMTestGeneration)})
		}
		if len(v.MITMTestOrigins) > 0 {
			pairs = append(pairs, [2]string{"Origins", terminaltext.Compact(strings.Join(v.MITMTestOrigins, ", "))})
		}
	case *api.CertificateTest:
		heading = theme.OK("Certificate trust verified.")
		pairs = [][2]string{
			{"Challenge", terminaltext.Compact(v.ID)},
			{"SHA-256", terminaltext.Compact(v.CAFingerprint)},
		}
		if !v.ExpiresAt.IsZero() {
			pairs = append(pairs, [2]string{"Expires", v.ExpiresAt.Format(time.RFC3339)})
		}
	case *api.MITMTest:
		if v.MITMObserved {
			heading = theme.OK("MITM interception verified.")
		} else {
			heading = theme.Warn("MITM interception not observed.")
		}
		observed := theme.Dim("no")
		if v.MITMObserved {
			observed = theme.OK("yes")
		}
		pairs = [][2]string{
			{"Challenge", terminaltext.Compact(v.ID)},
			{"SHA-256", terminaltext.Compact(v.CAFingerprint)},
			{"Observed", observed},
		}
		if v.MITMURL != "" {
			pairs = append(pairs, [2]string{"URL", terminaltext.Compact(v.MITMURL)})
		}
		if !v.ExpiresAt.IsZero() {
			pairs = append(pairs, [2]string{"Expires", v.ExpiresAt.Format(time.RFC3339)})
		}
	default:
		return fmt.Errorf("unexpected certificate response %T", value)
	}
	if heading != "" {
		if _, err := fmt.Fprintln(w, heading); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w, theme.KV(pairs))
	return err
}

func NewPprofCommand() *cobra.Command {
	connection := Connection{timeout: time.Minute}
	var output string
	var seconds int
	command := &cobra.Command{
		Use:          "pprof PROFILE",
		Short:        "Download a Go runtime profile (profile, heap, allocs, goroutine, block, mutex, threadcreate, trace).",
		Example:      "  pprof heap -o heap.pb.gz\n  pprof profile --seconds 30 -o cpu.pb.gz\n  pprof trace --seconds 5 -o trace.out",
		Args:         cobra.ExactArgs(1),
		ValidArgs:    []string{"profile", "heap", "allocs", "goroutine", "block", "mutex", "threadcreate", "trace"},
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			msg := fmt.Sprintf("Capturing %s profile...", args[0])
			if seconds > 0 {
				msg = fmt.Sprintf("Capturing %s profile (%ds)...", args[0], seconds)
			}
			_, err = WithProgress(cmd, msg, func() (struct{}, error) {
				return struct{}{}, downloadOutput(output, 0600, cmd.OutOrStdout(), func(out io.Writer) error {
					return remote.Profile(cmd.Context(), args[0], seconds, out)
				})
			})
			return connection.wrapError(err)
		},
	}
	connection.Bind(command.Flags())
	command.Flags().IntVar(&seconds, "seconds", 0, "Sampling duration in seconds; set --timeout longer than the capture")
	command.Flags().StringVarP(&output, "output", "o", "", "Output file (default stdout)")
	return command
}

// Replace the destination only after the complete download has been written.
func downloadOutput(path string, mode os.FileMode, stdout io.Writer, download func(io.Writer) error) error {
	if path == "" || path == "-" {
		return download(stdout)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".dae-download-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := download(file); err != nil {
		return err
	}
	if mode != 0 {
		if err := file.Chmod(mode); err != nil {
			return err
		}
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func NewOperationCommand() *cobra.Command {
	var connection Connection
	var raw bool
	var colorMode string
	root := &cobra.Command{
		Use:          "operation",
		Short:        "Submit daemon operations or query their results.",
		Example:      "  operation reload\n  operation refresh\n  operation get <id>\n  operation resources",
		SilenceUsage: true,
	}
	connection.Bind(root.PersistentFlags())
	root.PersistentFlags().BoolVar(&raw, "json", false, "Print the API response as JSON")
	bindPersistentColorFlag(root, &colorMode)

	specs := []struct {
		kind, use, short, example, progress string
		args                                cobra.PositionalArgs
		hasAbort                            bool
	}{
		{
			kind: "reload", use: "reload", args: cobra.NoArgs, hasAbort: true,
			short:    "Submit an asynchronous configuration reload operation.",
			example:  "  operation reload\n  operation reload --abort",
			progress: "Submitting reload operation...",
		},
		{
			kind: "suspend", use: "suspend", args: cobra.NoArgs, hasAbort: true,
			short:    "Submit an asynchronous suspend operation.",
			example:  "  operation suspend\n  operation suspend --abort",
			progress: "Submitting suspend operation...",
		},
		{
			kind: "refresh", use: "refresh", args: cobra.NoArgs,
			short:    "Submit an asynchronous resource refresh operation.",
			example:  "  operation refresh",
			progress: "Submitting refresh operation...",
		},
		{
			kind: "get", use: "get ID", args: cobra.ExactArgs(1),
			short:    "Query the status and result of an operation by ID.",
			example:  "  operation get op-1234",
			progress: "Fetching operation status...",
		},
	}
	for _, spec := range specs {
		var abort bool
		command := &cobra.Command{
			Use:          spec.use,
			Short:        spec.short,
			Example:      spec.example,
			Args:         spec.args,
			SilenceUsage: true,
			RunE: func(cmd *cobra.Command, args []string) error {
				theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
				if err != nil {
					return err
				}
				remote, err := connection.Open()
				if err != nil {
					return err
				}
				defer remote.Close()
				result, err := WithProgress(cmd, spec.progress, func() (*api.Operation, error) {
					if spec.kind == "get" {
						return remote.Operation(cmd.Context(), args[0])
					}
					return remote.SubmitOperation(cmd.Context(), api.OperationRequest{Kind: spec.kind, Abort: abort})
				})
				if err != nil {
					return connection.wrapError(err)
				}
				return printOperation(cmd.OutOrStdout(), result, raw, theme)
			},
		}
		if spec.hasAbort {
			command.Flags().BoolVarP(&abort, "abort", "a", false, "Interrupt existing connections")
		}
		root.AddCommand(command)
	}
	root.AddCommand(&cobra.Command{
		Use:          "resources",
		Short:        "Show the latest resource refresh operation and next scheduled check.",
		Example:      "  operation resources\n  operation resources --json",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
			if err != nil {
				return err
			}
			remote, err := connection.Open()
			if err != nil {
				return err
			}
			defer remote.Close()
			result, err := WithProgress(cmd, "Fetching resource refresh status...", func() (*api.ResourceRefreshStatus, error) {
				return remote.ResourceRefreshStatus(cmd.Context())
			})
			if err != nil {
				return connection.wrapError(err)
			}
			return printResourceRefreshStatus(cmd.OutOrStdout(), result, raw, theme)
		},
	})
	return root
}

func formatOperationKV(op *api.Operation, theme clitable.Theme) string {
	state := terminaltext.Compact(op.State)
	switch op.State {
	case "completed":
		state = theme.OK(state)
	case "failed":
		state = theme.Error(state)
	case "queued", "running", "canceled":
		state = theme.Warn(state)
	}
	pairs := [][2]string{
		{"ID", cmp.Or(terminaltext.Compact(op.ID), "-")},
		{"Kind", cmp.Or(terminaltext.Compact(op.Kind), "-")},
		{"State", cmp.Or(state, "-")},
	}
	if op.Trigger != "" {
		pairs = append(pairs, [2]string{"Trigger", terminaltext.Compact(op.Trigger)})
	}
	if !op.QueuedAt.IsZero() {
		pairs = append(pairs, [2]string{"Queued", op.QueuedAt.Format(time.RFC3339)})
	}
	if !op.StartedAt.IsZero() {
		pairs = append(pairs, [2]string{"Started", op.StartedAt.Format(time.RFC3339)})
	}
	if !op.FinishedAt.IsZero() {
		pairs = append(pairs, [2]string{"Finished", op.FinishedAt.Format(time.RFC3339)})
	}
	if op.Progress != "" {
		pairs = append(pairs, [2]string{"Progress", terminaltext.Compact(op.Progress)})
	}
	if op.Result != "" {
		pairs = append(pairs, [2]string{"Result", terminaltext.Compact(op.Result)})
	}
	if op.Error != "" {
		pairs = append(pairs, [2]string{"Error", theme.Error(terminaltext.Compact(op.Error))})
	}
	return theme.KV(pairs)
}

func printOperation(w io.Writer, op *api.Operation, raw bool, theme clitable.Theme) error {
	if raw {
		return WriteJSON(w, op)
	}
	_, err := fmt.Fprintln(w, formatOperationKV(op, theme))
	return err
}

func printResourceRefreshStatus(w io.Writer, status *api.ResourceRefreshStatus, raw bool, theme clitable.Theme) error {
	if raw {
		return WriteJSON(w, status)
	}
	nextCheck := theme.Dim("not scheduled")
	if !status.NextCheck.IsZero() {
		nextCheck = status.NextCheck.Format(time.RFC3339)
	}
	var output strings.Builder
	if status.Operation == nil {
		fmt.Fprintln(&output, theme.KV([][2]string{
			{"Next check", nextCheck},
			{"Last refresh", theme.Dim("none")},
		}))
	} else {
		fmt.Fprintln(&output, theme.KV([][2]string{{"Next check", nextCheck}}))
		fmt.Fprintf(&output, "\n%s\n%s\n", theme.Section("Last refresh"), formatOperationKV(status.Operation, theme))
	}
	_, err := io.WriteString(w, output.String())
	return err
}
