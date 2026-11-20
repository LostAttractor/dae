// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"os/signal"
	"syscall"

	"github.com/daeuniverse/dae/client/progress"
	"github.com/daeuniverse/dae/cmd/internal"
	"github.com/daeuniverse/dae/control"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

type spinnerLogWriter struct {
	spinner *progress.Spinner
	buf     []byte
}

func (w *spinnerLogWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		w.spinner.Println(string(w.buf[:i]))
		w.buf = w.buf[i+1:]
	}
	return len(p), nil
}

func (w *spinnerLogWriter) Flush() {
	if len(w.buf) > 0 {
		w.spinner.Println(string(w.buf))
		w.buf = nil
	}
}

func init() {
	rootCmd.AddCommand(&cobra.Command{
		Use:   "check-kernel",
		Short: "Check kernel support and privileges without starting the daemon.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			if err := internal.AutoSu(); err != nil {
				return err
			}
			ctx, cancel := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer cancel()
			spinner := progress.Start(cmd.ErrOrStderr(), "Checking kernel features...")
			if spinner.Enabled() {
				prevOut := log.StandardLogger().Out
				lw := &spinnerLogWriter{spinner: spinner}
				log.SetOutput(lw)
				defer func() {
					lw.Flush()
					log.SetOutput(prevOut)
					spinner.Stop()
				}()
			} else {
				defer spinner.Stop()
			}
			return control.CheckKernelFeatures(ctx)
		},
	})
}
