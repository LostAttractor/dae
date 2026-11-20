// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/daeuniverse/dae/cmd/internal"
	"github.com/daeuniverse/dae/common/resource"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/internal/daemon"
	"github.com/daeuniverse/dae/pkg/logger"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"gopkg.in/natefinch/lumberjack.v2"
)

func init() {
	log.SetFormatter(logger.NewTextFormatter(false))
}

var (
	cfgFile           string
	logFile           string
	logFileMaxSize    int
	logFileMaxBackups int
	disableTimestamp  bool
	disableAuthSudo   bool
)

// commandArguments passes the effective scalar flags to a new process.
func commandArguments(cmd *cobra.Command) []string {
	args := []string{cmd.Name()}
	cmd.Flags().Visit(func(flag *pflag.Flag) {
		args = append(args, "--"+flag.Name+"="+flag.Value.String())
	})
	return args
}

func newRunCommand(definitions map[string]plugin.Definition) *cobra.Command {
	runCmd := &cobra.Command{
		Use:   "run",
		Short: "Run the dae daemon in the foreground.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) (runErr error) {
			if cfgFile == "" {
				return errors.New("argument --config or -c is required")
			}
			if logFileMaxSize < 0 {
				return errors.New("--logfile-maxsize must be non-negative")
			}
			if logFileMaxBackups < 0 {
				return errors.New("--logfile-maxbackups must be non-negative")
			}
			cmd.SilenceUsage = true
			log.SetFormatter(logger.NewTextFormatter(disableTimestamp))
			if disableAuthSudo && os.Geteuid() != 0 {
				return errors.New("auto-sudo is disabled and current user is not root")
			}
			// Require "sudo" if necessary.
			if !disableAuthSudo {
				if err := internal.AutoSu(); err != nil {
					return err
				}
			}
			startup, err := daemon.OpenStartup()
			if err != nil {
				return err
			}
			defer startup.Close()
			defer func() { startup.ReportInitializationError(runErr) }()
			startup.MirrorLogs()
			if handled, err := startup.Preflight(cfgFile, definitions); handled || err != nil {
				return err
			}

			var conf *config.Config
			var includes []string
			if startup.Resuming() {
				conf, includes, err = config.LoadContext(startup.InitializationContext(), cfgFile)
			} else {
				conf, includes, err = loadConfig(startup.Context(), cmd, &cfgFile)
			}
			if err != nil {
				return fmt.Errorf("read config: %w", err)
			}
			// AutoSu has returned in the final privileged process. Install the
			// process-global resolver before constructors can resolve hostnames.
			resolver, err := daemon.InstallDefaultResolver(conf.Global.SoMarkFromDae, conf.Global.DNSResolver)
			if err != nil {
				return fmt.Errorf("configure marked resolver: %w", err)
			}
			var logOpts *lumberjack.Logger
			if logFile != "" {
				logOpts = &lumberjack.Logger{
					Filename:   logFile,
					MaxSize:    logFileMaxSize,
					MaxAge:     0,
					MaxBackups: logFileMaxBackups,
					LocalTime:  true,
					Compress:   true,
				}
			}
			logger.SetLogger(conf.Global.LogLevel, disableTimestamp, logOpts)
			startup.MirrorLogs()

			log.WithField("files", includes).Debug("Loaded configuration files")
			err = daemon.Run(conf, []string{filepath.Dir(cfgFile)}, definitions, resolver, daemon.Options{
				ConfigFile: cfgFile, Version: Version, DisableTimestamp: disableTimestamp,
				LaunchArgs: commandArguments(cmd), Startup: startup,
			})
			if err != nil {
				startup.ReportInitializationError(err)
				// Let Cobra report the error if the configured log level hides it.
				cmd.SilenceErrors = log.IsLevelEnabled(log.ErrorLevel)
				err = resource.RedactError(err)
				log.WithError(err).Error("Daemon stopped with an error")
			}
			return err
		},
	}
	runCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "Path to dae configuration file (required)")
	runCmd.PersistentFlags().StringVar(&logFile, "logfile", "", "Log file path (empty writes to stderr)")
	runCmd.PersistentFlags().IntVar(&logFileMaxSize, "logfile-maxsize", 30, "Maximum log file size in MiB before rotation")
	runCmd.PersistentFlags().IntVar(&logFileMaxBackups, "logfile-maxbackups", 3, "Maximum number of rotated log files to retain")
	runCmd.PersistentFlags().BoolVar(&disableTimestamp, "disable-timestamp", false, "Omit timestamps from log output")
	runCmd.PersistentFlags().BoolVar(&disableAuthSudo, "disable-sudo", false, "Disable automatic privilege elevation (requires root or required capabilities)")
	_ = runCmd.MarkPersistentFlagFilename("config", "dae")
	return runCmd
}
