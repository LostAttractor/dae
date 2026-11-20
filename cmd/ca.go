// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/daeuniverse/dae/client/cli"
	"github.com/daeuniverse/dae/common"
	localca "github.com/daeuniverse/dae/component/ca"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

type caInfoJSON struct {
	Name      string    `json:"name"`
	Serial    string    `json:"serial"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Status    string    `json:"status"`
	SHA256    string    `json:"sha256"`
}

func newCACommand() *cobra.Command {
	var certPath, keyPath string
	ca := &cobra.Command{Use: "ca", Short: "Generate, inspect and export the local CA shared by API HTTPS and MITM."}
	caDir := filepath.Join(common.CacheDirectory(), localca.ManagedDirectory)
	defaultCert, defaultKey := localca.ManagedPaths(caDir)
	ca.PersistentFlags().StringVar(&certPath, "cert", defaultCert, "CA certificate path (PEM or DER; default under DAE_LOCATION_CACHE or /var/lib/dae)")
	ca.PersistentFlags().StringVar(&keyPath, "key", defaultKey, "CA private key path (PEM; default under DAE_LOCATION_CACHE or /var/lib/dae)")
	_ = ca.MarkPersistentFlagFilename("cert", "pem", "crt", "cer", "der")
	_ = ca.MarkPersistentFlagFilename("key", "key", "pem")

	var commonName string
	var validDays int
	generate := &cobra.Command{
		Use: "generate", Short: "Create a CA without overwriting existing files.", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if validDays < 1 || validDays > 36500 {
				return fmt.Errorf("--valid-days must be between 1 and 36500")
			}
			explicitCert, explicitKey := cmd.Flags().Changed("cert"), cmd.Flags().Changed("key")
			if explicitCert != explicitKey {
				return fmt.Errorf("generate requires both --cert and --key when selecting explicit paths")
			}
			cmd.SilenceUsage = true
			var err error
			validity := time.Duration(validDays) * 24 * time.Hour
			if !explicitCert && !explicitKey {
				err = localca.Initialize(caDir, commonName, validity)
			} else {
				err = localca.Generate(certPath, keyPath, commonName, validity)
			}
			if err != nil {
				return err
			}
			cert, err := localca.ReadCertificate(certPath)
			if err != nil {
				return err
			}
			theme, _ := clitable.NewTheme(cmd.OutOrStdout(), "auto")
			cmd.Printf("Created CA certificate: %s\nPrivate key: %s (keep on the dae host)\n", certPath, keyPath)
			return printCAInfo(cmd.OutOrStdout(), cert, theme)
		},
	}
	generate.Flags().StringVar(&commonName, "name", localca.DefaultName, "CA display name")
	generate.Flags().IntVar(&validDays, "valid-days", 3650, "CA validity in days")
	ca.AddCommand(generate)

	var raw bool
	var colorMode string
	info := &cobra.Command{
		Use: "info", Short: "Inspect the public CA and its SHA-256 fingerprint.", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			theme, err := clitable.NewTheme(cmd.OutOrStdout(), colorMode)
			if err != nil {
				return err
			}
			cmd.SilenceUsage = true
			cert, err := readLocalCA(certPath, !cmd.Flags().Changed("cert"))
			if err != nil {
				return err
			}
			if raw {
				status, _ := caValidity(cert, time.Now())
				payload := caInfoJSON{
					Name:      cert.Subject.CommonName,
					Serial:    cert.SerialNumber.Text(16),
					NotBefore: cert.NotBefore,
					NotAfter:  cert.NotAfter,
					Status:    status,
					SHA256:    localca.Fingerprint(cert),
				}
				return cli.WriteJSON(cmd.OutOrStdout(), payload)
			}
			return printCAInfo(cmd.OutOrStdout(), cert, theme)
		},
	}
	info.Flags().BoolVar(&raw, "json", false, "Print CA metadata as JSON")
	cli.BindColorFlag(info, &colorMode)
	ca.AddCommand(info)

	var format, output string
	export := &cobra.Command{
		Use: "export", Short: "Export the public CA as PEM, DER/CER or an iOS profile.", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			normalized := strings.ToLower(strings.TrimSpace(format))
			switch normalized {
			case "pem", "der", "cer", "mobileconfig":
			default:
				return fmt.Errorf("unknown format %q (use pem, der, cer or mobileconfig)", format)
			}
			cmd.SilenceUsage = true
			if (normalized == "der" || normalized == "cer") && output == "-" && isTerminalWriter(cmd.OutOrStdout()) {
				return errors.New("refusing to write binary DER certificate to a terminal; pass -o <file> or redirect stdout")
			}
			cert, err := readLocalCA(certPath, !cmd.Flags().Changed("cert"))
			if err != nil {
				return err
			}
			var data []byte
			switch normalized {
			case "pem":
				data = localca.CertificatePEM(cert)
			case "der", "cer":
				data = cert.Raw
			case "mobileconfig":
				data = localca.MobileConfig(cert)
			}
			if output == "-" {
				_, err = cmd.OutOrStdout().Write(data)
				return err
			}
			f, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
			if err != nil {
				return err
			}
			_, err = f.Write(data)
			if closeErr := f.Close(); err == nil {
				err = closeErr
			}
			if err != nil {
				_ = os.Remove(output)
				return err
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Exported CA certificate (%s) to %s\n", normalized, output)
			return nil
		},
	}
	export.Flags().StringVar(&format, "format", "pem", "Export format: pem, der, cer, or mobileconfig")
	export.Flags().StringVarP(&output, "output", "o", "-", "New output file, or - for stdout")
	_ = export.RegisterFlagCompletionFunc("format", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return []string{"pem", "der", "cer", "mobileconfig"}, cobra.ShellCompDirectiveNoFileComp
	})
	ca.AddCommand(export)
	return ca
}

func readLocalCA(certPath string, isDefault bool) (*x509.Certificate, error) {
	cert, err := localca.ReadCertificate(certPath)
	if err != nil && isDefault && errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w (run 'dae ca generate' to create one)", err)
	}
	return cert, err
}

func isTerminalWriter(w io.Writer) bool {
	if fd, ok := w.(interface{ Fd() uintptr }); ok {
		return term.IsTerminal(int(fd.Fd()))
	}
	return false
}

func caValidity(cert *x509.Certificate, now time.Time) (status, detail string) {
	if now.Before(cert.NotBefore) {
		return "not yet valid", fmt.Sprintf("not yet valid (starts in %s)", formatValidityDelta(cert.NotBefore.Sub(now)))
	}
	if !now.Before(cert.NotAfter) {
		return "expired", fmt.Sprintf("expired (%s ago)", formatValidityDelta(now.Sub(cert.NotAfter)))
	}
	return "valid", fmt.Sprintf("valid (%s remaining)", formatValidityDelta(cert.NotAfter.Sub(now)))
}

func formatValidityDelta(d time.Duration) string {
	if d < time.Minute {
		return "<1m"
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}

func printCAInfo(w io.Writer, cert *x509.Certificate, theme clitable.Theme) error {
	now := time.Now()
	status, detail := caValidity(cert, now)
	switch {
	case status == "expired":
		detail = theme.Error(detail)
	case status == "not yet valid" || cert.NotAfter.Sub(now) < 30*24*time.Hour:
		detail = theme.Warn(detail)
	default:
		detail = theme.OK(detail)
	}
	_, err := fmt.Fprintln(w, theme.KV([][2]string{
		{"Name", cert.Subject.CommonName},
		{"Status", detail},
		{"Not before", cert.NotBefore.Format(time.RFC3339)},
		{"Not after", cert.NotAfter.Format(time.RFC3339)},
		{"Serial", cert.SerialNumber.Text(16)},
		{"SHA-256", localca.Fingerprint(cert)},
	}))
	return err
}
