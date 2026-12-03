/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/dae/client/progress"
	"github.com/daeuniverse/dae/pkg/clitable"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/shirou/gopsutil/v4/net"
	"github.com/spf13/cobra"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var sysdumpCmd = newSysdumpCommand()

func newSysdumpCommand() *cobra.Command {
	var output string
	command := &cobra.Command{
		Use:   "sysdump",
		Short: "Collect system network diagnostics into a tar.gz archive.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			spinner := progress.Start(cmd.ErrOrStderr(), "Collecting system network diagnostics...")
			defer spinner.Stop()
			return dumpNetworkInfoTo(cmd.OutOrStdout(), output, spinner.Stop)
		},
	}
	command.Flags().StringVarP(&output, "output", "o", "", "Output archive path (default dae-sysdump.<timestamp>.tar.gz)")
	return command
}

func dumpNetworkInfo(out io.Writer) error {
	return dumpNetworkInfoTo(out, "", nil)
}

func dumpNetworkInfoTo(out io.Writer, tarFile string, beforePrint func()) error {
	tempDir, err := os.MkdirTemp("", "sysdump")
	if err != nil {
		return fmt.Errorf("create sysdump directory: %w", err)
	}
	defer os.RemoveAll(tempDir)

	// Preserve the available diagnostics even when one collector fails.
	collectErr := errors.Join(dumpRouting(tempDir), dumpNetInterfaces(tempDir),
		dumpSysctl("/proc/sys/net", tempDir), dumpNetfilter(tempDir), dumpIPTables(tempDir))

	if tarFile == "" {
		tarFile = fmt.Sprintf("dae-sysdump.%d.tar.gz", time.Now().Unix())
	}
	if err := archiveDirectory(tempDir, tarFile); err != nil {
		return errors.Join(collectErr, fmt.Errorf("create sysdump archive: %w", err))
	}

	if beforePrint != nil {
		beforePrint()
	}
	if info, statErr := os.Stat(tarFile); statErr == nil {
		_, err = fmt.Fprintf(out, "System network information saved to %s (%s)\n", tarFile, formatByteSize(info.Size()))
	} else {
		_, err = fmt.Fprintf(out, "System network information saved to %s\n", tarFile)
	}
	return errors.Join(collectErr, err)
}

func formatByteSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KiB", "MiB", "GiB"}
	val := float64(n)
	i := -1
	for val >= unit && i+1 < len(units) {
		val /= unit
		i++
	}
	return fmt.Sprintf("%.1f %s", val, units[i])
}

func archiveDirectory(source, destination string) error {
	output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	gzipWriter := gzip.NewWriter(output)
	tarWriter := tar.NewWriter(gzipWriter)

	err = filepath.Walk(source, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		name, err := filepath.Rel(filepath.Dir(source), path)
		if err != nil {
			return err
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(name)
		if err := tarWriter.WriteHeader(header); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}

		file, err := os.Open(path)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tarWriter, file)
		return errors.Join(copyErr, file.Close())
	})

	return errors.Join(err, tarWriter.Close(), gzipWriter.Close(), output.Close())
}

// Translate route.type enum into semantic words
func typeToString(typ int) string {
	switch typ {
	case unix.RTN_UNSPEC:
		return "unspec"
	case unix.RTN_UNICAST:
		return "unicast"
	case unix.RTN_LOCAL:
		return "local"
	case unix.RTN_BROADCAST:
		return "broadcast"
	case unix.RTN_ANYCAST:
		return "anycast"
	case unix.RTN_MULTICAST:
		return "multicast"
	case unix.RTN_BLACKHOLE:
		return "blackhole"
	case unix.RTN_UNREACHABLE:
		return "unreachable"
	case unix.RTN_PROHIBIT:
		return "prohibit"
	case unix.RTN_THROW:
		return "throw"
	case unix.RTN_NAT:
		return "nat"
	case unix.RTN_XRESOLVE:
		return "xresolve"
	default:
		return "unknown"
	}
}

func dumpRouting(outputDir string) error {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("get routing table: %w", err)
	}

	output := []byte("Routing:\n")
	var linkErrors []error
	for _, route := range routes {
		link, err := netlink.LinkByIndex(route.LinkIndex)
		if err != nil {
			linkErrors = append(linkErrors, fmt.Errorf("get routing interface %d: %w", route.LinkIndex, err))
			continue
		}
		output = appendRoute(output, route, link.Attrs().Name)
	}
	return errors.Join(errors.Join(linkErrors...), os.WriteFile(filepath.Join(outputDir, "routing.txt"), output, 0644))
}

func appendRoute(dst []byte, route netlink.Route, ifaceName string) []byte {
	if route.Dst == nil {
		dst = append(dst, "default"...)
	} else {
		dst = append(dst, route.Dst.String()...)
	}
	if route.Gw != nil {
		dst = fmt.Appendf(dst, " via %s", route.Gw)
	}
	dst = fmt.Appendf(dst, " dev %s", ifaceName)
	if route.Scope != 0 {
		dst = fmt.Appendf(dst, " scope %s", route.Scope)
	}
	if route.Protocol != 0 {
		protocol := route.Protocol.String()
		if protocol == strconv.Itoa(int(route.Protocol)) {
			protocol = "unknown"
		}
		dst = fmt.Appendf(dst, " proto %s", protocol)
	}
	if route.Type != 0 {
		dst = fmt.Appendf(dst, " type %s", typeToString(route.Type))
	}
	if route.Flags != 0 {
		dst = fmt.Appendf(dst, " flags %d", route.Flags)
	}
	return append(dst, '\n')
}

func dumpNetInterfaces(outputDir string) error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("get network interfaces: %w", err)
	}

	var buffer bytes.Buffer
	buffer.WriteString("Network Interfaces:\n")
	for _, iface := range interfaces {
		buffer.WriteString(fmt.Sprintf("Name: %s, MTU: %d, HardwareAddr: %s, Flags: %v\n",
			iface.Name, iface.MTU, iface.HardwareAddr, iface.Flags))
		for _, addr := range iface.Addrs {
			buffer.WriteString(fmt.Sprintf("  Address: %s\n", addr.Addr))
		}
	}

	return os.WriteFile(filepath.Join(outputDir, "interfaces.txt"), buffer.Bytes(), 0644)
}

func dumpSysctl(sysctlPath, outputDir string) error {
	var buffer bytes.Buffer
	var readErrors []error

	err := filepath.Walk(sysctlPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			readErrors = append(readErrors, err)
			return nil
		}

		if !info.IsDir() {
			switch info.Name() {
			case "tcp_fastopen_key", "stable_secret", "netdev_rss_key":
				return nil
			}
			value, err := os.ReadFile(path)
			if err != nil {
				readErrors = append(readErrors, err)
				return nil
			}

			relativePath := strings.TrimPrefix(path, sysctlPath+"/")
			buffer.WriteString(fmt.Sprintf("%-60s = %s\n", relativePath, strings.TrimRight(string(value), "\r\n")))
		}
		return nil
	})

	return errors.Join(err, errors.Join(readErrors...), os.WriteFile(filepath.Join(outputDir, "sysctl.txt"), buffer.Bytes(), 0644))
}

func commandErrorDetail(output []byte) string {
	return clitable.Truncate(terminaltext.Compact(string(output)), 200)
}

func dumpNetfilter(outputDir string) error {
	cmd := exec.Command("nft", "list", "ruleset")
	output, err := cmd.CombinedOutput()
	if err != nil {
		if detail := commandErrorDetail(output); detail != "" {
			return fmt.Errorf("get nftables ruleset: %w (%s)", err, detail)
		}
		return fmt.Errorf("get nftables ruleset: %w", err)
	}

	return os.WriteFile(filepath.Join(outputDir, "nftables.txt"), output, 0644)
}

func dumpIPTables(outputDir string) error {
	var errs []error
	for _, tool := range []string{"iptables", "ip6tables"} {
		output, err := exec.Command(tool+"-save", "-c").CombinedOutput()
		if err != nil {
			if detail := commandErrorDetail(output); detail != "" {
				errs = append(errs, fmt.Errorf("get %s rules: %w (%s)", tool, err, detail))
			} else {
				errs = append(errs, fmt.Errorf("get %s rules: %w", tool, err))
			}
			continue
		}
		errs = append(errs, os.WriteFile(filepath.Join(outputDir, tool+".txt"), output, 0644))
	}
	return errors.Join(errs...)
}

func init() {
	rootCmd.AddCommand(sysdumpCmd)
}
