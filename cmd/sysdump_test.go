package cmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestAppendRoute(t *testing.T) {
	_, subnet, err := net.ParseCIDR("2001:db8::/64")
	if err != nil {
		t.Fatal(err)
	}
	output := appendRoute([]byte("Routing:\n"), netlink.Route{}, "eth0")
	output = appendRoute(output, netlink.Route{
		Dst: subnet, Gw: net.ParseIP("fe80::1"), Scope: unix.RT_SCOPE_LINK,
		Protocol: unix.RTPROT_STATIC, Type: unix.RTN_UNICAST, Flags: unix.RTNH_F_ONLINK,
	}, "eth1")
	output = appendRoute(output, netlink.Route{Scope: 1, Protocol: 255, Type: 255}, "eth2")
	want := "Routing:\n" +
		"default dev eth0\n" +
		"2001:db8::/64 via fe80::1 dev eth1 scope link proto static type unicast flags 4\n" +
		"default dev eth2 scope unknown proto unknown type unknown\n"
	if string(output) != want {
		t.Fatalf("routing dump = %q, want %q", output, want)
	}
}

func TestArchiveDirectory(t *testing.T) {
	source := t.TempDir()
	content := []byte("network status")
	if err := os.WriteFile(filepath.Join(source, "status.txt"), content, 0o644); err != nil {
		t.Fatal(err)
	}

	destination := filepath.Join(t.TempDir(), "sysdump.tar.gz")
	if err := archiveDirectory(source, destination); err != nil {
		t.Fatal(err)
	}

	file, err := os.Open(destination)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("archive permissions = %o, want 600", mode)
	}
	if err := archiveDirectory(source, destination); !errors.Is(err, os.ErrExist) {
		t.Fatalf("archive overwrite: %v, want file exists", err)
	}
	gzipReader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer gzipReader.Close()
	tarReader := tar.NewReader(gzipReader)

	if _, err := tarReader.Next(); err != nil {
		t.Fatal(err)
	}
	header, err := tarReader.Next()
	if err != nil {
		t.Fatal(err)
	}
	wantName := filepath.ToSlash(filepath.Join(filepath.Base(source), "status.txt"))
	if header.Name != wantName {
		t.Fatalf("archive entry name = %q, want %q", header.Name, wantName)
	}
	got, err := io.ReadAll(tarReader)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(content) {
		t.Fatalf("archive content = %q, want %q", got, content)
	}
}

func TestSysctlSkipsNetworkKeys(t *testing.T) {
	root, output := t.TempDir(), t.TempDir()
	for _, name := range []string{"core/netdev_rss_key", "ipv4/tcp_fastopen_key", "ipv6/conf/eth0/stable_secret"} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		// A dangling symlink makes any attempt to read the key fail.
		if err := os.Symlink("missing", path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "ipv4", "tcp_fastopen"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := dumpSysctl(root, output); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(output, "sysctl.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(strings.Fields(string(data)), " "); got != "ipv4/tcp_fastopen = 1" {
		t.Fatalf("unexpected sysctl output %q", got)
	}
}

func TestSysdumpReturnsFailure(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "absent"))
	if sysdumpCmd.RunE == nil {
		t.Fatal("sysdump does not propagate command failures")
	}
	if err := sysdumpCmd.RunE(sysdumpCmd, nil); err == nil {
		t.Fatal("sysdump succeeded without a writable temporary directory")
	}
}

func TestSysdumpPreservesPartialArchiveOnCollectorFailure(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("PATH", t.TempDir()) // The optional firewall tools are unavailable.
	var output bytes.Buffer
	err := dumpNetworkInfo(&output)
	if err == nil || !strings.Contains(err.Error(), "nftables") || !strings.Contains(err.Error(), "iptables") {
		t.Fatalf("collector failures did not reach the caller: %v", err)
	}
	archives, err := filepath.Glob(filepath.Join(dir, "dae-sysdump.*.tar.gz"))
	if err != nil || len(archives) != 1 || !strings.Contains(output.String(), filepath.Base(archives[0])) {
		t.Fatalf("partial dump was not saved: archives=%v output=%q err=%v", archives, output.String(), err)
	}
	file, err := os.Open(archives[0])
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer compressed.Close()
	archive := tar.NewReader(compressed)
	for {
		header, err := archive.Next()
		if err != nil {
			t.Fatalf("partial archive has no interface data: %v", err)
		}
		if filepath.Base(header.Name) == "interfaces.txt" && header.Size > 0 {
			break
		}
	}
}

func TestSysdumpCustomOutputAndErrorDetail(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "custom.tar.gz")
	fakeBin := t.TempDir()
	for _, name := range []string{"nft", "iptables-save", "ip6tables-save"} {
		script := filepath.Join(fakeBin, name)
		if err := os.WriteFile(script, []byte("#!/bin/sh\necho 'Operation not permitted' >&2\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", fakeBin)

	command := newSysdumpCommand()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(io.Discard)
	command.SetArgs([]string{"-o", outPath})
	err := command.Execute()
	if err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("expected collector stderr detail in error, got %v", err)
	}
	if _, statErr := os.Stat(outPath); statErr != nil {
		t.Fatalf("custom output archive missing: %v", statErr)
	}
	if !strings.Contains(output.String(), outPath) || !strings.Contains(output.String(), "(") {
		t.Fatalf("output missing path or size: %q", output.String())
	}

	// Verify sysctl.txt has no double-spaced blank lines.
	file, err := os.Open(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	foundSysctl := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Base(hdr.Name) == "sysctl.txt" {
			foundSysctl = true
			data, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte("\n\n")) {
				t.Fatalf("sysctl.txt contains double-spaced blank lines")
			}
		}
	}
	if !foundSysctl {
		t.Fatal("sysctl.txt missing from sysdump archive")
	}

	// Reject unexpected positional arguments.
	command = newSysdumpCommand()
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	command.SetArgs([]string{"extra-arg"})
	if err := command.Execute(); err == nil {
		t.Fatal("sysdump accepted unexpected positional argument")
	}

	if got := commandErrorDetail([]byte("  Error: Permission denied\nsecond line  ")); got != "Error: Permission denied second line" {
		t.Fatalf("commandErrorDetail = %q", got)
	}
}
