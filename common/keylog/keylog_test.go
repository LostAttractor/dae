// SPDX-License-Identifier: AGPL-3.0-only

package keylog

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func makeValidLine(label string, randomByte byte, secretByte byte, secretLen int) string {
	var cr [32]byte
	for i := range cr {
		cr[i] = randomByte
	}
	secret := make([]byte, secretLen)
	for i := range secret {
		secret[i] = secretByte
	}
	return fmt.Sprintf("%s %s %s\n", label, hex.EncodeToString(cr[:]), hex.EncodeToString(secret))
}

func requireFileSink(t *testing.T) {
	t.Helper()
	if !fileSinkSupported {
		t.Skip("secure keylog file capture requires Unix")
	}
}

func TestDefaultsAndDisabledHotPath(t *testing.T) {
	m := New()
	defer m.Close()

	if m.Enabled() {
		t.Fatal("new manager must be disabled by default")
	}
	if m.LegEnabled(LegMITMDownstream) || m.LegEnabled(LegProxyOutbound) {
		t.Fatal("legs must be inactive when manager is disabled")
	}

	w := m.ConnWriter(LegProxyOutbound, ConnMeta{FlowID: 7, ConnID: "c-1", Outbound: "proxyA"})
	line := []byte(makeValidLine("CLIENT_RANDOM", 0xaa, 0xbb, 48))

	allocs := testing.AllocsPerRun(100, func() {
		n, err := w.Write(line)
		if err != nil || n != len(line) {
			t.Fatalf("disabled write returned (%d, %v)", n, err)
		}
	})
	if allocs != 0 {
		t.Fatalf("disabled hot-path Write allocated %.1f times, want 0", allocs)
	}
	st := m.Status()
	if st.Handshakes != 0 || st.TotalLines != 0 || m.HasFlow(7) {
		t.Fatalf("disabled manager recorded data: %+v", st)
	}

	// Nil manager safety
	var nilMgr *Manager
	if nilMgr.Enabled() || nilMgr.LegEnabled(LegProxyOutbound) || nilMgr.HasFlow(1) || nilMgr.ClientRandomForConn("x") != "" {
		t.Fatal("nil manager reported active state")
	}
	if nilMgr.ConnWriter(LegProxyOutbound, ConnMeta{}) != nil {
		t.Fatal("nil manager ConnWriter should be nil")
	}
}

func TestChangedFlowsWrap(t *testing.T) {
	m := New()
	defer m.Close()
	for id := uint64(1); id <= DefaultRingCapacity+1; id++ {
		m.noteFlowChangeLocked(id)
	}
	if _, _, complete := m.ChangedFlows(0); complete {
		t.Fatal("overwritten flow changes reported as complete")
	}
	seq, ids, complete := m.ChangedFlows(DefaultRingCapacity)
	if _, ok := ids[DefaultRingCapacity+1]; !ok || len(ids) != 1 || !complete || seq != DefaultRingCapacity+1 {
		t.Fatalf("seq=%d ids=%v complete=%t", seq, ids, complete)
	}
}

func TestNSSValidation(t *testing.T) {
	validCases := []string{
		makeValidLine("CLIENT_RANDOM", 0x01, 0x10, 48),
		makeValidLine("CLIENT_HANDSHAKE_TRAFFIC_SECRET", 0x02, 0x20, 32),
		makeValidLine("SERVER_HANDSHAKE_TRAFFIC_SECRET", 0x02, 0x21, 32),
		makeValidLine("CLIENT_TRAFFIC_SECRET_0", 0x02, 0x22, 48),
		makeValidLine("SERVER_TRAFFIC_SECRET_0", 0x02, 0x23, 48),
		makeValidLine("EXPORTER_SECRET", 0x02, 0x24, 32),
		strings.ToUpper(makeValidLine("CLIENT_RANDOM", 0xab, 0xcd, 48)),
	}
	for _, tc := range validCases {
		if !ValidateLine([]byte(tc)) {
			t.Fatalf("expected valid NSS line: %q", tc)
		}
	}

	cr64 := strings.Repeat("aa", 32)
	sec64 := strings.Repeat("bb", 32)
	invalidCases := []string{
		"",
		"\n",
		"# comment line\n",
		"CLIENT_RANDOM " + cr64 + " " + sec64, // missing newline
		"client_random " + cr64 + " " + sec64 + "\n",                     // lowercase label
		"1LABEL " + cr64 + " " + sec64 + "\n",                            // label starts with digit
		"CLIENT_RANDOM " + cr64[:62] + " " + sec64 + "\n",                // short client random
		"CLIENT_RANDOM " + cr64 + "aa " + sec64 + "\n",                   // long client random
		"CLIENT_RANDOM " + strings.Repeat("zz", 32) + " " + sec64 + "\n", // non-hex random
		"CLIENT_RANDOM " + cr64 + " abc\n",                               // odd-length secret
		"CLIENT_RANDOM " + cr64 + " gggg\n",                              // non-hex secret
		"CLIENT_RANDOM " + cr64 + " " + sec64 + " extra\n",               // extra token
		"CLIENT_RANDOM  " + cr64 + " " + sec64 + "\n",                    // double space
		"CLIENT_RANDOM " + cr64 + " " + sec64 + "\r\n",                   // CR before LF
		"CLIENT_RANDOM\t" + cr64 + "\t" + sec64 + "\n",                   // tabs
	}
	for _, tc := range invalidCases {
		if ValidateLine([]byte(tc)) {
			t.Fatalf("expected invalid NSS line to be rejected: %q", tc)
		}
	}

	m, err := NewManager(Config{RingCapacity: DefaultRingCapacity, Enabled: true, Legs: AllLegs})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	w := m.LegWriter(LegMITMUpstream)
	for _, tc := range invalidCases {
		if tc == "" {
			continue
		}
		if _, err := w.Write([]byte(tc)); err != nil {
			t.Fatalf("Write returned unexpected error on invalid line: %v", err)
		}
	}
	st := m.Status()
	if st.Handshakes != 0 || st.DroppedInvalid == 0 {
		t.Fatalf("expected invalid lines to be dropped: %+v", st)
	}
}

func TestLegFilteringAndParsing(t *testing.T) {
	mask, err := ParseLegs([]string{"mitm_downstream", "proxy-outbound", "DNS_UPSTREAM"})
	if err != nil {
		t.Fatal(err)
	}
	if mask != (LegMITMDownstream | LegProxyOutbound | LegDNSUpstream) {
		t.Fatalf("unexpected leg mask: %v", mask)
	}
	if _, err := ParseLegs([]string{"bogus"}); err == nil {
		t.Fatal("expected error for unknown leg")
	}

	m, err := NewManager(Config{RingCapacity: DefaultRingCapacity, Enabled: true, Legs: LegMITMDownstream})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	wDown := m.ConnWriter(LegMITMDownstream, ConnMeta{FlowID: 10, ConnID: "down-1"})
	wUp := m.ConnWriter(LegMITMUpstream, ConnMeta{FlowID: 11, ConnID: "up-1"})

	_, _ = wDown.Write([]byte(makeValidLine("CLIENT_RANDOM", 0x11, 0xaa, 48)))
	_, _ = wUp.Write([]byte(makeValidLine("CLIENT_RANDOM", 0x22, 0xbb, 48)))

	if !m.HasFlow(10) || m.HasFlow(11) {
		t.Fatalf("leg filter mismatch: has10=%v has11=%v", m.HasFlow(10), m.HasFlow(11))
	}

	// Re-enabling LegMITMUpstream dynamically activates existing writers without rebuild.
	if err := m.Configure(Config{RingCapacity: DefaultRingCapacity, Enabled: true, Legs: LegMITMDownstream | LegMITMUpstream}); err != nil {
		t.Fatal(err)
	}
	_, _ = wUp.Write([]byte(makeValidLine("CLIENT_RANDOM", 0x22, 0xbb, 48)))
	if !m.HasFlow(11) {
		t.Fatal("existing ConnWriter did not observe live leg enable")
	}
}

func TestFileSinkPermissionsSymlinkRejectionAndRotation(t *testing.T) {
	requireFileSink(t)
	base := t.TempDir()

	// 1. Parent directory created with 0700 and file created with 0600.
	keylogDir := filepath.Join(base, "nested", "keylog")
	keylogPath := filepath.Join(keylogDir, "sslkeylog.log")
	m, err := NewManager(Config{RingCapacity: DefaultRingCapacity,
		Enabled:    true,
		Legs:       AllLegs,
		FilePath:   keylogPath,
		MaxFileMB:  1,
		MaxBackups: 2,
		MaxAgeDays: 1,
	})
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	defer m.Close()

	dirInfo, err := os.Stat(keylogDir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("parent dir perm = %#o, want 0700", perm)
	}
	fileInfo, err := os.Stat(keylogPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("keylog file perm = %#o, want 0600", perm)
	}

	// Flush makes queued lines visible without closing the manager.
	line1 := makeValidLine("CLIENT_HANDSHAKE_TRAFFIC_SECRET", 0x33, 0x44, 32)
	_, _ = m.LegWriter(LegProxyOutbound).Write([]byte(line1))
	m.Flush()
	got, err := os.ReadFile(keylogPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != line1 {
		t.Fatalf("live file content = %q, want %q", string(got), line1)
	}

	// Rotation preserves 0600 on active file.
	m.mu.Lock()
	rotErr := m.sink.Rotate()
	m.mu.Unlock()
	if rotErr != nil {
		t.Fatalf("Rotate failed: %v", rotErr)
	}
	fileInfo, err = os.Stat(keylogPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("post-rotate keylog file perm = %#o, want 0600", perm)
	}

	// 2. Existing regular file with loose 0644 permissions is tightened to 0600.
	loosePath := filepath.Join(base, "loose.log")
	if err := os.WriteFile(loosePath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loosePath, 0o644); err != nil {
		t.Fatal(err)
	}
	m2, err := NewManager(Config{RingCapacity: DefaultRingCapacity, Enabled: true, Legs: AllLegs, FilePath: loosePath})
	if err != nil {
		t.Fatalf("open existing loose file failed: %v", err)
	}
	defer m2.Close()
	if info, err := os.Stat(loosePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("existing file perm = %#o (err=%v), want 0600", info.Mode().Perm(), err)
	}

	// 3. Symlink to existing file is rejected via O_NOFOLLOW.
	realTarget := filepath.Join(base, "real.txt")
	if err := os.WriteFile(realTarget, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkTarget := filepath.Join(base, "link.log")
	if err := os.Symlink(realTarget, symlinkTarget); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(Config{RingCapacity: DefaultRingCapacity, Enabled: true, Legs: AllLegs, FilePath: symlinkTarget}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("symlink target error = %v, want ErrSymlinkPath", err)
	}
	if content, _ := os.ReadFile(realTarget); string(content) != "untouched" {
		t.Fatal("symlink target file was modified")
	}

	// 4. Dangling symlink is rejected.
	dangling := filepath.Join(base, "dangling.log")
	if err := os.Symlink(filepath.Join(base, "nonexistent.log"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(Config{RingCapacity: DefaultRingCapacity, Enabled: true, Legs: AllLegs, FilePath: dangling}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("dangling symlink error = %v, want ErrSymlinkPath", err)
	}

	// 5. Symlink parent directory is rejected.
	realDir := filepath.Join(base, "realdir")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "linkdir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(Config{RingCapacity: DefaultRingCapacity, Enabled: true, Legs: AllLegs, FilePath: filepath.Join(linkDir, "keylog.log")}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("symlink parent error = %v, want ErrSymlinkPath", err)
	}
}

func assertAllZero(t *testing.T, buf []byte, context string) {
	t.Helper()
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("%s: byte %d was 0x%02x, expected zeroed secret memory", context, i, b)
		}
	}
}

func TestRingEvictionAndSecretZeroing(t *testing.T) {
	m, err := NewManager(Config{
		Enabled:      true,
		Legs:         AllLegs,
		RingCapacity: 2,
		RingMaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	w1 := m.ConnWriter(LegMITMDownstream, ConnMeta{FlowID: 1, ConnID: "c1"})
	w2 := m.ConnWriter(LegMITMUpstream, ConnMeta{FlowID: 2, ConnID: "c2"})
	w3 := m.ConnWriter(LegProxyOutbound, ConnMeta{FlowID: 3, ConnID: "c3"})

	_, _ = w1.Write([]byte(makeValidLine("CLIENT_RANDOM", 0x01, 0xaa, 48)))
	_, _ = w2.Write([]byte(makeValidLine("CLIENT_RANDOM", 0x02, 0xbb, 48)))

	// Grab direct references to stored secret slices to verify explicit clear().
	m.mu.RLock()
	rec1 := m.head
	secretSlice1 := rec1.Lines[0]
	rec2 := rec1.next
	secretSlice2 := rec2.Lines[0]
	m.mu.RUnlock()

	// Writing a 3rd handshake evicts handshake 1 and zeroes its secret slice.
	_, _ = w3.Write([]byte(makeValidLine("CLIENT_RANDOM", 0x03, 0xcc, 48)))

	assertAllZero(t, secretSlice1, "evicted record 1 line")
	assertAllZero(t, rec1.ClientRandom[:], "evicted record 1 client random")
	if m.HasFlow(1) {
		t.Fatal("evicted flow 1 still indexed")
	}
	if m.ClientRandomForConn("c1") != "" {
		t.Fatal("evicted conn c1 still indexed")
	}
	if !m.HasFlow(2) || !m.HasFlow(3) {
		t.Fatal("retained flows 2 and 3 missing")
	}
	if st := m.Status(); st.Handshakes != 2 || st.Evicted != 1 {
		t.Fatalf("unexpected ring status after eviction: %+v", st)
	}

	// Grab record 3 slice before testing disable-with-purge.
	m.mu.RLock()
	secretSlice3 := m.tail.Lines[0]
	m.mu.RUnlock()

	if err := m.Configure(Config{Enabled: false, PurgeOnDisable: true}); err != nil {
		t.Fatal(err)
	}
	assertAllZero(t, secretSlice2, "disable-purge record 2 line")
	assertAllZero(t, secretSlice3, "disable-purge record 3 line")
	if m.HasFlow(2) || m.HasFlow(3) || m.Status().Handshakes != 0 || m.Status().RingBytes != 0 {
		t.Fatalf("disable-purge left records behind: %+v", m.Status())
	}

	// Test byte-budget eviction + Close() zeroing.
	line := makeValidLine("CLIENT_RANDOM", 0x04, 0xdd, 48)
	if err := m.Configure(Config{
		Enabled:      true,
		Legs:         AllLegs,
		RingCapacity: 100,
		RingMaxBytes: int64(len(line) * 2),
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = m.ConnWriter(LegProxyOutbound, ConnMeta{FlowID: 4}).Write([]byte(makeValidLine("CLIENT_RANDOM", 0x04, 0xdd, 48)))
	_, _ = m.ConnWriter(LegProxyOutbound, ConnMeta{FlowID: 5}).Write([]byte(makeValidLine("CLIENT_RANDOM", 0x05, 0xee, 48)))
	m.mu.RLock()
	slice4 := m.head.Lines[0]
	slice5 := m.tail.Lines[0]
	m.mu.RUnlock()

	_, _ = m.ConnWriter(LegProxyOutbound, ConnMeta{FlowID: 6}).Write([]byte(makeValidLine("CLIENT_RANDOM", 0x06, 0xff, 48)))
	assertAllZero(t, slice4, "byte-budget evicted slice4")
	if m.HasFlow(4) || !m.HasFlow(5) || !m.HasFlow(6) {
		t.Fatal("byte-budget eviction did not evict oldest record")
	}

	m.mu.RLock()
	slice6 := m.tail.Lines[0]
	m.mu.RUnlock()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	assertAllZero(t, slice5, "close zeroed slice5")
	assertAllZero(t, slice6, "close zeroed slice6")
}

func TestExportFiltersAndDeduplication(t *testing.T) {
	m, err := NewManager(Config{RingCapacity: DefaultRingCapacity, Enabled: true, Legs: AllLegs})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	l1a := makeValidLine("CLIENT_HANDSHAKE_TRAFFIC_SECRET", 0x10, 0x01, 32)
	l1b := makeValidLine("SERVER_HANDSHAKE_TRAFFIC_SECRET", 0x10, 0x02, 32)
	l2 := makeValidLine("CLIENT_RANDOM", 0x20, 0x03, 48)

	var afterFirst time.Time
	synctest.Test(t, func(*testing.T) {
		w1 := m.ConnWriter(LegMITMDownstream, ConnMeta{FlowID: 100, ConnID: "conn-100"})
		// Multi-line write + duplicate write
		_, _ = w1.Write([]byte(l1a + l1b + l1a))

		time.Sleep(time.Second)
		afterFirst = time.Now()

		w2 := m.ConnWriter(LegDNSUpstream, ConnMeta{FlowID: 200, ConnID: "conn-200"})
		_, _ = w2.Write([]byte(l2))
	})

	if got := m.ClientRandomForConn("conn-100"); got != strings.Repeat("10", 32) {
		t.Fatalf("ClientRandomForConn = %q", got)
	}
	if got := m.ClientRandomForFlow(200); got != strings.Repeat("20", 32) {
		t.Fatalf("ClientRandomForFlow = %q", got)
	}

	// Filter by FlowID (must not duplicate l1a)
	flowBytes := m.Export(ExportFilter{FlowID: 100})
	if len(flowBytes) != cap(flowBytes) {
		t.Fatalf("filtered export allocated %d bytes for %d bytes of output", cap(flowBytes), len(flowBytes))
	}
	expFlow := string(flowBytes)
	wantFlow := exportHeader + l1a + l1b
	if expFlow != wantFlow {
		t.Fatalf("Export(FlowID=100) =\n%s\nwant:\n%s", expFlow, wantFlow)
	}

	// Filter by ClientRandom (case-insensitive)
	expCR := string(m.Export(ExportFilter{ClientRandom: strings.ToUpper(strings.Repeat("20", 32))}))
	if expCR != exportHeader+l2 {
		t.Fatalf("Export(ClientRandom) =\n%s", expCR)
	}

	// Filter by Leg
	expLeg := string(m.Export(ExportFilter{Leg: LegDNSUpstream}))
	if expLeg != exportHeader+l2 {
		t.Fatalf("Export(Leg=DNS) =\n%s", expLeg)
	}

	// Filter by Since
	expSince := string(m.Export(ExportFilter{Since: afterFirst}))
	if expSince != exportHeader+l2 {
		t.Fatalf("Export(Since) =\n%s", expSince)
	}

	// Filter by ConnID
	expConn := string(m.Export(ExportFilter{ConnID: "conn-100"}))
	if expConn != wantFlow {
		t.Fatalf("Export(ConnID) =\n%s", expConn)
	}
}

func TestConcurrentWritesAndConfigToggles(t *testing.T) {
	var filePath string
	if fileSinkSupported {
		filePath = filepath.Join(t.TempDir(), "concurrent.log")
	}
	m, err := NewManager(Config{
		Enabled:      true,
		Legs:         AllLegs,
		FilePath:     filePath,
		RingCapacity: 64,
		RingMaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			w := m.ConnWriter(LegProxyOutbound, ConnMeta{
				FlowID:   uint64(id + 1),
				ConnID:   fmt.Sprintf("conn-%d", id),
				Outbound: "node-1",
			})
			for i := range 50 {
				rb := byte((id*50 + i) & 0xff)
				_, _ = w.Write([]byte(makeValidLine("CLIENT_RANDOM", rb, byte(i), 48)))
			}
		}(g)
	}

	// Concurrent readers and toggles
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 40 {
			_ = m.Status()
			_ = m.Export(ExportFilter{Leg: LegProxyOutbound})
			_ = m.HasFlow(1)
			_ = m.ClientRandomForConn("conn-1")
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 10 {
			_ = m.Configure(Config{
				Enabled:      i%2 == 0,
				Legs:         AllLegs,
				FilePath:     filePath,
				RingCapacity: 64,
				RingMaxBytes: 1 << 20,
			})
		}
		m.Clear()
	}()

	wg.Wait()
}

func generateSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestRealCryptoTLSHandshakeProducesWiresharkKeylog(t *testing.T) {
	cert := generateSelfSignedCert(t)
	var filePath string
	if fileSinkSupported {
		filePath = filepath.Join(t.TempDir(), "keylog", "tls.log")
	}

	m, err := NewManager(Config{RingCapacity: DefaultRingCapacity,
		Enabled:  true,
		Legs:     AllLegs,
		FilePath: filePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	for _, tc := range []struct {
		name         string
		version      uint16
		flowID       uint64
		connID       string
		wantPrefixes []string
	}{
		{
			name:         "TLS13",
			version:      tls.VersionTLS13,
			flowID:       1001,
			connID:       "tls13-conn",
			wantPrefixes: []string{"CLIENT_HANDSHAKE_TRAFFIC_SECRET ", "SERVER_HANDSHAKE_TRAFFIC_SECRET ", "CLIENT_TRAFFIC_SECRET_0 ", "SERVER_TRAFFIC_SECRET_0 "},
		},
		{
			name:         "TLS12",
			version:      tls.VersionTLS12,
			flowID:       1002,
			connID:       "tls12-conn",
			wantPrefixes: []string{"CLIENT_RANDOM "},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()

			errCh := make(chan error, 1)
			go func() {
				srv := tls.Server(serverConn, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tc.version,
					MaxVersion:   tc.version,
				})
				if err := srv.Handshake(); err != nil {
					errCh <- err
					return
				}
				var buf [4]byte
				_, _ = io.ReadFull(srv, buf[:])
				_, _ = srv.Write([]byte("pong"))
				errCh <- nil
			}()

			cli := tls.Client(clientConn, &tls.Config{
				ServerName:         "localhost",
				InsecureSkipVerify: true,
				MinVersion:         tc.version,
				MaxVersion:         tc.version,
				KeyLogWriter: m.ConnWriter(LegProxyOutbound, ConnMeta{
					FlowID:   tc.flowID,
					ConnID:   tc.connID,
					Host:     "localhost",
					Outbound: "test-node",
				}),
			})
			if err := cli.Handshake(); err != nil {
				t.Fatalf("client handshake failed: %v", err)
			}
			if _, err := cli.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			var reply [4]byte
			if _, err := io.ReadFull(cli, reply[:]); err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("server handshake failed: %v", err)
			}

			if !m.HasFlow(tc.flowID) {
				t.Fatalf("expected HasFlow(%d) == true", tc.flowID)
			}
			cr := m.ClientRandomForConn(tc.connID)
			if len(cr) != 64 {
				t.Fatalf("expected 64-hex ClientRandom, got %q", cr)
			}

			exported := string(m.Export(ExportFilter{FlowID: tc.flowID}))
			for _, prefix := range tc.wantPrefixes {
				if !strings.Contains(exported, prefix+cr+" ") {
					t.Fatalf("export missing %q for client random %s:\n%s", prefix, cr, exported)
				}
			}
			for _, line := range strings.Split(strings.TrimSpace(exported), "\n") {
				if strings.HasPrefix(line, "#") {
					continue
				}
				if !ValidateLine([]byte(line + "\n")) {
					t.Fatalf("exported line failed NSS validation: %q", line)
				}
			}
		})
	}

	if !fileSinkSupported {
		return
	}
	// Verify the rotating file sink also received valid NSS lines for both handshakes.
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}
	rawFile, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rawFile, []byte("CLIENT_TRAFFIC_SECRET_0 ")) || !bytes.Contains(rawFile, []byte("CLIENT_RANDOM ")) {
		t.Fatalf("file sink missing expected TLS 1.3 / TLS 1.2 keylog entries:\n%s", string(rawFile))
	}
}

func TestClientRandomForConnLegPrefersRequestedLeg(t *testing.T) {
	m, err := NewManager(Config{RingCapacity: DefaultRingCapacity, Enabled: true, Legs: AllLegs})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	downWriter := m.ConnWriter(LegMITMDownstream, ConnMeta{FlowID: 42, ConnID: "conn-42"})
	upWriter := m.ConnWriter(LegMITMUpstream, ConnMeta{FlowID: 42, ConnID: "conn-42"})

	_, _ = downWriter.Write([]byte(makeValidLine("CLIENT_TRAFFIC_SECRET_0", 0x11, 0xaa, 32)))
	_, _ = upWriter.Write([]byte(makeValidLine("CLIENT_TRAFFIC_SECRET_0", 0x22, 0xbb, 32)))

	wantDown := strings.Repeat("11", 32)
	wantUp := strings.Repeat("22", 32)

	if got := m.ClientRandomForConnLeg("conn-42", LegMITMDownstream); got != wantDown {
		t.Fatalf("ClientRandomForConnLeg(downstream) = %q, want %q", got, wantDown)
	}
	if got := m.ClientRandomForConnLeg("conn-42", LegMITMUpstream); got != wantUp {
		t.Fatalf("ClientRandomForConnLeg(upstream) = %q, want %q", got, wantUp)
	}
	// Missing leg falls back to newest handshake on connID.
	if got := m.ClientRandomForConnLeg("conn-42", LegDNSUpstream); got != wantUp {
		t.Fatalf("ClientRandomForConnLeg(fallback) = %q, want %q", got, wantUp)
	}
}

func TestPluginKeyLogFuncAndHasFlowFastPaths(t *testing.T) {
	m := New()
	defer m.Close()

	fn := m.PluginKeyLogFunc()
	if got := fn("dns_upstream"); got != nil {
		t.Fatalf("disabled PluginKeyLogFunc returned non-nil writer: %T", got)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		if fn("dns_upstream") != nil {
			t.Fatal("expected nil")
		}
		if m.HasFlow(999) {
			t.Fatal("expected false")
		}
	}); allocs != 0 {
		t.Fatalf("disabled PluginKeyLogFunc/HasFlow allocated %.1f times, want 0", allocs)
	}

	// Enabled without LegDNSUpstream still returns nil.
	if err := m.Configure(Config{RingCapacity: DefaultRingCapacity, Enabled: true, Legs: DefaultLegs}); err != nil {
		t.Fatal(err)
	}
	if got := fn("dns_upstream"); got != nil {
		t.Fatalf("PluginKeyLogFunc with dns_upstream off returned %T", got)
	}

	// Enabling LegDNSUpstream returns reusable singleton writer with 0 allocs.
	if err := m.Configure(Config{RingCapacity: DefaultRingCapacity, Enabled: true, Legs: AllLegs}); err != nil {
		t.Fatal(err)
	}
	w1 := fn("dns_upstream")
	w2 := fn("dns_upstream")
	if w1 == nil || w1 != w2 {
		t.Fatalf("expected reusable singleton LegWriter, got %p vs %p", w1, w2)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		if fn("dns_upstream") == nil {
			t.Fatal("expected non-nil writer")
		}
	}); allocs != 0 {
		t.Fatalf("enabled PluginKeyLogFunc allocated %.1f times, want 0", allocs)
	}
}

func TestFileSinkNestedSymlinkAndRotationPruning(t *testing.T) {
	requireFileSink(t)
	base := t.TempDir()

	// Nested symlink ancestor (linkDir/sub/keylog.log) is rejected.
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "symlink-parent")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(Config{RingCapacity: DefaultRingCapacity,
		Enabled:  true,
		Legs:     AllLegs,
		FilePath: filepath.Join(linkDir, "nested", "keylog.log"),
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("nested symlink ancestor error = %v, want ErrSymlinkPath", err)
	}
	if err := os.Mkdir(filepath.Join(realDir, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		_, err := NewManager(Config{Enabled: enabled, Legs: AllLegs, FilePath: filepath.Join(linkDir, "nested", "keylog.log")})
		if !errors.Is(err, ErrSymlinkPath) {
			t.Fatalf("existing parent below a symlink with enabled=%t returned %v", enabled, err)
		}
	}

	// Automatic size rotation preserves 0600 and prunes backups beyond MaxBackups.
	rotDir := filepath.Join(base, "rot")
	rotPath := filepath.Join(rotDir, "sslkeylog.log")
	sink, err := prepareSecureRotatingSink(rotPath, true)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	sink.configure(Config{Enabled: true, Legs: AllLegs, MaxFileMB: 1, MaxBackups: 2, MaxAgeDays: 1})
	// Lower threshold directly for fast unit test of auto-rotation + backup pruning.
	sink.maxBytes = 120

	for i := range 6 {
		line := []byte(makeValidLine("CLIENT_RANDOM", byte(i+1), byte(i+0x10), 48))
		if _, err := sink.Write(line); err != nil {
			t.Fatalf("Write %d failed: %v", i, err)
		}
		info, statErr := os.Stat(rotPath)
		if statErr != nil {
			t.Fatalf("stat after write %d: %v", i, statErr)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("perm after write %d = %#o, want 0600", i, perm)
		}
	}

	entries, err := os.ReadDir(rotDir)
	if err != nil {
		t.Fatal(err)
	}
	backups := 0
	for _, e := range entries {
		if e.Name() != "sslkeylog.log" {
			backups++
			info, err := e.Info()
			if err != nil {
				t.Fatal(err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("backup %s perm = %#o, want 0600", e.Name(), perm)
			}
		}
	}
	if backups > 2 {
		t.Fatalf("found %d rotated backups, want <= 2", backups)
	}
}

func TestKeylogRetentionWhileDisabled(t *testing.T) {
	requireFileSink(t)
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "sslkeylog.log")
		now := time.Now().UTC()
		expired := filepath.Join(dir, "sslkeylog-"+now.Add(-48*time.Hour).Format(backupTimeLayout)+"-1.log")
		pending := filepath.Join(dir, "sslkeylog-"+now.Add(-23*time.Hour).Format(backupTimeLayout)+"-1.log")
		unrelated := filepath.Join(dir, "sslkeylog-notes.log")
		for _, path := range []string{expired, pending, unrelated} {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		m, err := NewManager(Config{FilePath: path, MaxBackups: 2, MaxAgeDays: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		if _, err := os.Stat(expired); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expired backup remains after configuration: %v", err)
		}
		if _, err := os.Stat(pending); err != nil {
			t.Fatalf("unexpired backup was removed: %v", err)
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		if _, err := os.Stat(pending); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("idle backup did not expire: %v", err)
		}
		if m.Status().FileActive {
			t.Fatal("file capture enabled while pruning disabled keylog backups")
		}
		if _, err := m.sink.Write([]byte("late writer")); !errors.Is(err, errSinkClosed) {
			t.Fatalf("inactive file sink accepted a late write: %v", err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("configured an inactive log file: %v", err)
		}
		if _, err := os.Stat(unrelated); err != nil {
			t.Fatal(err)
		}
	})
}

func TestManagerFlowSummaryMetadataOnly(t *testing.T) {
	var nilMgr *Manager
	if got := nilMgr.FlowSummary(1); got.Available || got.HandshakeCount != 0 {
		t.Fatalf("nil FlowSummary = %+v", got)
	}

	m, err := NewManager(Config{RingCapacity: DefaultRingCapacity, Enabled: true, Legs: AllLegs})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	if got := m.FlowSummary(42); got.Available || got.HandshakeCount != 0 {
		t.Fatalf("empty FlowSummary = %+v", got)
	}

	w1 := m.ConnWriter(LegMITMDownstream, ConnMeta{FlowID: 42, ConnID: "c1"})
	w2 := m.ConnWriter(LegProxyOutbound, ConnMeta{FlowID: 42, ConnID: "c2"})
	secret1 := makeValidLine("CLIENT_TRAFFIC_SECRET_0", 0x11, 0xaa, 32)
	secret2 := makeValidLine("SERVER_TRAFFIC_SECRET_0", 0x11, 0xbb, 32)
	secret3 := makeValidLine("CLIENT_RANDOM", 0x22, 0xcc, 48)
	_, _ = w1.Write([]byte(secret1 + secret2))
	_, _ = w2.Write([]byte(secret3))

	summary := m.FlowSummary(42)
	if !summary.Available || summary.HandshakeCount != 2 {
		t.Fatalf("FlowSummary = %+v, want Available=true HandshakeCount=2", summary)
	}
	wantLegs := []string{"mitm_downstream", "proxy_outbound"}
	if strings.Join(summary.Legs, ",") != strings.Join(wantLegs, ",") {
		t.Fatalf("Legs = %v, want %v", summary.Legs, wantLegs)
	}
	wantCRs := []string{strings.Repeat("11", 32), strings.Repeat("22", 32)}
	if strings.Join(summary.ClientRandoms, ",") != strings.Join(wantCRs, ",") {
		t.Fatalf("ClientRandoms = %v, want %v", summary.ClientRandoms, wantCRs)
	}
	for _, cr := range summary.ClientRandoms {
		if strings.Contains(cr, "aa") || strings.Contains(cr, "bb") || strings.Contains(cr, "cc") {
			t.Fatalf("secret material leaked into ClientRandoms: %q", cr)
		}
	}
}

func TestKeyLogZeroRetentionAndUnrelatedFiles(t *testing.T) {
	requireFileSink(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "sslkeylog.log")
	m, err := NewManager(Config{Enabled: true, Legs: DefaultLegs, FilePath: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	notes := filepath.Join(dir, "sslkeylog-notes.log")
	if err := os.WriteFile(notes, []byte("operator notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	writer := m.LegWriter(LegMITMUpstream)
	line := makeValidLine("CLIENT_RANDOM", 1, 2, 48)
	_, _ = io.WriteString(writer, line)
	m.Flush()
	if err := m.sink.Rotate(); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(writer, line)
	m.Flush()
	if got := m.Export(ExportFilter{}); string(got) != exportHeader {
		t.Fatalf("zero-capacity ring retained keys: %q", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("zero backups should leave only active log and notes: %v, %v", entries, err)
	}
	if got, err := os.ReadFile(notes); err != nil || string(got) != "operator notes" {
		t.Fatalf("unrelated notes changed: %q, %v", got, err)
	}
}
