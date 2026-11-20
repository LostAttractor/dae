// SPDX-License-Identifier: AGPL-3.0-only

package https

import (
	"crypto/x509"
	"path/filepath"
	"testing"
	"time"

	localca "github.com/daeuniverse/dae/component/ca"
)

func NewTLSAuthority(t testing.TB) (*localca.Authority, *x509.CertPool) {
	t.Helper()
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	if err := localca.Generate(cert, key, "MITM integration test", time.Hour); err != nil {
		t.Fatal(err)
	}
	authority, err := localca.Load(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := localca.ReadCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return authority, roots
}
