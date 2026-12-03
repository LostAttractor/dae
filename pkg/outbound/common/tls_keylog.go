// SPDX-License-Identifier: AGPL-3.0-only

package common

import (
	"crypto/tls"
	"io"
)

type KeyLogGate interface{ KeyLogEnabled() bool }

// KeyLogWriterForHost associates a managed writer with this TLS configuration.
func KeyLogWriterForHost(w io.Writer, host string) io.Writer {
	if scoped, ok := w.(interface{ KeyLogWriterForHost(string) io.Writer }); ok {
		return scoped.KeyLogWriterForHost(host)
	}
	return w
}

// HandshakeKeyLogWriter resolves a runtime-controlled writer before TLS formats secrets.
func HandshakeKeyLogWriter(w io.Writer) io.Writer {
	if gate, ok := w.(KeyLogGate); ok && !gate.KeyLogEnabled() {
		return nil
	}
	return w
}

// HandshakeTLSConfig selects an immutable config for each connection. Both versions
// share the session cache, and switching the runtime setting does not disturb pooled connections.
func HandshakeTLSConfig(base *tls.Config) func() *tls.Config {
	if base != nil {
		if gate, ok := base.KeyLogWriter.(KeyLogGate); ok {
			off := base.Clone()
			off.KeyLogWriter = nil
			return func() *tls.Config {
				if gate.KeyLogEnabled() {
					return base
				}
				return off
			}
		}
	}
	return func() *tls.Config { return base }
}
