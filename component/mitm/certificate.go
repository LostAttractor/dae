// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"crypto/sha256"
	"crypto/tls"
	"fmt"

	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/component/plugin"
	log "github.com/sirupsen/logrus"
)

// Downstream certificates identify only the intercepted ingress. Upstream TLS
// independently authenticates that ingress (or an explicitly rewritten target)
// when forwarding; selecting a local certificate has no network side effects.
func (h *Host) interceptionTLSConfig(flow plugin.Flow) *tls.Config {
	return h.interceptionTLSConfigForMeta(flow, keylog.ConnMeta{
		Host: flow.Host,
		Peer: flow.Source.String(),
	})
}

func (h *Host) interceptionTLSConfigForMeta(flow plugin.Flow, meta keylog.ConnMeta) *tls.Config {
	cfg := h.options.Authority.TLSConfig(flow.Host)
	cfg.SessionTicketsDisabled = true
	if h.options.KeyLog != nil {
		if h.options.KeyLog.LegEnabled(keylog.LegMITMDownstream) {
			cfg.KeyLogWriter = h.options.KeyLog.ConnWriter(keylog.LegMITMDownstream, meta)
		}
		// Listeners shared across multiple connections (e.g. HTTP/3) do not know
		// ConnID until ConnContext runs. Use GetConfigForClient to bind each
		// handshake's exact ConnID and observe runtime keylog toggles.
		if meta.ConnID == "" {
			base := cfg
			cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				if !h.options.KeyLog.LegEnabled(keylog.LegMITMDownstream) {
					if base.KeyLogWriter == nil {
						return nil, nil
					}
					clone := base.Clone()
					clone.GetConfigForClient = nil
					clone.KeyLogWriter = nil
					return clone, nil
				}
				connMeta := meta
				if hello != nil {
					if connID, _ := plugin.IDs(hello.Context()); connID != "" {
						connMeta.ConnID = connID
					}
					if ingress, ok := IngressMetaFromContext(hello.Context()); ok && connMeta.FlowID == 0 {
						connMeta.FlowID = ingress.FlowID
					}
				}
				clone := base.Clone()
				clone.GetConfigForClient = nil
				clone.KeyLogWriter = h.options.KeyLog.ConnWriter(keylog.LegMITMDownstream, connMeta)
				return clone, nil
			}
		}
	}
	selectCertificate := cfg.GetCertificate
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		cert, err := selectCertificate(hello)
		if err != nil || !h.options.Logger.Logger.IsLevelEnabled(log.TraceLevel) {
			return cert, err
		}
		connection, _ := plugin.IDs(hello.Context())
		fingerprint := sha256.Sum256(cert.Leaf.Raw)
		h.options.Logger.WithFields(log.Fields{
			"event": "mitm_certificate", "certificate_source": "single",
			"connection_id": connection, "host": flow.Host, "port": flow.Port,
			"certificate_id": fmt.Sprintf("%x", fingerprint[:8]),
			"dns_sans":       cert.Leaf.DNSNames, "ip_sans": cert.Leaf.IPAddresses,
		}).Trace("MITM client certificate selected")
		return cert, nil
	}
	return cfg
}
