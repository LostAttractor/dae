package tls

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"

	outboundcommon "github.com/daeuniverse/dae/pkg/outbound/common"
	"github.com/daeuniverse/dae/pkg/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	utls "github.com/refraction-networking/utls"
)

// Tls is a base Tls struct
type Tls struct {
	ParentDialer    netproxy.Dialer
	addr            string
	tlsImplentation string
	utlsImitate     string
	passthroughUdp  bool
	fragment        *FragmentConfig

	tlsConfig  func() *tls.Config
	utlsConfig *utls.Config
}

type TLSConfig struct {
	Host           string
	Sni            string
	Alpn           string
	PassthroughUdp bool

	AllowInsecure bool
}

// NewTls returns a Tls infra.
func (s *TLSConfig) Build(option *dialer.ExtraOption, upstream dialer.Upstream) (netproxy.Layer, error) {
	t := &Tls{
		ParentDialer:    upstream,
		addr:            s.Host,
		tlsImplentation: option.TlsImplementation,
		utlsImitate:     option.UtlsImitate,
		passthroughUdp:  s.PassthroughUdp,
	}
	if s.Sni == "" {
		host, _, err := net.SplitHostPort(s.Host)
		if err != nil {
			return netproxy.Layer{}, err
		}
		s.Sni = host
	}
	config := &tls.Config{
		ServerName:         s.Sni,
		InsecureSkipVerify: s.AllowInsecure || option.AllowInsecure,
		ClientSessionCache: tls.NewLRUClientSessionCache(8),
		KeyLogWriter:       outboundcommon.KeyLogWriterForHost(option.KeyLogWriter, s.Sni),
	}
	if len(s.Alpn) > 0 {
		config.NextProtos = strings.Split(s.Alpn, ",")
	}
	t.tlsConfig = outboundcommon.HandshakeTLSConfig(config)
	if t.tlsImplentation == "utls" {
		t.utlsConfig = uTLSConfigFromTLSConfig(config)
		t.utlsConfig.ClientSessionCache = utls.NewLRUClientSessionCache(8)
	}

	if option.TlsFragment {
		var err error
		t.fragment, err = ParseFragmentConfig(option.TlsFragmentLength, option.TlsFragmentInterval)
		if err != nil {
			return netproxy.Layer{}, err
		}
	}

	return netproxy.Layer{Data: t}, nil
}

func (s *Tls) DialContext(ctx context.Context, network, addr string) (c net.Conn, err error) {
	switch network {
	case "tcp":
		rc, err := s.ParentDialer.DialContext(ctx, network, s.addr)
		if err != nil {
			return nil, fmt.Errorf("[Tls]: dial to %s: %w", s.addr, err)
		}
		netproxy.CaptureDependency(ctx, rc)
		keep := false
		defer func() {
			if !keep {
				_ = rc.Close()
			}
		}()

		if s.fragment != nil {
			rc = s.fragment.Wrap(rc)
		}

		var tlsConn interface {
			net.Conn
			HandshakeContext(context.Context) error
		}

		switch s.tlsImplentation {
		case "tls":
			tlsConn = &leasedTLSConn{Conn: tls.Client(rc, s.tlsConfig()), lease: netproxy.DependencyOf(rc)}

		case "utls":
			clientHelloID, err := nameToUtlsClientHelloID(s.utlsImitate)
			if err != nil {
				return nil, err
			}

			// uTLS extensions modify their config while applying the fingerprint.
			// Clone per handshake, retaining the node's shared session cache.
			config := s.utlsConfig.Clone()
			config.KeyLogWriter = outboundcommon.HandshakeKeyLogWriter(config.KeyLogWriter)
			tlsConn = &leasedUTLSConn{UConn: utls.UClient(rc, config, *clientHelloID), lease: netproxy.DependencyOf(rc)}

		default:
			return nil, fmt.Errorf("unknown tls implementation: %v", s.tlsImplentation)
		}

		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, netproxy.WrapFailure(err, netproxy.Failure{Phase: netproxy.OpHandshake})
		}
		keep = true
		return tlsConn, err
	case "udp":
		if s.passthroughUdp {
			return s.ParentDialer.DialContext(ctx, network, addr)
		}
		return nil, fmt.Errorf("%w: tls+udp", netproxy.UnsupportedTunnelTypeError)
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (s *Tls) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	if s.passthroughUdp {
		return s.ParentDialer.ListenPacket(ctx, addr)
	}
	return nil, fmt.Errorf("%w: tls+udp", netproxy.UnsupportedTunnelTypeError)
}
