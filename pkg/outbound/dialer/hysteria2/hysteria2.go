package hysteria2

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/pkg/outbound/common"
	"github.com/daeuniverse/dae/pkg/outbound/common/bandwidth"
	"github.com/daeuniverse/dae/pkg/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/protocol"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/hysteria2"
	"github.com/daeuniverse/dae/pkg/outbound/protocol/hysteria2/client"
	"github.com/daeuniverse/dae/pkg/proxylink"
	"net/url"
)

func init() {
	dialer.FromLinkRegister("hysteria2", NewHysteria2)
	dialer.FromLinkRegister("hy2", NewHysteria2)
}

type Hysteria2 struct {
	Name      string
	User      string
	Password  string
	Server    string
	Insecure  bool
	Sni       string
	PinSHA256 string
	MaxTx     uint64
	MaxRx     uint64
}

func NewHysteria2(link string) (dialer.Builder, *dialer.Property, error) {
	s, err := ParseHysteria2URL(link)
	if err != nil {
		return nil, nil, err
	}
	return s, &dialer.Property{
		Name:     s.Name,
		Address:  s.Server,
		Protocol: "hysteria2",
		Link:     s.ExportToURL(),
	}, nil
}

func (s *Hysteria2) Build(option *dialer.ExtraOption, upstream dialer.Upstream) (netproxy.Layer, error) {
	header := protocol.Header{
		ProxyAddress: s.Server,
		TlsConfig: &tls.Config{
			ServerName:         s.Sni,
			InsecureSkipVerify: s.Insecure || option.AllowInsecure,
			KeyLogWriter:       common.KeyLogWriterForHost(option.KeyLogWriter, s.Sni),
		},
		SNI:      s.Sni,
		User:     s.User,
		Password: s.Password,
	}

	feature1 := &hysteria2.Feature1{
		UDPHopInterval: option.UDPHopInterval,
	}
	if s.MaxTx > 0 && s.MaxRx > 0 {
		feature1.BandwidthConfig = client.BandwidthConfig{
			MaxRx: s.MaxRx,
			MaxTx: s.MaxTx,
		}
	} else if option.BandwidthMaxRx != "" && option.BandwidthMaxTx != "" {
		maxRx, err := bandwidth.Parse(option.BandwidthMaxRx)
		if err != nil {
			return netproxy.Layer{}, fmt.Errorf("invalid bandwidth value for MaxRx: %w", err)
		}
		maxTx, err := bandwidth.Parse(option.BandwidthMaxTx)
		if err != nil {
			return netproxy.Layer{}, fmt.Errorf("invalid bandwidth value for MaxTx: %w", err)
		}
		if maxRx > 0 && maxTx > 0 {
			feature1.BandwidthConfig = client.BandwidthConfig{
				MaxRx: maxRx,
				MaxTx: maxTx,
			}
		}
	}
	header.Feature1 = feature1

	if s.PinSHA256 != "" {
		header.TlsConfig.VerifyPeerCertificate = pinnedCertVerifier(normalizeCertHash(s.PinSHA256))
	}
	return protocol.Build("hysteria2", upstream, header)
}

// pinnedCertVerifier accepts the leaf, the only certificate the handshake
// proves possession of, or any certificate of a verified chain. Matching an
// unverified chain entry would accept a peer that appends the pinned
// certificate after its own.
func pinnedCertVerifier(hash string) func([][]byte, [][]*x509.Certificate) error {
	matches := func(der []byte) bool {
		sum := sha256.Sum256(der)
		return hex.EncodeToString(sum[:]) == hash
	}
	return func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("no peer certificate to match the pinned SHA-256")
		}
		if matches(rawCerts[0]) {
			return nil
		}
		for _, chain := range verifiedChains {
			for _, cert := range chain {
				if matches(cert.Raw) {
					return nil
				}
			}
		}
		leaf := sha256.Sum256(rawCerts[0])
		return fmt.Errorf("certificate %x does not match the pinned SHA-256 %s", leaf, hash)
	}
}

func normalizeCertHash(hash string) string {
	r := strings.ToLower(hash)
	r = strings.ReplaceAll(r, ":", "")
	r = strings.ReplaceAll(r, "-", "")
	return r
}

// ref: https://v2.hysteria.network/zh/docs/developers/URI-Scheme/
func ParseHysteria2URL(link string) (*Hysteria2, error) {
	u, err := proxylink.ParseURL(link)
	if err != nil {
		return nil, fmt.Errorf("parse Hysteria2 proxy URL: %w", dialer.InvalidParameterErr)
	}
	q := u.Query()
	if q.Get("obfs") != "" || q.Get("obfs-password") != "" {
		return nil, fmt.Errorf("%w: Hysteria2 obfuscation is not supported", dialer.InvalidParameterErr)
	}
	var insecure bool
	if insecureValue := q.Get("insecure"); insecureValue != "" {
		insecure, err = strconv.ParseBool(q.Get("insecure"))
		if err != nil {
			return nil, dialer.InvalidParameterErr
		}
	}
	var maxTx, maxRx uint64
	if q.Get("maxTx") != "" && q.Get("maxRx") != "" {
		maxTx, err = strconv.ParseUint(q.Get("maxTx"), 10, 64)
		if err != nil {
			return nil, dialer.InvalidParameterErr
		}
		maxRx, err = strconv.ParseUint(q.Get("maxRx"), 10, 64)
		if err != nil {
			return nil, dialer.InvalidParameterErr
		}
	}
	conf := &Hysteria2{
		Name:      u.Fragment,
		User:      u.User.Username(),
		Server:    u.Host,
		Insecure:  insecure,
		Sni:       q.Get("sni"),
		PinSHA256: q.Get("pinSHA256"),
		MaxTx:     maxTx,
		MaxRx:     maxRx,
	}
	conf.Password, _ = u.User.Password()
	return conf, nil
}

func (s *Hysteria2) ExportToURL() string {
	t := url.URL{
		Scheme:   "hysteria2",
		Host:     s.Server,
		User:     url.User(s.User),
		Fragment: s.Name,
	}
	if s.Password != "" {
		t.User = url.UserPassword(s.User, s.Password)
	}
	q := t.Query()
	if s.Insecure {
		q.Set("insecure", "1")
	}
	if s.Sni != "" {
		q.Set("sni", s.Sni)
	}
	if s.PinSHA256 != "" {
		q.Set("pinSHA256", s.PinSHA256)
	}
	if s.MaxTx > 0 && s.MaxRx > 0 {
		q.Set("maxTx", strconv.FormatUint(s.MaxTx, 10))
		q.Set("maxRx", strconv.FormatUint(s.MaxRx, 10))
	}
	t.RawQuery = q.Encode()
	return t.String()
}
