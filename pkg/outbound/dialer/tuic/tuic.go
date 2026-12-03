package tuic

import (
	"cmp"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/daeuniverse/dae/pkg/outbound/common"
	"github.com/daeuniverse/dae/pkg/outbound/dialer"
	"github.com/daeuniverse/dae/pkg/outbound/netproxy"
	"github.com/daeuniverse/dae/pkg/outbound/protocol"
	"github.com/daeuniverse/dae/pkg/proxylink"
)

func init() {
	dialer.FromLinkRegister("tuic", NewTuic)
}

type Tuic struct {
	Name              string
	Server            string
	Port              int
	User              string
	Password          string
	Sni               string
	AllowInsecure     bool
	DisableSni        bool
	CongestionControl string
	Alpn              []string
	Protocol          string
	UdpRelayMode      string
	ReduceRtt         bool
}

func NewTuic(link string) (dialer.Builder, *dialer.Property, error) {
	s, err := ParseTuicURL(link)
	if err != nil {
		return nil, nil, err
	}
	return s, &dialer.Property{
		Name:     s.Name,
		Address:  net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Protocol: s.Protocol,
		Link:     s.ExportToURL(),
	}, nil
}

func (s *Tuic) Build(option *dialer.ExtraOption, upstream dialer.Upstream) (netproxy.Layer, error) {
	var flags protocol.Flags
	if s.UdpRelayMode == "quic" {
		flags |= protocol.Flags_Tuic_UdpRelayModeQuic
	}
	if s.ReduceRtt {
		flags |= protocol.Flags_Tuic_ReduceRtt
	}
	return protocol.Build("tuic", upstream, protocol.Header{
		ProxyAddress: net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Feature1:     s.CongestionControl,
		TlsConfig: &tls.Config{
			NextProtos:         s.Alpn,
			MinVersion:         tls.VersionTLS13,
			ServerName:         s.Sni,
			InsecureSkipVerify: s.AllowInsecure || option.AllowInsecure,
			KeyLogWriter:       common.KeyLogWriterForHost(option.KeyLogWriter, s.Sni),
		},
		User:     s.User,
		Password: s.Password,
		Flags:    flags,
	})
}

func ParseTuicURL(link string) (*Tuic, error) {
	t, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("invalid tuic format")
	}
	query := t.Query()
	var alpn []string
	if query.Has("alpn") {
		alpn = strings.Split(query.Get("alpn"), ",")
		for i := range alpn {
			alpn[i] = strings.TrimSpace(alpn[i])
		}
	}

	sni := cmp.Or(query.Get("peer"), query.Get("sni"), t.Hostname())
	// sing-box names the option zero_rtt_handshake.
	reduceRtt, _ := strconv.ParseBool(query.Get("reduce_rtt"))
	if !reduceRtt {
		reduceRtt, _ = strconv.ParseBool(query.Get("zero_rtt_handshake"))
	}
	disableSni, _ := strconv.ParseBool(query.Get("disable_sni"))
	if disableSni {
		sni = ""
	}
	port, err := strconv.Atoi(t.Port())
	if err != nil {
		return nil, dialer.InvalidParameterErr
	}
	password, _ := t.User.Password()
	return &Tuic{
		Name:              t.Fragment,
		Server:            t.Hostname(),
		Port:              port,
		User:              t.User.Username(),
		Password:          password,
		Sni:               sni,
		AllowInsecure:     disableSni || proxylink.AllowInsecure(query),
		DisableSni:        disableSni,
		CongestionControl: query.Get("congestion_control"),
		Alpn:              alpn,
		UdpRelayMode:      strings.ToLower(query.Get("udp_relay_mode")),
		ReduceRtt:         reduceRtt,
		Protocol:          "tuic",
	}, nil
}

func (t *Tuic) ExportToURL() string {
	u := &url.URL{
		Scheme:   "tuic",
		User:     url.UserPassword(t.User, t.Password),
		Host:     net.JoinHostPort(t.Server, strconv.Itoa(t.Port)),
		Fragment: t.Name,
	}
	q := u.Query()
	if t.AllowInsecure {
		q.Set("allow_insecure", "1")
	}
	common.SetValue(&q, "sni", t.Sni)
	if t.DisableSni {
		q.Set("disable_sni", "1")
	}
	common.SetValue(&q, "congestion_control", t.CongestionControl)
	common.SetValue(&q, "alpn", strings.Join(t.Alpn, ","))
	common.SetValue(&q, "udp_relay_mode", t.UdpRelayMode)
	if t.ReduceRtt {
		q.Set("reduce_rtt", "1")
	}

	u.RawQuery = q.Encode()
	return u.String()
}
