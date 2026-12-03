// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/daeuniverse/dae/common/clientmatch"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/internal/routingabi"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

const (
	DefaultMITMInspectMaxBodyBytes int64 = 64 << 10 // 64 KiB
	MaxMITMInspectMaxBodyBytes     int64 = 4 << 20  // 4 MiB hard cap
)

var DefaultMITMInspectPorts = []uint16{80, 443}

// MITM owns HTTP interception settings. Plugin instances live in plugins{}.
type MITM struct {
	BufferMemoryLimit   int64       `mapstructure:"buffer_memory_limit" default:"0"`
	Enabled             bool        `mapstructure:"enabled" default:"false"`
	ClientSourceAddress []string    `mapstructure:"client_source_address"`
	Inspect             MITMInspect `mapstructure:"inspect"`
}

// MITMInspect configures selective L7 inspection without requiring plugins.
type MITMInspect struct {
	Enabled       bool     `mapstructure:"enabled" default:"false"`
	Host          []string `mapstructure:"host"`
	Ports         []uint16 `mapstructure:"ports"`
	CaptureBody   bool     `mapstructure:"capture_body" default:"false"`
	MaxBodyBytes  int64    `mapstructure:"max_body_bytes" default:"65536"`
	RedactHeaders bool     `mapstructure:"redact_headers" default:"true"`
}

// DefaultMITMInspect returns safe inspection defaults: disabled, metadata-only,
// sensitive header redaction enabled, 64 KiB body cap, ports 80 and 443.
func DefaultMITMInspect() MITMInspect {
	return MITMInspect{
		Enabled:       false,
		Ports:         slices.Clone(DefaultMITMInspectPorts),
		CaptureBody:   false,
		MaxBodyBytes:  DefaultMITMInspectMaxBodyBytes,
		RedactHeaders: true,
	}
}

func (m MITMInspect) isDefault() bool {
	return !m.Enabled &&
		len(m.Host) == 0 &&
		slices.Equal(m.Ports, DefaultMITMInspectPorts) &&
		!m.CaptureBody &&
		m.MaxBodyBytes == DefaultMITMInspectMaxBodyBytes &&
		m.RedactHeaders
}

// Scope parses the configured host rules with m.Ports as the default port set.
func (m MITMInspect) Scope() (plugin.Scope, error) {
	return ParseInspectScope(m.Host, m.Ports)
}

// Validate checks bounds and host/port rule syntax for MITM L7 inspection.
func (m MITMInspect) Validate() error {
	if m.MaxBodyBytes < 1 || m.MaxBodyBytes > MaxMITMInspectMaxBodyBytes {
		return fmt.Errorf("mitm.inspect.max_body_bytes: must be between 1 and %d", MaxMITMInspectMaxBodyBytes)
	}
	if len(m.Ports) == 0 {
		return fmt.Errorf("mitm.inspect.ports: must contain at least one port")
	}
	for _, port := range m.Ports {
		if port == 0 {
			return fmt.Errorf("mitm.inspect.ports: port must be between 1 and 65535")
		}
	}
	if _, err := m.Scope(); err != nil {
		return fmt.Errorf("mitm.inspect.host: %w", err)
	}
	return nil
}

// ParseInspectScope parses host rules supporting globs, literal IPv4/IPv6 addresses,
// optional '!exclude' prefix, and optional ':port' suffix.
func ParseInspectScope(hosts []string, defaultPorts []uint16) (plugin.Scope, error) {
	ports := defaultPorts
	if len(ports) == 0 {
		ports = DefaultMITMInspectPorts
	}
	for _, port := range ports {
		if port == 0 {
			return nil, fmt.Errorf("invalid default port 0")
		}
	}
	if len(hosts) == 0 {
		return nil, nil
	}
	scope := make(plugin.Scope, 0, len(hosts))
	positivePorts := make(map[uint16]struct{})
	for _, raw := range hosts {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return nil, fmt.Errorf("empty host rule")
		}
		rule := plugin.HostRule{
			Exclude: strings.HasPrefix(entry, "!"),
			Ports:   slices.Clone(ports),
		}
		pattern := strings.TrimPrefix(entry, "!")
		if pattern == "" {
			return nil, fmt.Errorf("invalid host rule %q", raw)
		}
		if ip, err := netip.ParseAddr(pattern); err == nil {
			pattern = ip.Unmap().String()
		} else if host, portText, err := net.SplitHostPort(pattern); err == nil {
			parsedPort, err := strconv.ParseUint(portText, 10, 16)
			if err != nil || parsedPort == 0 {
				return nil, fmt.Errorf("invalid port in host rule %q", raw)
			}
			pattern = host
			rule.Ports = []uint16{uint16(parsedPort)}
		}
		host := strings.TrimSuffix(pattern, ".")
		_, ipErr := netip.ParseAddr(host)
		if host == "" || strings.HasPrefix(host, "!") ||
			strings.ContainsAny(host, "/\\[]@#%<>") ||
			strings.ContainsFunc(host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) ||
			(strings.Contains(host, ":") && ipErr != nil) {
			return nil, fmt.Errorf("invalid host rule %q", raw)
		}
		rule.Host = host
		if !rule.Exclude {
			for _, port := range rule.Ports {
				positivePorts[port] = struct{}{}
			}
		}
		scope = append(scope, rule)
	}
	if len(positivePorts) > routingabi.INSPECT_MAX_PORTS {
		return nil, fmt.Errorf("inspect capture supports at most %d distinct ports", routingabi.INSPECT_MAX_PORTS)
	}
	return scope, nil
}

type Plugins []PluginSpec

type PluginSpec struct {
	Name    string                 `mapstructure:"_"`
	Type    string                 `mapstructure:"type"`
	Enabled bool                   `mapstructure:"enabled" default:"true"`
	Config  *config_parser.Section `mapstructure:"_"`
}

func parseMITM(to *MITM, section *config_parser.Section) error {
	*to = MITM{Inspect: DefaultMITMInspect()}
	if err := ParamParser(reflect.ValueOf(to), section); err != nil {
		return fmt.Errorf("mitm: %w", err)
	}
	bufferLimitSet := slices.ContainsFunc(section.Items, func(item *config_parser.Item) bool {
		param, ok := item.Value.(*config_parser.Param)
		return ok && param.Key == "buffer_memory_limit"
	})
	if to.BufferMemoryLimit < 0 || bufferLimitSet && to.BufferMemoryLimit == 0 {
		return fmt.Errorf("mitm.buffer_memory_limit: expected a positive byte count")
	}
	if _, err := clientmatch.Parse(to.ClientSourceAddress); err != nil {
		return fmt.Errorf("mitm.client_source_address: %w", err)
	}
	if err := to.Inspect.Validate(); err != nil {
		return err
	}
	return nil
}

func parsePlugins(to *Plugins, section *config_parser.Section) error {
	*to = nil
	names := make(map[string]bool)
	for _, item := range section.Items {
		var value *config_parser.Section
		switch v := item.Value.(type) {
		case *config_parser.Section:
			value = v
		case *config_parser.Param:
			enabled := *v
			enabled.Key = "enabled"
			value = &config_parser.Section{Name: v.Key, Items: []*config_parser.Item{{Value: &enabled}}}
		default:
			return fmt.Errorf("plugins: expected a named plugin section or boolean")
		}
		if !plugin.ValidID(value.Name) {
			return fmt.Errorf("invalid plugin instance name %q", value.Name)
		}
		if names[value.Name] {
			return fmt.Errorf("duplicate plugin instance %q", value.Name)
		}
		names[value.Name] = true
		p := PluginSpec{Name: value.Name, Type: value.Name, Enabled: true, Config: &config_parser.Section{Name: value.Name}}
		seen := make(map[string]bool)
		for _, child := range value.Items {
			param, ok := child.Value.(*config_parser.Param)
			if !ok || param.Key != "type" && param.Key != "enabled" {
				p.Config.Items = append(p.Config.Items, child)
				continue
			}
			if seen[param.Key] || param.AndFunctions != nil || len(param.Annotation) != 0 {
				return fmt.Errorf("plugins.%s: invalid or duplicate %s", p.Name, param.Key)
			}
			seen[param.Key] = true
			if param.Key == "type" {
				if param.Val == "" {
					return fmt.Errorf("plugins.%s: empty plugin type", p.Name)
				}
				p.Type = param.Val
				if !plugin.ValidType(p.Type) {
					return fmt.Errorf("plugins.%s: invalid plugin type", p.Name)
				}
			} else {
				var err error
				p.Enabled, err = strconv.ParseBool(param.Val)
				if err != nil {
					return fmt.Errorf("plugins.%s.enabled: expected boolean", p.Name)
				}
			}
		}
		*to = append(*to, p)
	}
	return nil
}

func (m *Marshaller) marshalMITM(conf MITM, depth int) error {
	m.writeLine(depth, "enabled:"+strconv.FormatBool(conf.Enabled))
	if conf.BufferMemoryLimit > 0 {
		m.writeLine(depth, "buffer_memory_limit:"+strconv.FormatInt(conf.BufferMemoryLimit, 10))
	}
	for _, value := range conf.ClientSourceAddress {
		m.writeLine(depth, "client_source_address:"+strconv.Quote(value))
	}
	if !conf.Inspect.isDefault() {
		m.writeLine(depth, "inspect {")
		m.writeLine(depth+1, "enabled:"+strconv.FormatBool(conf.Inspect.Enabled))
		for _, host := range conf.Inspect.Host {
			m.writeLine(depth+1, "host:"+strconv.Quote(host))
		}
		if len(conf.Inspect.Ports) > 0 {
			ports := make([]string, len(conf.Inspect.Ports))
			for i, p := range conf.Inspect.Ports {
				ports[i] = strconv.FormatUint(uint64(p), 10)
			}
			m.writeLine(depth+1, "ports:"+strconv.Quote(strings.Join(ports, ",")))
		}
		m.writeLine(depth+1, "capture_body:"+strconv.FormatBool(conf.Inspect.CaptureBody))
		m.writeLine(depth+1, "max_body_bytes:"+strconv.FormatInt(conf.Inspect.MaxBodyBytes, 10))
		m.writeLine(depth+1, "redact_headers:"+strconv.FormatBool(conf.Inspect.RedactHeaders))
		m.writeLine(depth, "}")
	}
	return nil
}

func (m *Marshaller) marshalPlugins(conf Plugins, depth int) error {
	for _, p := range conf {
		if p.Name == p.Type && (p.Config == nil || len(p.Config.Items) == 0) {
			m.writeLine(depth, p.Name+":"+strconv.FormatBool(p.Enabled))
			continue
		}
		m.writeLine(depth, p.Name+" {")
		if p.Type != p.Name {
			m.writeLine(depth+1, "type:"+strconv.Quote(p.Type))
		}
		if !p.Enabled {
			m.writeLine(depth+1, "enabled:false")
		}
		if p.Config != nil {
			if err := m.marshalRawItems(p.Config.Items, depth+1); err != nil {
				return err
			}
		}
		m.writeLine(depth, "}")
	}
	return nil
}

func (m *Marshaller) marshalRawItems(items []*config_parser.Item, depth int) error {
	for _, item := range items {
		switch value := item.Value.(type) {
		case *config_parser.Param:
			m.writeLine(depth, value.String(true, true))
		case *config_parser.RoutingRule:
			m.writeLine(depth, value.String(false, true, true))
		case *config_parser.Section:
			m.writeLine(depth, value.Name+" {")
			if err := m.marshalRawItems(value.Items, depth+1); err != nil {
				return err
			}
			m.writeLine(depth, "}")
		default:
			return fmt.Errorf("unsupported plugin configuration item %T", value)
		}
	}
	return nil
}
