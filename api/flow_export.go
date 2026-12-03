// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"cmp"
	"context"
	"encoding/csv"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// WriteFlowRecords encodes the supplied rows in order as a Moon flow export.
func WriteFlowRecords(ctx context.Context, dst io.Writer, flows []FlowRecord, format string) error {
	switch format {
	case "jsonl":
		enc := jsontext.NewEncoder(dst, jsontext.AllowInvalidUTF8(true))
		for i := range flows {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := json.MarshalEncode(enc, &flows[i], jsonv1.FormatDurationAsNano(true)); err != nil {
				return err
			}
		}
	case "csv":
		w := csv.NewWriter(dst)
		if err := w.Write([]string{
			"id", "flow_id", "state", "direction", "verdict", "datapath", "protocol", "ip_version",
			"source_ip", "source_port", "dest_ip", "dest_port", "nat_dest_ip", "nat_dest_port",
			"domain", "sni", "alpn",
			"outbound", "node_name", "process_name", "hostname", "mac",
			"ingress_interface", "bridge_port", "bridge_vlan", "egress_interface", "country",
			"upload_bytes", "download_bytes", "duration_ms", "dial_ms", "dns_ms", "ttfb_ms",
			"close_reason", "error", "tls_version", "tls_cipher", "rule", "started_at", "updated_at",
		}); err != nil {
			return err
		}
		for i := range flows {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := w.Write(flows[i].csvRow()); err != nil {
				return err
			}
		}
		w.Flush()
		return w.Error()
	default:
		return fmt.Errorf("unsupported flow export format %q", format)
	}
	return ctx.Err()
}

func (f *FlowRecord) csvRow() []string {
	var cc, rule string
	if f.DestGeo != nil {
		cc = f.DestGeo.CountryCode
	}
	if f.Rule != nil {
		rule = cmp.Or(f.Rule.Expression, f.Rule.Policy)
	}
	var natPort, vlan string
	if f.NATDestPort > 0 {
		natPort = strconv.Itoa(f.NATDestPort)
	}
	if f.BridgeVLAN > 0 {
		vlan = strconv.Itoa(f.BridgeVLAN)
	}
	return []string{
		csvText(f.ID),
		strconv.FormatUint(f.FlowID, 10),
		csvText(f.State),
		f.EffectiveDirection(),
		csvText(f.Verdict),
		csvText(f.Datapath),
		csvText(f.Protocol),
		strconv.Itoa(f.IPVersion),
		csvText(f.SourceIP),
		strconv.Itoa(f.SourcePort),
		csvText(f.DestIP),
		strconv.Itoa(f.DestPort),
		csvText(f.NATDestIP),
		natPort,
		csvText(f.Domain),
		csvText(f.SNI),
		csvText(f.ALPN),
		csvText(f.Outbound),
		csvText(f.NodeName),
		csvText(f.ProcessName),
		csvText(f.Hostname),
		csvText(f.MAC),
		csvText(f.EffectiveIngressInterface()),
		csvText(f.BridgePort),
		vlan,
		csvText(f.EgressInterface),
		csvText(cc),
		strconv.FormatUint(f.UploadBytes, 10),
		strconv.FormatUint(f.DownloadBytes, 10),
		strconv.FormatInt(f.DurationMS, 10),
		formatFloatOptional(f.DialMS),
		formatFloatOptional(f.DNSMS),
		formatFloatOptional(f.TTFBMS),
		csvText(f.CloseReason),
		csvText(f.Error),
		csvText(f.TLSVersion),
		csvText(f.TLSCipher),
		csvText(rule),
		f.StartedAt.UTC().Format(time.RFC3339Nano),
		f.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
}

func csvText(text string) string {
	// Quoting a CSV field does not stop spreadsheet software from evaluating it.
	trimmed := strings.TrimLeftFunc(text, func(r rune) bool { return unicode.IsSpace(r) || r == '\ufeff' })
	first, _ := utf8.DecodeRuneInString(trimmed)
	if strings.ContainsRune("=+-@＝＋－＠", first) || (text != "" && strings.ContainsRune("\t\r\n", rune(text[0]))) {
		return "'" + text
	}
	return text
}

func formatFloatOptional(v float64) string {
	if v == 0 {
		return ""
	}
	return strconv.FormatFloat(v, 'f', 2, 64)
}

// EffectiveDirection resolves the direction from the recorded direction and origin.
func (f *FlowRecord) EffectiveDirection() string {
	if f != nil && (strings.EqualFold(strings.TrimSpace(f.Direction), "inbound") || strings.EqualFold(f.Origin, "wan")) {
		return "inbound"
	}
	return "outbound"
}

// EffectiveIngressInterface resolves the ingress name from current and legacy fields.
func (f *FlowRecord) EffectiveIngressInterface() string {
	if f == nil {
		return ""
	}
	if s := strings.TrimSpace(f.IngressInterface); s != "" {
		return s
	}
	if strings.EqualFold(f.Origin, "local") || strings.EqualFold(f.Origin, "daemon") {
		return ""
	}
	return strings.TrimSpace(f.Interface)
}
