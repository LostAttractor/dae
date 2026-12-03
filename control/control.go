/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package control

//go:generate go run -mod=mod github.com/cilium/ebpf/cmd/bpf2go -output-dir ../internal/bridgeorigin -go-package bridgeorigin -cc "$BPF_CLANG" "$BPF_STRIP_FLAG" -cflags "$BPF_CFLAGS" -target "$BPF_TARGET" bpf kern/bridge_rx.c -- -I../kern
//go:generate go run -mod=mod github.com/cilium/ebpf/cmd/bpf2go -type routing_result -type route_params -type route_state -type device_route_state -type http_client_key -type http_client_decision -type udp_routing_scratch -type dns_reply -type dns_handoff -type inspect_config -type kernel_flow_event -type kernel_sni_event -type inbound_pending_meta -type inbound_tcp_flow_state -type inbound_probe_key -type inbound_probe_value -cc "$BPF_CLANG" "$BPF_STRIP_FLAG" -cflags "$BPF_CFLAGS" -target "$BPF_TARGET" bpf kern/tproxy.c -- -I../kern
//go:generate go run ../cmd/dae-bpf-pack bpf_bpf*.go
//go:generate go run -mod=mod github.com/cilium/ebpf/cmd/bpf2go -no-global-types -type map_usage -cc "$BPF_CLANG" "$BPF_STRIP_FLAG" -cflags "$BPF_CFLAGS" -target "$BPF_TARGET" bpfusage kern/map_usage.c -- -I../kern
//go:generate go run ../cmd/dae-bpf-pack bpfusage_bpf*.go
//go:generate go run -mod=mod github.com/cilium/ebpf/cmd/bpf2go -no-global-types -type routing_limits -type http_client_kind -type http_client_layout -type api_client_link_type -type handoff_constants -type outbound_index -type outbound_connectivity_state -type fallback_token -type fallback_lease_state -type daemon_state -type capture_flags -type route_result_bits -type match_flags -type route_action_arg -type match_result -type route_step_result -type MatchType -type MatchAction -type L4ProtoType -type IpVersionType -type route_rule_constants -type observe_flag_bits -type flow_event_type -type flow_close_reason -type flow_event_flags -type inbound_probe_reason -type inspect_limits -tags ignore -cc "$BPF_CLANG" "$BPF_STRIP_FLAG" -cflags "$BPF_CFLAGS" -target "$BPF_TARGET" bpfabi kern/routing_abi.c
//go:generate go run ../cmd/dae-routing-abi -output ../internal/routingabi/abi_generated.go bpfabi_bpf*.go
