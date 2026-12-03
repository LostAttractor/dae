// SPDX-License-Identifier: AGPL-3.0-only
/* Only compiled for constant generation, never loaded into the kernel.
 * Typed globals retain every enum in BTF, including purely numeric layouts.
 */
#include "routing_abi.h"

enum routing_limits export_routing_limits;
enum outbound_index export_outbound_index;
enum outbound_connectivity_state export_outbound_connectivity_state;
enum fallback_token export_fallback_token;
enum fallback_lease_state export_fallback_lease_state;
enum daemon_state export_daemon_state;
enum capture_flags export_capture_flags;
enum route_result_bits export_route_result_bits;
enum match_flags export_match_flags;
enum route_action_arg export_route_action_arg;
enum match_result export_match_result;
enum route_step_result export_route_step_result;
enum MatchType export_MatchType;
enum MatchAction export_MatchAction;
enum L4ProtoType export_L4ProtoType;
enum IpVersionType export_IpVersionType;
enum http_client_kind export_http_client_kind;
enum http_client_layout export_http_client_layout;
enum api_client_link_type export_api_client_link_type;
enum handoff_constants export_handoff_constants;
enum route_rule_constants export_route_rule_constants;
enum observe_flag_bits export_observe_flag_bits;
enum flow_event_type export_flow_event_type;
enum flow_close_reason export_flow_close_reason;
enum flow_event_flags export_flow_event_flags;
enum inbound_probe_reason export_inbound_probe_reason;
enum inspect_limits export_inspect_limits;
