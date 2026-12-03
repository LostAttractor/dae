# Decision Explanations and Client Management

`dae explain`, `dae-client explain`, and Web **Explain Decisions** dry-run a hypothetical new connection against the current configuration and runtime state. They do not dial targets, run scripts, refresh routing caches, trigger node probes, or modify settings. A connection check can query DNS for an omitted destination IP. Existing connections and UDP source associations may retain earlier decisions. To replay an already-captured live flow alongside its original matched rule and config-drift indicator, use `dae observe explain <flow-id>` or `POST /api/moon/flows/{id}/explain` (see [Runtime Observability](observability.md#cli-reference)).

**Authorization**: All explanations and routing impact previews require administrator privileges — including `--self` and `/api/device/...` diagnostic endpoints. TCP uses HTTPS with `api.admin_key`; Unix sockets use file system permissions. Anonymous LAN access only grants user privileges (global status/metrics and the identified device's own state, context, and settings).

## CLI

Both `dae` and `dae-client` share the same commands and [API connection options](api-client.md). For direct HTTPS calls, obtain the daemon CA over a trusted channel and put `api.admin_key` in a local file:

```sh
export DAE_API_CA=/etc/dae/dae-ca.pem
export DAE_API_KEY_FILE=/etc/dae/admin.key

dae explain route 198.51.100.10:443 --self --api https://192.168.1.1:9080
dae explain route 198.51.100.10:443 --self --sni example.com --join work \
  --api https://192.168.1.1:9080 --json
dae explain route 198.51.100.10:443 --mac 02:00:00:00:00:10 \
  --source-ip 192.168.1.10 --source-port 40000 --interface br-lan --dscp 0
dae explain domain example.com
dae explain dns example.com --qtype AAAA
dae explain outbound proxy --network tcp4
dae explain plugins https://example.com/path --mac 02:00:00:00:00:10 \
  --source-ip 192.168.1.10
dae explain route --input request.json --json
```

Input and context rules:

- **JSON input and simulation**: `--input -` reads a full JSON request from stdin, replacing other input flags (`--self` still chooses the device endpoint). `--join` and `--leave` compare hypothetical set memberships. `explain` is separate from privileged kernel packet tracing (`trace`).
- **Device identity (`--self`)**: Requires verified LAN TCP ingress (Unix-socket administrators pass explicit `--mac` and context instead). IP-only interfaces report `link_type: ip` with no MAC and omit `device` from `/api/device/context`; membership changes and comparisons still require an Ethernet MAC.
- **Inherited fields**: Device endpoints inherit source IP, MAC, memberships, MITM preferences, and observed ingress/physical bridge interfaces — never the browser connection's ephemeral source port, DSCP, SNI, HTTP Host, or process name.
- **Unknown fields and origins**: Omitted packet fields remain unknown; `complete` is `false` (and `missing` lists required inputs) only when an unknown field could change the result. `origin` accepts `lan`, `local`, or `daemon` (userspace explicit-target routing). Nonzero input marks are rejected because they depend on hook-specific local semantics; rule-generated `mark` and `must` results are explained normally.

## Reading results

- **Verdict**: `decision.verdict` distinguishes `kernel_direct`, `userspace`, `drop`, `unknown`, `analysis`, and `local_response`. An outbound named `direct` alone does not guarantee kernel bypass.
- **Predicate truth vs execution**: Each step separates `match` from `status` (mismatch, short circuit, earlier termination, unavailable outbound skip, missing context, other ingress policy, or unbound/inactive policy). `supplementary` predicates never alter the interpreter's decision.
- **Rule provenance**: `sources` preserves original expressions and file positions. Merged rules list multiple origins, repeated shared fragments get distinct step IDs, and expanded conditions appear in predicate details.
- **Separate domain inputs**: Destination domain, TLS SNI, HTTP URL/Host, and kernel domain-IP mappings are tracked separately. Supplying SNI never produces a kernel `domain()` match; missing mappings follow normal routing semantics without widening capture.
- **Destination lookup**: Literal IPs in URLs need no lookup. For a connection check with only a hostname, the Web UI defaults to auto-fill; the CLI requires `--resolve`. Auto-fill uses retained records first, then DNS. Fresh DNS answers simulate the mapping for the chosen IP without installing it in the kernel; only cached candidates can be switched in the result. Manual mode does not query DNS.
- **Cached record queries (`kind: domain`)**: Intersect the supplied destination domain and IP. Passing both returns only matching pairs (excluding other names sharing the IP or other IPs for the name), without querying DNS.
- **Host / DNAT and outbounds**: Host/DNAT analysis lists candidate targets and post-rewrite routing. Random multi-target rules and random nodes remain candidates without consuming randomness. Outbound analysis reports current policy, candidates, availability, priority, and score without waiting for recovery checks.
- **DNS router plugin**: Explains request rules, upstreams, and response predicates (pass `dns.answer_ips`, `dns.upstream`, or `dns.rcode` for response context). Without a DNS server IP, it runs policy-only analysis; with IP, port, and complete identity, it also evaluates kernel capture and exact cache keys. Cache peeks do not update LRU, counters, or TTL.
- **HTTP plugins**: Cover declarative scopes, request headers, URL rewrites, Map Local, Host, and script matching. Scripts and body-dependent changes stay unknown execution boundaries; plugins without explanation support are identified explicitly, leaving dependent downstream decisions unresolved.
- **Snapshots and timing**: Results include configuration generation and observation time. Comparisons reuse routing, membership, domain, and node snapshots; plugins reuse read-only observations for identical keys. Cross-subsystem sampling is not globally atomic, and subsequent health changes can affect real connections.

## Client management

```sh
dae client list
dae client show work
dae client device --mac 02:00:00:00:00:10
dae client join work --mac 02:00:00:00:00:10
dae client leave work --self --api https://192.168.1.1:9080
dae client impact work --mac 02:00:00:00:00:10 --joined=false \
  --target 198.51.100.10:443 --source-ip 192.168.1.10
dae client mitm enable --mac 02:00:00:00:00:10
dae client mitm disable --mac 02:00:00:00:00:10
dae client mitm reset --mac 02:00:00:00:00:10
```

- **Device and MITM commands**: `list`, `show`, and `device --self` inspect the current device; membership, `impact`, and MITM commands accept `--self` or `--mac`. Only configured groups can be modified. `mitm reset` removes the saved override (the effective default may depend on source IP). `ManagedDevice.mitm_available` reports whether HTTPS modules provide MITM control, independently of saved overrides or public API certificate availability. CLI commands submit the current CA fingerprint automatically for MITM changes.
- **Impact previews**: `impact` previews direct, negated, and conditional membership references without saving changes. Adding `--target` returns a same-snapshot before/after trace (earlier rules or other predicates may still take precedence). Results include existing-connection retention/closure behavior and ipset/nftset export names; external firewall rules are not evaluated.
- **Web UI**: Administrators can expand **Routing impact** on demand for any set, click **Compare a target** to carry the proposed membership into the explain form, inspect/modify arbitrary MACs in **Manage Devices by MAC**, and enter explicit JSON identity in **Administrator context** (advanced fields override matching top-level form fields).

## HTTP API

The main [OpenAPI document](../../api/openapi.json) references the [diagnostics contract](../../api/diagnostics.json). Public Go types live in `api/diagnostics.go`, and SDK methods in `api/client/diagnostics.go`.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/device/context` | Verified inheritable context for this connection |
| `POST /api/device/diagnostics/explain` | Administrator explanation using this connection's context |
| `POST /api/diagnostics/explain` | Administrator explanation with supplied context |
| `POST /api/device/sets/{name}/impact` | Administrator membership preview for this device |
| `POST /api/clients/{name}/impact` | Membership preview for a specified MAC |
| `GET /api/clients`, `GET /api/clients/{name}` | Administrator group and member listing |
| `PUT` / `DELETE /api/clients/{name}/members/{mac}` | Administrator membership changes |
| `GET /api/devices/{mac}` | Saved device preferences |
| `PUT` / `DELETE /api/devices/{mac}/mitm` | Set or reset MITM override |

**Limits and headers**: Explain and impact request bodies are capped at 64 KiB with a 5-second evaluation timeout (other settings endpoints keep the 1 KiB limit). `POST`/`PUT`/`DELETE` require `X-Dae-API: 1`; MITM changes also require the current CA fingerprint in `X-Dae-MITM`. Device endpoints reject identity overrides and never trust forwarded headers.

```json
{
  "kind": "flow",
  "context": {"mac": "02:00:00:00:00:10", "source_ip": "192.168.1.10", "dscp": 0},
  "flow": {"protocol": "tcp", "destination": {"ip": "198.51.100.10", "port": 443}, "sni": "example.com"},
  "compare": {"client_sets": {"work": true}, "bindings": [{"ip": "198.51.100.10", "domains": ["example.com"]}]},
  "detail": "predicates"
}
```

`compare` also accepts `mitm` and outbound availability assumptions via `outbounds` (applied only to private copies). `complete` reflects decision completeness for the supplied context, not a connectivity guarantee.
