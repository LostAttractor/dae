# API Authentication and Access Control

## Responsibilities and trust boundaries

The API serves two independent concerns: management operations (for local clients and browsers) and device self-service (for LAN devices with verified identities). Management privileges and device identity never substitute for each other—administrators manage overall config, while self-service endpoints always act on the device identified from the current connection.

| Component | Responsibility |
| --- | --- |
| `internal/daemon` | Assembling API dependencies and auth config; coordinating listener and control-plane publication/reloads |
| `internal/apiserver` | Listeners, HTTP request constraints, management auth, browser sessions, and endpoint authorization |
| `control` | Matching connection endpoints with current data-path ingress evidence; providing device identity and management ops |
| eBPF LAN hook | Observing API connections' ingress, link type, and source MAC; maintaining per-generation connection evidence |
| `web` | Displaying server-confirmed access modes and operation results (server independently authorizes every request) |
| `api` / `api/client` | Public data contracts and TCP/Unix client interfaces |

### Kernel bypass and local address tracking

- API traffic bypasses userspace in the kernel by the listener's exact destination IP and TCP port. An explicit IP is exempt only while assigned locally; a wildcard tracks the local addresses matching the address families Go `tcp` actually listens on (`0.0.0.0` may bind dual-stack).
- Both routing predicates and device-routing exemptions read the same dedicated LPM address slot (the TCP port is fixed by listener config). The shared host network monitor tracks all local addresses—including interfaces without default routes—and wakes a serialized daemon loop on address changes to prepare new sets, atomically swap the kernel slot, and publish the userspace set under the routing lock. Failed updates keep the old sets and retry.
- Address-only updates do not rebuild the control plane, refresh external resources, replace MITM services, count as config reloads, or trigger connectivity probes.
- For a bare-port listener, kernel bypass and device exemptions require a local destination, the matching TCP port, and a logical LAN ingress interface with an active listener socket (the destination IP need not belong to that ingress interface). Hotplug binds blocked by temporary port contention retry automatically without another link event.
- The LAN hook records only identity evidence and never expands transparent-proxy or MITM capture.

**Pre-auth protocol detection limits**: TCP HTTP/TLS detection allows at most **128** concurrent pending connections, **16** per source IP, and **5 seconds** for the first byte. Slots release on completion, read error, or listener close (zeroed source counters are deleted). These caps run before API authentication.

## Permission model

### Listener modes

- **Unix socket**: `/var/run/dae.sock` (`0600`) is always available without an API key.
- **Empty `api.listen`**: Disables TCP listening.
- **Bare port (e.g. `'9080'`)**: Requires `global.lan_interface`, binds matching interfaces dynamically, and rejects enslaved interfaces (since local TCP delivers to their master; keep an explicit `IP:port` for such topologies unless all master ports belong to the trusted LAN scope). Startup succeeds even if the pattern currently matches no interfaces—it never falls back to all addresses.
- **Explicit IP / wildcard**: Explicit IP restricts the destination address; wildcard binds per system capabilities.
- **Protocol & addressing**: TCP multiplexes HTTP and HTTPS on one port using the daemon's persistent CA (regardless of whether MITM is enabled). The native API accepts only actual listening IP literals; hostnames require an HTTPS reverse proxy.

| Role | Authorization | Features |
| --- | --- | --- |
| User | HTTPS `user_key` / `admin_key` or its session Cookie; verified direct LAN when `allow_lan_anonymous` is enabled | Global status, metrics, selector reads, CA downloads, trust verification; self-settings, status, and MITM verification for identified devices |
| Administrator | HTTPS `admin_key` or its session Cookie; filesystem-protected Unix socket | All user features plus node switching, probes, scripts, reloads, resource refreshes, cross-device management, rule explanation, routing-impact previews, and pprof |

Access rules and defaults:

- **Status filtering**: For users, `/api/status` keeps statistics and common plugin state but strips every `plugins[].details` field. Full plugin reports and script notifications require administrator access. Filtering reads the same runtime snapshot without altering counters or shared state.
- **Key separation**: `user_key` and `admin_key` must differ. Without `admin_key`, remote administration is disabled; keyless LAN grants user privileges only. Keys never prove device identity—`/api/device...` still checks the live LAN connection and requires a genuine Ethernet MAC, while remote admins and Unix clients manage other devices via explicit-MAC endpoints.
- **HTTPS requirement**: All management, metrics, and pprof over TCP require HTTPS—even for anonymous LAN. With `allow_lan_anonymous` enabled, verified direct LAN clients may use HTTP only for CA metadata, CA download, and challenge creation (proof still requires HTTPS; the HTTP page sends no credentials and loads no management controls). Otherwise, export the CA over Unix and install it through a trusted channel.
- **`web_origins`**: Exact browser-origin allowlist shared by API and monitoring (applies to anonymous, key, and Cookie requests; defaults to same-origin only). Config and requests share normalization for hostname casing, default ports, and IPv6 text without rewriting config. Non-browser clients (CLI, SDK, Prometheus) without `Origin` skip browser-origin checks but still authenticate independently.
- **Sessions**: Only an original key over HTTPS can log in—existing sessions, anonymous LAN, and implicit Unix admin cannot mint or renew sessions. Login JSON returns only `role` and `expires_at`; `Set-Cookie` sets `__Host-dae-session` (`Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`) with signature verification and a 7-day absolute expiry. `DELETE` clears the Cookie (even if expired). There is no per-session revocation table; copies stay valid until expiry or rotation of that role's key.
- **Feature toggles**: `api.web` defaults to `true` (`make WEBUI=n` omits pages from the binary; see [API and independent clients](../configuration/api-client.md)). `/metrics` is always available as a user-level API. `api.pprof` defaults to `false`; when enabled, `/debug/pprof/` requires administrator privileges.

## LAN and device identity

- **Ingress evidence**: The control plane matches the TCP four-tuple against eBPF ingress records. Records must be ≤30 seconds old with the LAN hook still attached. HTTP keep-alive traffic refreshes evidence; each data-path generation keeps its own table.
- **Ethernet verification**: Ethernet ingress additionally requires a directly connected return route and an ARP/NDP neighbor matching the observed source MAC (checking IPv6 zones, VLANs, bridges, and bonds against actual ingress). Pure IP LAN interfaces carry no Ethernet identity: they can grant keyless user access when enabled, but never MAC-based device self-service.
- **Trust scope**: `lan_interface` defines trusted ingress (for pure IP tunnels, this includes routed subnets behind the tunnel; the setting itself adds neither encryption nor user auth). Private IPs and forwarding headers never replace live ingress evidence.
- **Self-service binding**: Device self-service endpoints always resolve the current connection's LAN identity and require a valid Ethernet unicast MAC. An admin key cannot pick an arbitrary self-service identity. See [Management page/API](../configuration/api.md) for config and endpoint permissions.

## Browser requests and sessions

- **Request validation**: TCP `Host` must match the connection's actual IP and port (preventing DNS rebinding). Management requests with `Origin` must be same-origin or match `web_origins` exactly; allowed origins receive exact ACAO, credentials, and `Vary: Origin` on both success and error responses. Preflight checks only origin, method, and headers—it needs no Cookie or LAN identity and grants no privileges; the actual request authenticates separately. JSON mutations require `X-Dae-API: 1`. Cookie requests without `Origin` must send `Sec-Fetch-Site: same-origin`. Management requests marked `cross-site` are always rejected, regardless of `web_origins`.
- **Same-origin vs. same-site**: Same-origin requires matching scheme, host, and port; same-site follows browser rules and may cross ports. Because the native API uses IP literals, same-site cross-origin direct access normally means two HTTPS ports on the same IP, not arbitrary LAN hosts. The Web UI supports only same-site direct access or a same-origin reverse proxy. Credential-free challenge-proof GETs use independent challenge Origin binding and are exempt from the management cross-site ban.
- **Session binding & precedence**: Session signatures bind `role`, `Host`, and port using that role's key, so rotating one key invalidates only that role's sessions. Management calls use `credentials: include`; HTTP setup and proof GETs use `credentials: omit`. Cookies are not port-isolated (all HTTPS services on the same host must be trusted; a dedicated management hostname is recommended), and tabs share login state. Explicit `Authorization` takes precedence: an invalid key never falls back to a Cookie, and an invalid Cookie never falls back to anonymous LAN, though a valid original key replaces an expired Cookie. `web_origins` is neither authentication nor a firewall.
- **Build-time target & CSP**: The frontend API target is fixed at dev/build time by `DAE_API_URL` (default relative `/api/`; explicit values accept only an HTTPS origin with no path prefix). Frontend constants and `dae-web.json` share one parser. The daemon reads metadata from the served assets and combines it with proof targets to build CSP—missing or invalid metadata fails instead of widening CSP. No runtime URL switching or client-side credential storage exists.

## Reverse-proxy capability boundaries

- **Supported contract**: HTTPS on both legs (browser → proxy → dae). The proxy must verify dae's CA, rewrite `Host` to the actual API `IP:port`, preserve `Origin` (allowlisted in `web_origins`), unconditionally overwrite `X-Dae-Proxy: 1`, and never inject a long-lived key. HTTP and Unix upstreams are rejected so implicit Unix admin privileges are never lent to browsers.
- **Stripped vs. retained capabilities**: Any presence of `X-Dae-Proxy`, `Forwarded`, `X-Forwarded-*`, or `X-Real-IP` (even empty) strictly removes capabilities and never grants identity:
  - **Blocked behind proxy**: anonymous LAN access, all self-device/self-diagnostics endpoints, and browser CA/MITM verification (including public proof GETs).
  - **Retained behind proxy**: key/Cookie management, explicit-MAC management, and CA downloads.
  - Plain TCP cannot reliably detect an unmarked proxy—setting `X-Dae-Proxy: 1` is part of the deployment contract.
- **UI behavior**: Being same-origin with a reverse proxy proves neither device identity nor browser trust in dae's CA (only proxy-side TLS trust). When direct-access checks are denied, the UI shows unavailable while management views keep refreshing. See the [same-origin HTTPS reverse proxy example](../configuration/api-client.md#same-origin-https-reverse-proxy).
- **Monitoring lock release**: Monitoring requests authorize under the control-plane lock, then release it before running metrics/pprof handlers so long profiles never block reloads or pin a closed control plane. Unix monitoring and operational queries stay available while the control plane drains.

## Page access state

- The Web UI derives access mode from `auth_mode` in the protected Selectors response (`admin_enabled` gates admin controls). Even after login succeeds, this query must finish before admin or LAN controls unlock.
- `401` and `403` clear management access state; other errors show an operation failure without changing authorization state.
- Concurrent refreshes apply by request generation so stale rejections cannot overwrite newer confirmed privileges.
- Device self-service loads and verifies independently. Guest tabs keep polling and auto-recover when another tab signs in, without spamming errors while signed out.

## Certificate lifecycle and verification boundaries

- **CA ownership & reload**: `component/ca` handles loading, atomic init, public export, and leaf issuance. The daemon holds one immutable CA identity borrowed by API and MITM (`mitm` never reads paths or creates a CA). Explicit paths in top-level `certificate` are load-only with no fallback. If the default managed directory is missing, dae initializes a self-signed root CA (so Unix API can export it); corrupted or incomplete directories never auto-replace identity. Reload prepares candidate certs/services first and switches only on publication (reusing identity and leaf cache on matching fingerprint, switching API and MITM together on change).
- **TLS identity retirement**: Protocol detection stays in `internal/apiserver`'s generic listener layer, while the API service owns its leaf cert and handshake generation. Closing a listener, disabling HTTPS, or changing TLS identity waits for old issuance/persistence to finish before a successor uses the storage directory; in-flight handshakes that grabbed the old TLS config without an issued cert are rejected. Draining HTTP requests alone does not retire TLS identity.
- **API CA trust challenges**: Reading ordinary metadata can reuse an already accepted TLS connection and does not prove CA trust. API management leaf certs persist by CA fingerprint and router IP (handshake generation is always `0`, so renewal never counts as proof). `POST /api/certificate/tests` mints an ephemeral leaf cert + fresh key (never written to disk or MITM cache) bound to source IP, router IP, Origin, and issuance generation:
  - During TLS handshake (before HTTP path is visible), the listener picks the newest unexpired challenge cert for `(source IP, local IP)`, or the management cert if none exist. Clients sharing a source IP cannot isolate by tab; other source IPs keep using the management cert.
  - Proof GET succeeds only if its handshake used that challenge's cert (or a newer challenge cert), then consumes the challenge. Management cert or older-challenge connections get `409` and close (frontend retries within a bound). Concurrent challenges never invalidate each other and complete in any order. TLS session tickets are disabled to prevent resumption proofs.
  - **Limits**: at most **8** challenges per source IP and **64** globally (`429` on excess); **1-minute** expiry independent of MAC or MITM generation (X.509 validity adds 5 minutes for clock skew, capped at CA expiry). Expired challenges clean up on handshakes and challenge requests; daemon restart drops them. A browser exception for the management cert does not authorize challenge certs (new exception-based HTTPS connections may fail while a challenge is active, while the HTTP install page stays up). API tests never alter the persistent management cert, CA, or MITM cache.
- **Transparent MITM verification**: `component/mitm/verify` tracks separate short-lived challenges bound to device, Origin, virtual target, and runtime generation—at most **8** per verified MAC and **256** globally (`503` on excess), expiring after **1 minute**. Passes only when the browser gets a matching proof and an authenticated query confirms capture. CA changes clear both CA and MITM results; device or MITM-generation changes clear only interception results.
- **Browser task sharing**: Automatic and manual verification share an in-progress task only while CA, device, MITM generation, and access context stay valid. Completed tasks are not cached (manual retest starts fresh). Login/access changes invalidate pending tasks without erasing completed CA trust or confirmed direct-access denial; older tasks never overwrite newer results or retire newer tasks.
