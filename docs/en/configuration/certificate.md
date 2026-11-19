# Local CA and Client Certificates

dae manages a single local CA shared by the API HTTPS server and transparent MITM. Setting `api.listen` alone serves both HTTP and HTTPS pages plus the full API on that port—MITM does not need to be enabled.

## Automatic initialization and persistence

You do not need to configure certificate paths. During configuration preparation, if no explicit CA is configured and the managed directory does not exist, dae automatically generates a self-signed root CA. This runs even when the TCP API and `mitm.enabled` are off, so the Unix API can still export the public certificate.

| Item | Default |
| --- | --- |
| Managed directory | `/var/lib/dae/pki` (mode `0700`) |
| Public certificate | `ca.pem` (mode `0644`) |
| Private key | `ca.key` (mode `0600`) |
| Common name & validity | `dae Local CA`, 3650 days |

Key storage and lifecycle rules:

- **Base directory & reuse**: `DAE_LOCATION_CACHE` changes the base directory; the managed CA always lives in its `pki` subdirectory. Startups, reloads, and MITM toggles reuse the same CA. Disabling TCP API listening or MITM never deletes or regenerates it. Generation publishes the directory atomically, preserving a single identity even under concurrent initialization.
- **No silent replacement**: If files in an existing managed directory are missing, corrupted, expired, mismatched, or have unsafe permissions, startup or reload fails instead of silently generating a new CA (a failed reload keeps the running configuration). Restore the files or explicitly configure a new CA. Back up the entire `pki` directory, including `ca.key`—do not treat it as disposable cache. Startup logs record the accepted CA's SHA-256 fingerprint.
- **Client trust**: Automatic generation only provides the server identity; clients must still install and trust `ca.pem`. The private key never leaves the dae host.
- **API management leaf certificates**: Stored separately under `$DAE_LOCATION_CACHE/api-tls` (default `/var/lib/dae/api-tls`), keyed by CA fingerprint and router IP, as atomic mode-`0600` PEM files. Each certificate is valid for 90 days (capped by CA expiry) and reused across restarts and reloads until missing or expired. Corrupted, mismatched, or unsafe-permission files are rejected rather than replaced.
- **Temporary test & MITM certificates**: CA trust tests issue a separate in-memory leaf certificate and key for the 1-minute challenge (plus 5 minutes for client clock skew, capped by CA expiry, without extending the challenge deadline). Only new TLS connections from the initiating source IP to that router IP receive it; once proved or expired and no challenges remain for that address pair, new connections revert to the management certificate. Clients sharing a source IP share this temporary selection. Tests never rewrite `api-tls` files, and restarts discard pending challenges. Short-lived MITM leaf certificates use their own separate in-memory cache.

## Explicit CA configuration and commands

To bring your own CA, configure the top-level `certificate` block:

```text
certificate {
  ca_cert: '/srv/dae/home.pem'
  ca_key: '/srv/dae/home.key'
}
```

- Set both `ca_cert` and `ca_key`, or leave both empty.
- Relative paths resolve against `DAE_LOCATION_CACHE`.
- Explicit paths are load-only: missing files are not auto-generated, and dae does not fall back to the managed CA.

Inspect or export the public certificate with the CLI:

```sh
sudo dae ca info
sudo dae ca export --format pem
sudo dae ca export --format der --output /tmp/dae-ca.cer
sudo dae ca export --format mobileconfig --output /tmp/dae-ca.mobileconfig
```

- `dae ca info` reads only the public certificate and prints its validity, serial number, and SHA-256 fingerprint.
- `dae ca export` exports only the public certificate (defaulting to PEM on stdout) and refuses to overwrite existing output files.
- Both commands default to the managed directory (ensure your terminal uses the same `DAE_LOCATION_CACHE` as the service; see [Cache directory (Chinese)](../../zh/configuration/cache-directory.md)) and accept `--cert` to read another public certificate.

You can pre-generate the managed CA with `sudo dae ca generate`, or generate a separate CA at explicit paths (resolved relative to the current working directory):

```sh
sudo dae ca generate --cert /srv/dae/home.pem \
  --key /srv/dae/home.key --name 'Home dae CA' --valid-days 3650
```

`generate` refuses to overwrite existing files or an existing managed directory.

To rotate an existing CA:

1. Generate the new CA at new paths, then install and trust it on your clients.
2. Update the `certificate` block and reload dae. After publishing the new identity, old TLS connections cannot read the new CA's metadata (ordinary reloads keeping the same CA preserve HTTPS connections).
3. Once verified, remove the old certificate from clients and archive or delete the old private key.

## Providing downloads for iPhone / iPad

You can serve the CA profile directly on your LAN without enabling MITM. Configure `global { lan_interface: br-lan }` and `api { listen: 9080 allow_lan_anonymous: true }` (using your actual LAN interface), reload, and open `http://<router-lan-ip>:9080/` in Safari.

The native API requires a direct IP connection, and a bare port requires `global.lan_interface` (if no interface matches, it waits rather than falling back to all addresses). The HTTP page is an anonymous setup guide only and does not accept API keys. If `allow_lan_anonymous` is disabled, export `ca.pem` or `ca.mobileconfig` over the local Unix API and distribute it through a trusted channel.

1. Match the page's SHA-256 fingerprint against the dae startup log or `dae ca info`.
2. Open **Certificate & browser verification → Download** and choose **Configuration profile** (`ca.mobileconfig`).
3. Install the profile in **Settings → General → VPN & Device Management**.
4. Enable full trust in **Settings → General → About → Certificate Trust Settings** (manual installation alone does not grant TLS trust; see [Apple's instructions](https://support.apple.com/en-us/102390)).
5. Return to the page and click **Test certificate**. Once **CA trust** shows **CA trusted by this browser**, you can switch to `https://<router-lan-ip>:9080/`.
6. For transparent MITM, enable MITM in dae and set **HTTPS Modules** to **On** for this device. The page automatically re-tests and shows the **HTTPS interception** result.

Turn off MITM for the device before removing the profile.

### Verification and proxy notes

- **Direct IP required for verification**: Through an HTTPS reverse proxy, key/cookie access can still download the CA, but self-device features and browser CA/MITM verification are unavailable. Browser trust in the proxy's certificate, proxy trust in dae's CA, and browser trust in dae's CA are three distinct facts—a proxy's upstream TLS handshake cannot prove browser trust. Availability depends on actual direct connectivity and authorization, including in development mode.
- **How trust testing works**: Tests serve a fresh in-memory challenge certificate for `(source IP, router IP)` and require a new TLS handshake, so previously accepted certificate warnings never count as CA trust. Test directly from the HTTP setup page without opening HTTPS first; while a challenge is active, new HTTPS connections relying only on a management-certificate exception may be rejected (fall back to the HTTP setup page to install and trust the CA). Tests verify only the invoking browser—not the OS or other apps—and require neither a device MAC nor MITM. Transparent MITM runs a second short-lived challenge against a virtual IP:443 to confirm actual capture and decryption; see [Certificate and MITM tests](api.md#certificate-and-mitm-tests).
- **Cookies and hostname isolation**: HTTPS login sessions use the `__Host-dae-session` HttpOnly cookie, which the HTTP setup page never uses. Because cookies are not isolated by port, use a dedicated management hostname when hosting through a [same-origin HTTPS reverse proxy](api-client.md#same-origin-https-reverse-proxy).
