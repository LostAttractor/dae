// SPDX-License-Identifier: AGPL-3.0-only

// Package client implements the dae HTTP API without importing daemon code.
package client

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
)

const DefaultEndpoint = "unix:///var/run/dae.sock"

// DefaultTimeout bounds API requests when Options.Timeout is zero.
const DefaultTimeout = 10 * time.Second

const maxResponseSize = 32 << 20

// Options are immutable after New. A Client can be shared by concurrent callers.
type Options struct {
	Endpoint string
	APIKey   string
	RootCAs  *x509.CertPool
	Timeout  time.Duration
}

type Client struct {
	base            string
	origin          string
	apiKey          string
	local           bool
	http            *http.Client
	timeoutExplicit bool
}

// Error is a non-success API response. StatusCode can be used with errors.AsType
// to distinguish authentication failures, conflicts, and reloads (503).
type Error struct {
	StatusCode int
	Message    string
}

func (e *Error) Error() string { return fmt.Sprintf("dae API: HTTP %d: %s", e.StatusCode, e.Message) }

func New(options Options) (*Client, error) {
	endpoint := cmp.Or(options.Endpoint, DefaultEndpoint)
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("API endpoint: %w", err)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("API endpoint must not contain credentials, query parameters, or a fragment")
	}
	// Own the transport: process-wide wrappers and proxies must not affect LAN identity.
	transport := &http.Transport{IdleConnTimeout: 90 * time.Second, ForceAttemptHTTP2: true}
	var origin string
	switch u.Scheme {
	case "unix":
		if u.Host != "" || !strings.HasPrefix(u.Path, "/") || u.Path == "/" {
			return nil, fmt.Errorf("Unix endpoint must be unix:///absolute/socket/path")
		}
		options.APIKey = "" // Unix administration uses socket permissions.
		socket := u.Path
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}
		endpoint = "http://localhost"
		origin = endpoint
	case "http", "https":
		if u.Scheme == "http" && options.APIKey != "" {
			return nil, fmt.Errorf("API credentials require an HTTPS endpoint")
		}
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: options.RootCAs}
		if u.Host == "" || (u.Path != "" && u.Path != "/") || strings.ContainsAny(endpoint, "?#") {
			return nil, fmt.Errorf("HTTP endpoint must be an origin without a path")
		}
		u.Path = ""
		ip, _ := netip.ParseAddr(u.Hostname())
		scoped := strings.HasPrefix(u.Host, "[") && ip.Zone() != "" && ip.Is6() && ip.IsLinkLocalUnicast()
		if scoped {
			// A zone selects the local interface for dialing, not an HTTP origin.
			_, portSuffix, _ := strings.CutLast(u.Host, "]")
			u.Host = "[" + ip.WithZone("").String() + "]" + portSuffix
		}
		origin, err = api.NormalizeOriginURL(u)
		if err != nil {
			return nil, fmt.Errorf("API endpoint: %w", err)
		}
		endpoint = origin
		if scoped {
			u, _ = url.Parse(origin)
			host := "[" + ip.String() + "]"
			if port := u.Port(); port != "" {
				host += ":" + port
			}
			u.Host = host
			endpoint = u.String()
		}
	default:
		return nil, fmt.Errorf("API endpoint requires unix, http, or https scheme")
	}
	timeout := cmp.Or(options.Timeout, DefaultTimeout)
	if timeout < 0 {
		return nil, fmt.Errorf("API timeout must be positive")
	}
	return &Client{base: endpoint, origin: origin, apiKey: options.APIKey, local: u.Scheme == "unix", timeoutExplicit: options.Timeout != 0, http: &http.Client{
		Transport: transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Close releases idle connections. It does not cancel active requests.
func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) Local() bool { return c.local }

// request is the single HTTP/JSON path for all operations. It never retries writes.
func (c *Client) request[T any](ctx context.Context, method, path string, body any, fingerprint string) (*T, error) {
	return c.requestStatus[T](ctx, method, path, body, fingerprint, http.StatusOK)
}

func (c *Client) sendJSON(ctx context.Context, method, path string, body any, fingerprint string, acceptStatus func(int) bool, configureHeaders ...func(http.Header)) ([]byte, int, error) {
	var payload []byte
	var err error
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPut || method == http.MethodDelete || method == http.MethodPost {
		req.Header.Set("X-Dae-API", "1")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if fingerprint != "" {
		req.Header.Set("X-Dae-MITM", fingerprint)
	}
	for _, configure := range configureHeaders {
		configure(req.Header)
	}
	response, err := c.send(req)
	if err != nil {
		return nil, 0, fmt.Errorf("contact dae API: %w", err)
	}
	defer response.Body.Close()
	accepted := acceptStatus(response.StatusCode)
	limit := int64(maxResponseSize)
	if !accepted {
		limit = 8 << 10
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, response.StatusCode, err
	}
	if !accepted {
		var detail struct {
			Error string `json:"error"`
		}
		if int64(len(data)) > limit {
			detail.Error = fmt.Sprintf("error response exceeds %d bytes", limit)
		} else if json.Unmarshal(data, &detail) != nil || detail.Error == "" {
			detail.Error = strings.TrimSpace(string(data))
		}
		if detail.Error == "" {
			detail.Error = response.Status
		}
		return nil, response.StatusCode, &Error{StatusCode: response.StatusCode, Message: detail.Error}
	}
	if int64(len(data)) > limit {
		return nil, response.StatusCode, fmt.Errorf("dae API response exceeds %d bytes", limit)
	}
	return data, response.StatusCode, nil
}

func (c *Client) requestStatus[T any](ctx context.Context, method, path string, body any, fingerprint string, status int, configureHeaders ...func(http.Header)) (*T, error) {
	data, _, err := c.sendJSON(ctx, method, path, body, fingerprint, func(code int) bool { return code == status }, configureHeaders...)
	if err != nil {
		return nil, err
	}
	var result *T
	if err := json.Unmarshal(data, &result, jsonv1.FormatDurationAsNano(true)); err != nil {
		return nil, fmt.Errorf("decode dae API response: %w", err)
	}
	if result == nil {
		return nil, fmt.Errorf("dae API returned null")
	}
	return result, nil
}

func (c *Client) DeviceStatus(ctx context.Context) (*api.DeviceStatus, error) {
	return c.request[api.DeviceStatus](ctx, "GET", "/api/device/status", nil, "")
}

// TrafficSeries fetches the process-wide multi-window traffic rate series
// (1m, 15m, 1h, or 24h) from POST /api/traffic/series.
func (c *Client) TrafficSeries(ctx context.Context, window string) (*api.TrafficSeriesResponse, error) {
	resp, err := c.request[api.TrafficSeriesResponse](ctx, http.MethodPost, "/api/traffic/series", api.TrafficSeriesRequest{Window: window}, "")
	if err != nil {
		return nil, err
	}
	if resp.Schema != api.TrafficSeriesSchemaVersion {
		return nil, fmt.Errorf("unsupported traffic series schema %d", resp.Schema)
	}
	return resp, nil
}

// DeviceTrafficSeries fetches the calling LAN device's multi-window traffic
// rate series (1m, 15m, 1h, or 24h) from POST /api/device/traffic/series.
func (c *Client) DeviceTrafficSeries(ctx context.Context, window string) (*api.TrafficSeriesResponse, error) {
	resp, err := c.request[api.TrafficSeriesResponse](ctx, http.MethodPost, "/api/device/traffic/series", api.TrafficSeriesRequest{Window: window}, "")
	if err != nil {
		return nil, err
	}
	if resp.Schema != api.TrafficSeriesSchemaVersion {
		return nil, fmt.Errorf("unsupported traffic series schema %d", resp.Schema)
	}
	return resp, nil
}

// StartMITMTest creates a browser MITM challenge URL; it does not perform the
// test on behalf of the client device or alter its MITM setting.
func (c *Client) StartMITMTest(ctx context.Context) (*api.MITMTest, error) {
	return c.requestStatus[api.MITMTest](ctx, "POST", "/api/device/mitm-tests", nil, "", http.StatusCreated)
}

func (c *Client) MITMTest(ctx context.Context, id string) (*api.MITMTest, error) {
	return c.request[api.MITMTest](ctx, "GET", "/api/device/mitm-tests/"+url.PathEscape(id), nil, "")
}

func (c *Client) Status(ctx context.Context) (*api.StatusSnapshot, error) {
	snapshot, err := c.request[api.StatusSnapshot](ctx, "GET", "/api/status", nil, "")
	if err != nil {
		return nil, err
	}
	if snapshot.Schema != api.StatusSchemaVersion {
		return nil, fmt.Errorf("unsupported status schema %d", snapshot.Schema)
	}
	for _, group := range snapshot.Groups {
		for _, node := range group.Nodes {
			if session := node.SessionDetail; session != nil {
				switch session.State {
				case "disconnected", "connecting", "connected", "closed":
				default:
					return nil, fmt.Errorf("node %q has invalid session state %q", node.ID, session.State)
				}
			}
			if !node.Recovery.RetryAt.IsZero() && node.Recovery.Phase != api.RecoveryBackoff {
				return nil, fmt.Errorf("node %q has inconsistent recovery retry time", node.ID)
			}
		}
	}
	return snapshot, nil
}

func (c *Client) Selectors(ctx context.Context) (*api.SelectorsResponse, error) {
	return c.request[api.SelectorsResponse](ctx, "GET", "/api/selectors", nil, "")
}

func (c *Client) SelectNode(ctx context.Context, group, nodeID string) (*api.SelectorState, error) {
	return c.request[api.SelectorState](ctx, "PUT", "/api/selectors/"+url.PathEscape(group), api.SelectNodeRequest{NodeID: nodeID}, "")
}

func (c *Client) ResetSelector(ctx context.Context, group string) (*api.SelectorState, error) {
	return c.request[api.SelectorState](ctx, "DELETE", "/api/selectors/"+url.PathEscape(group), nil, "")
}

// Probe queues one round of configured connectivity checks. HTTP 202 acknowledges
// acceptance, including coalescing with in-flight work; it is not a test result.
func (c *Client) Probe(ctx context.Context, request api.ProbeRequest) (*api.ProbeResponse, error) {
	return c.requestStatus[api.ProbeResponse](ctx, "POST", "/api/probes", request, "", http.StatusAccepted)
}

func escapeActionPath(action string) (string, error) {
	if action == "" {
		return "", fmt.Errorf("plugin action name is required")
	}
	segments := strings.Split(action, "/")
	for i, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid plugin action name %q", action)
		}
		segments[i] = url.PathEscape(seg)
	}
	return strings.Join(segments, "/"), nil
}

// InvokePluginAction invokes a plugin-defined admin action without retries.
// Any 2xx HTTP status is treated as success; if resp is non-nil and the
// response has a JSON body, it is decoded into resp.
func (c *Client) InvokePluginAction(ctx context.Context, instance, action string, req, resp any) error {
	if instance == "" {
		return fmt.Errorf("plugin instance is required")
	}
	escapedAction, err := escapeActionPath(action)
	if err != nil {
		return err
	}
	data, status, err := c.sendJSON(ctx, http.MethodPost, "/api/plugins/"+url.PathEscape(instance)+"/actions/"+escapedAction, req, "", func(code int) bool {
		return code >= 200 && code < 300
	})
	if err != nil {
		return err
	}
	if resp == nil || status == http.StatusNoContent || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, resp, jsonv1.FormatDurationAsNano(true)); err != nil {
		return fmt.Errorf("decode dae API response: %w", err)
	}
	return nil
}

func (c *Client) RefreshResources(ctx context.Context) (*api.Operation, error) {
	return c.requestStatus[api.Operation](ctx, "POST", "/api/resources/refresh", nil, "", http.StatusAccepted)
}

func (c *Client) SubmitOperation(ctx context.Context, request api.OperationRequest) (*api.Operation, error) {
	return c.requestStatus[api.Operation](ctx, "POST", "/api/operations", request, "", http.StatusAccepted)
}

// SubmitReloadWithLogs supplies the write end of an anonymous pipe for
// best-effort output. The caller owns both ends; keep the writer open until
// submission returns and use Operation to obtain the result.
func (c *Client) SubmitReloadWithLogs(ctx context.Context, request api.OperationRequest, logPipe *os.File) (*api.Operation, error) {
	if !c.local || request.Kind != "reload" || request.ExecutablePID != os.Getpid() || logPipe == nil {
		return nil, fmt.Errorf("reload logs require a local reload with the caller's PID and a log pipe")
	}
	fd := int(logPipe.Fd())
	if fd < 3 {
		return nil, fmt.Errorf("invalid reload log pipe descriptor")
	}
	status, err := c.requestStatus[api.Operation](ctx, "POST", "/api/operations", request, "", http.StatusAccepted, func(headers http.Header) {
		headers.Set(api.ReloadLogFDHeader, strconv.Itoa(fd))
	})
	runtime.KeepAlive(logPipe)
	return status, err
}

func (c *Client) Operation(ctx context.Context, id string) (*api.Operation, error) {
	return c.request[api.Operation](ctx, "GET", "/api/operations/"+url.PathEscape(id), nil, "")
}

func (c *Client) ResourceRefreshStatus(ctx context.Context) (*api.ResourceRefreshStatus, error) {
	return c.request[api.ResourceRefreshStatus](ctx, "GET", "/api/resources", nil, "")
}

func (c *Client) Device(ctx context.Context) (*api.DeviceState, error) {
	return c.request[api.DeviceState](ctx, "GET", "/api/device", nil, "")
}

func (c *Client) SetMembership(ctx context.Context, name string, joined bool) (*api.DeviceState, error) {
	method := "DELETE"
	if joined {
		method = "PUT"
	}
	return c.request[api.DeviceState](ctx, method, "/api/device/sets/"+url.PathEscape(name), nil, "")
}

// SetMITM explicitly enables or disables HTTPS modules for the calling device.
// Fingerprint must identify the CA certificate the user has verified.
func (c *Client) SetMITM(ctx context.Context, enabled bool, fingerprint string) (*api.DeviceState, error) {
	return c.request[api.DeviceState](ctx, "PUT", "/api/device/mitm", api.SetMITMRequest{Enabled: &enabled}, fingerprint)
}

func (c *Client) ResetMITM(ctx context.Context, fingerprint string) (*api.DeviceState, error) {
	return c.request[api.DeviceState](ctx, "DELETE", "/api/device/mitm", nil, fingerprint)
}

func (c *Client) Certificate(ctx context.Context) (*api.Certificate, error) {
	return c.request[api.Certificate](ctx, "GET", "/api/certificate", nil, "")
}

func (c *Client) send(request *http.Request) (*http.Response, error) {
	if c.apiKey != "" {
		request.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	return c.http.Do(request)
}
