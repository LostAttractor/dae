// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/component/pluginhost"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/internal/benchfixture"
	"github.com/daeuniverse/dae/internal/compiledplugins"
	"github.com/daeuniverse/dae/internal/mitmtest"
	"github.com/miekg/dns"
	log "github.com/sirupsen/logrus"
)

type pluginBenchmarkScenario struct {
	Config string           `json:"config"`
	HTTP   *pluginBenchHTTP `json:"http"`
	DNS    *pluginBenchDNS  `json:"dns"`
}

type pluginBenchBody struct {
	Body     string `json:"body"`
	BodyFile string `json:"body_file"`
}

func (body pluginBenchBody) read(b *testing.B, dir string) []byte {
	b.Helper()
	if body.BodyFile == "" {
		return []byte(body.Body)
	}
	if body.Body != "" {
		b.Fatal("specify body or body_file, not both")
	}
	data, err := os.ReadFile(pluginBenchPath(dir, body.BodyFile))
	if err != nil {
		b.Fatal(err)
	}
	return data
}

type pluginBenchHTTPResponse struct {
	pluginBenchBody
	Status   int         `json:"status"`
	Headers  http.Header `json:"headers"`
	Trailers http.Header `json:"trailers"`
}

type pluginBenchHTTP struct {
	Host    string      `json:"host"`
	Path    string      `json:"path"`
	Method  string      `json:"method"`
	Headers http.Header `json:"headers"`
	pluginBenchBody
	Origin struct {
		pluginBenchHTTPResponse
		EchoRequestBody bool `json:"echo_request_body"`
	} `json:"origin"`
	Expect           pluginBenchHTTPResponse `json:"expect"`
	AllowPassthrough bool                    `json:"allow_passthrough"`
}

type pluginBenchDNSResponse struct {
	Rcode  int      `json:"rcode"`
	Answer []string `json:"answer"`
}

type pluginBenchDNS struct {
	Name             string                 `json:"name"`
	Type             string                 `json:"type"`
	Upstream         pluginBenchDNSResponse `json:"upstream"`
	Expect           pluginBenchDNSResponse `json:"expect"`
	Cached           *bool                  `json:"expect_cached"`
	AllowPassthrough bool                   `json:"allow_passthrough"`
}

func pluginBenchPath(dir, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, path)
}

// BenchmarkConfiguredPlugins loads a dedicated test scenario through the
// generated registry. The default fixture uses a local Surge module.
func BenchmarkConfiguredPlugins(b *testing.B) {
	definitions := compiledplugins.Definitions()
	path := os.Getenv("DAE_BENCH_PLUGIN_SCENARIO")
	if path == "" {
		if _, ok := definitions["surge"]; !ok {
			b.Skip("default scenario requires compiled Surge; set DAE_BENCH_PLUGIN_SCENARIO for another plugin")
		}
		dir := b.TempDir()
		if err := os.CopyFS(dir, os.DirFS("testdata/plugin-benchmark")); err != nil {
			b.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, "bench.dae"), 0600); err != nil {
			b.Fatal(err)
		}
		path = filepath.Join(dir, "http.json")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		b.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		b.Fatal(err)
	}
	var scenario pluginBenchmarkScenario
	if err := json.Unmarshal(data, &scenario, json.RejectUnknownMembers(true)); err != nil {
		b.Fatal(err)
	}
	if scenario.Config == "" || (scenario.HTTP == nil && scenario.DNS == nil) {
		b.Fatal("scenario requires config and at least one http or dns case")
	}
	dir := filepath.Dir(path)
	configPath := pluginBenchPath(dir, scenario.Config)
	conf, _, err := config.Load(configPath)
	if err != nil {
		b.Fatal(err)
	}
	configured, err := configurePlugins(conf, definitions)
	if err != nil {
		b.Fatal(err)
	}
	if err := configured.Preflight(b.Context()); err != nil {
		b.Fatal(err)
	}
	if scenario.HTTP != nil {
		for major := 1; major <= 3; major++ {
			b.Run(fmt.Sprintf("HTTP/h%d", major), func(b *testing.B) {
				opts := mitm.Options{DisableHTTP: !conf.MITM.Enabled, BufferMemoryLimit: conf.MITM.BufferMemoryLimit}
				runConfiguredHTTPBench(b, scenario.HTTP, configured, opts, filepath.Dir(configPath), dir, major)
			})
		}
	}
	if scenario.DNS != nil {
		b.Run("DNS", func(b *testing.B) {
			opts := mitm.Options{DisableHTTP: true, BufferMemoryLimit: conf.MITM.BufferMemoryLimit}
			runConfiguredDNSBench(b, scenario.DNS, configured, opts, filepath.Dir(configPath))
		})
	}
}

func pluginBenchDial(ctx context.Context, network, address string) (net.Conn, error) {
	target, err := netip.ParseAddrPort(address)
	if err != nil || !target.Addr().Unmap().IsLoopback() {
		return nil, fmt.Errorf("benchmark host service requires a loopback IP address: %q", address)
	}
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func pluginBenchHTTPClient(b *testing.B, tlsConfig *tls.Config) *http.Client {
	transport := &http.Transport{DialContext: pluginBenchDial, TLSClientConfig: tlsConfig.Clone(), ForceAttemptHTTP2: true}
	b.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func loadPluginBenchHost(b *testing.B, configured *pluginhost.Configuration, opts mitm.Options, resourceDir string, client *http.Client) *mitm.Host {
	b.Helper()
	logger := log.New()
	logger.SetOutput(io.Discard)
	opts.Logger = log.NewEntry(logger)
	states := new(pluginhost.StatePool)
	b.Cleanup(func() {
		if err := states.Close(); err != nil {
			b.Error(err)
		}
	})
	host, err := mitm.Load(b.Context(), configured, opts,
		plugin.ResourceServices{BaseDir: resourceDir, HTTPClient: client, Logger: opts.Logger},
		plugin.RuntimeServices{BaseDir: b.TempDir(), HTTPClient: client, Logger: opts.Logger, SharedStates: states}, nil)
	if err != nil {
		b.Fatal(err)
	}
	if host == nil {
		b.Fatal("test config enables no compiled plugin instances")
	}
	startPluginBenchHost(b, host)
	return host
}

func startPluginBenchHost(b *testing.B, host *mitm.Host) {
	b.Helper()
	b.Cleanup(func() {
		if err := host.Close(); err != nil {
			b.Error(err)
		}
	})
	if err := host.Start(b.Context()); err != nil {
		b.Fatal(err)
	}
}

var errPluginBenchMismatch = errors.New("plugin benchmark response mismatch")

func runConfiguredHTTPBench(b *testing.B, scenario *pluginBenchHTTP, configured *pluginhost.Configuration, opts mitm.Options, resourceDir, scenarioDir string, major int) {
	if opts.DisableHTTP || scenario.Host == "" || strings.ContainsAny(scenario.Host, ":/?#@") {
		b.Fatal("HTTP benchmark requires mitm.enabled and a test TLS host name")
	}
	path := cmp.Or(scenario.Path, "/")
	if !strings.HasPrefix(path, "/") {
		b.Fatal("HTTP path must start with /")
	}
	origin, expected := scenario.Origin, scenario.Expect
	origin.Status = cmp.Or(origin.Status, http.StatusOK)
	if expected.Status < 200 || expected.Status > 599 || origin.Status < 200 || origin.Status > 599 {
		b.Fatal("HTTP responses require final status codes")
	}
	payload, before, after := scenario.read(b, scenarioDir), origin.read(b, scenarioDir), expected.read(b, scenarioDir)
	if origin.EchoRequestBody && (origin.Body != "" || origin.BodyFile != "") {
		b.Fatal("echo_request_body requires an origin without a fixed body")
	}
	fixture := mitmtest.NewHTTP(b, major, scenario.Host, benchfixture.OriginIP(b), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := before
		var err error
		if origin.EchoRequestBody {
			body, err = io.ReadAll(r.Body)
		} else {
			_, err = io.Copy(io.Discard, r.Body)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for name, values := range origin.Headers {
			w.Header()[http.CanonicalHeaderKey(name)] = values
		}
		for name := range origin.Trailers {
			w.Header().Add("Trailer", name)
		}
		w.WriteHeader(origin.Status)
		_, _ = w.Write(body)
		for name, values := range origin.Trailers {
			w.Header()[http.CanonicalHeaderKey(name)] = values
		}
	}))
	opts.Authority = fixture.Authority
	opts.UpstreamTLSConfig = &tls.Config{RootCAs: fixture.Roots}
	host := loadPluginBenchHost(b, configured, opts, resourceDir, pluginBenchHTTPClient(b, opts.UpstreamTLSConfig))
	var matched []string
	for _, instance := range host.Instances() {
		if _, ok := instance.Plugin.(plugin.HTTPPlugin); ok && slices.ContainsFunc(instance.Plan.HTTP, func(scope plugin.HTTPScope) bool {
			return scope.Match(scenario.Host, 443)
		}) {
			matched = append(matched, instance.ID)
		}
	}
	b.Logf("matching HTTP plugin instances: %v", matched)
	via := benchfixture.ConfiguredOutbound(b)
	client := fixture.Client(b, host, via)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	headers := make(http.Header, len(scenario.Headers))
	for name, values := range scenario.Headers {
		headers[http.CanonicalHeaderKey(name)] = values
	}
	check := func(client *http.Client, scratch []byte) error {
		req, err := http.NewRequestWithContext(b.Context(), scenario.Method, fixture.URL+path, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header = headers.Clone()
		response, err := client.Do(req)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if err := fixture.CheckResponse(response); err != nil {
			return err
		}
		if response.StatusCode != expected.Status {
			return fmt.Errorf("%w: HTTP status %d, expected %d", errPluginBenchMismatch, response.StatusCode, expected.Status)
		}
		if err := checkPluginBenchHeaders(response.Header, expected.Headers); err != nil {
			return err
		}
		left := after
		for {
			n, err := response.Body.Read(scratch)
			if n > len(left) || !bytes.Equal(scratch[:n], left[:n]) {
				return fmt.Errorf("%w: HTTP body at offset %d", errPluginBenchMismatch, len(after)-len(left))
			}
			left = left[n:]
			if err == io.EOF {
				if len(left) != 0 {
					return fmt.Errorf("%w: HTTP body ended %d bytes early", errPluginBenchMismatch, len(left))
				}
				return checkPluginBenchHeaders(response.Trailer, expected.Trailers)
			}
			if err != nil {
				return err
			}
		}
	}
	if !scenario.AllowPassthrough {
		if len(matched) == 0 {
			b.Fatal("HTTP host matches no configured HTTP plugin")
		}
		baseline, err := mitm.New(opts)
		if err != nil {
			b.Fatal(err)
		}
		startPluginBenchHost(b, baseline)
		plain := fixture.Client(b, baseline, via)
		plain.CheckRedirect = client.CheckRedirect
		requirePluginBenchEffect(b, check(plain, make([]byte, 32<<10)))
	}
	clients := min(4, runtime.GOMAXPROCS(0))
	buffers := make([][]byte, clients)
	for worker := range buffers {
		buffers[worker] = make([]byte, min(len(after)+1, 32<<10))
	}
	mitmtest.RunParallel(b, clients, int64(len(payload)+len(after)), func(worker int) error {
		return check(client, buffers[worker])
	})
}

func checkPluginBenchHeaders(got, expected http.Header) error {
	for name, values := range expected {
		if !slices.Equal(got.Values(name), values) {
			return fmt.Errorf("%w: HTTP field %q", errPluginBenchMismatch, name)
		}
	}
	return nil
}

func requirePluginBenchEffect(b *testing.B, err error) {
	b.Helper()
	if err == nil {
		b.Fatal("expected result also matches without plugins; set allow_passthrough for an intentional passthrough case")
	}
	if !errors.Is(err, errPluginBenchMismatch) {
		b.Fatalf("plugin-free comparison: %v", err)
	}
}

func runConfiguredDNSBench(b *testing.B, scenario *pluginBenchDNS, configured *pluginhost.Configuration, opts mitm.Options, resourceDir string) {
	qtype := uint16(dns.TypeA)
	if scenario.Type != "" {
		var ok bool
		qtype, ok = dns.StringToType[strings.ToUpper(scenario.Type)]
		if !ok {
			b.Fatal("unknown DNS type")
		}
	}
	if _, valid := dns.IsDomainName(scenario.Name); !valid || scenario.Name == "" {
		b.Fatal("DNS case requires a question name")
	}
	query := new(dns.Msg).SetQuestion(dns.Fqdn(scenario.Name), qtype)
	parseAnswers := func(records []string) []dns.RR {
		answer := make([]dns.RR, 0, len(records))
		for _, line := range records {
			rr, err := dns.NewRR(line)
			if err != nil {
				b.Fatal(err)
			}
			answer = append(answer, rr)
		}
		return answer
	}
	upstream := new(dns.Msg).SetReply(query)
	upstream.Rcode, upstream.Answer = scenario.Upstream.Rcode, parseAnswers(scenario.Upstream.Answer)
	upstreamPacket := plugin.DNSMessage(upstream)
	expected := parseAnswers(scenario.Expect.Answer)
	client := pluginBenchHTTPClient(b, nil)
	host := loadPluginBenchHost(b, configured, opts, resourceDir, client)
	destination := netip.MustParseAddrPort("127.0.0.1:53")
	req := plugin.NewDNSExchange(plugin.DNSRequest{
		DNSPacket: plugin.DNSMessage(query), Network: "udp", Source: netip.MustParseAddrPort("127.0.0.1:12345"),
		Destination: destination, OriginalDestination: destination, SourceOrigin: plugin.SourceLocal, Egress: "benchmark-loopback",
	}, plugin.DNSExchangeOptions{
		DialContext: func(ctx context.Context, network, addr, _ string) (net.Conn, error) {
			return pluginBenchDial(ctx, network, addr)
		},
		Client: client,
	})
	var matched []string
	for _, instance := range host.Instances() {
		_, middleware := instance.Plugin.(plugin.DNSPlugin)
		_, cache := instance.Plugin.(plugin.DNSUpstreamCache)
		_, observer := instance.Plugin.(plugin.DNSObserver)
		scopes := instance.Plan.DNS
		if (middleware || cache || observer) && slices.ContainsFunc(scopes, func(scope plugin.DNSScope) bool {
			return scope.MatchPacket(req.DNSPacket)
		}) || observer && len(scopes) == 0 {
			matched = append(matched, instance.ID)
		}
	}
	b.Logf("matching DNS plugin instances: %v", matched)
	exchange := func(h *mitm.Host) (*plugin.DNSResponse, error) {
		ctx, cancel := context.WithTimeout(b.Context(), 5*time.Second)
		defer cancel()
		request := req.Copy()
		return h.HandleDNS(ctx, request, func(context.Context, *plugin.DNSExchange) (*plugin.DNSResponse, error) {
			return &plugin.DNSResponse{DNSPacket: upstreamPacket, ReceivedAt: time.Now()}, nil
		}, func(response *plugin.DNSResponse) error {
			if err := request.ValidateResponse(response, true); err != nil {
				return err
			}
			h.ObserveDNS(ctx, request, response)
			return nil
		})
	}
	check := func(h *mitm.Host) error {
		response, err := exchange(h)
		if err != nil {
			return err
		}
		if response == nil {
			return errors.New("DNS plugin returned no response")
		}
		msg := response.MessageCopy()
		// Cached records may age during a benchmark; IsDuplicate ignores TTL.
		if msg == nil || msg.Rcode != scenario.Expect.Rcode || !slices.EqualFunc(msg.Answer, expected, dns.IsDuplicate) {
			return fmt.Errorf("%w: DNS RCODE or answers", errPluginBenchMismatch)
		}
		if scenario.Cached != nil && response.Cached != *scenario.Cached {
			return fmt.Errorf("%w: DNS cached=%t", errPluginBenchMismatch, response.Cached)
		}
		return nil
	}
	if !scenario.AllowPassthrough {
		if len(matched) == 0 {
			b.Fatal("DNS question matches no configured DNS plugin")
		}
		requirePluginBenchEffect(b, check(nil))
	}
	// Seed caches once before the harness checks/times the expected outcome.
	if _, err := exchange(host); err != nil {
		b.Fatal(err)
	}
	mitmtest.RunParallel(b, min(4, runtime.GOMAXPROCS(0)), 0, func(int) error { return check(host) })
}
