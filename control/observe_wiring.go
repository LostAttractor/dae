// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"cmp"
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/common/assets"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/network"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/internal/routingabi"
	log "github.com/sirupsen/logrus"
)

const (
	directTCPPollInterval       = 2500 * time.Millisecond
	observeClientSetCacheMaxAge = time.Second
)

type observeClientSetCache struct {
	builtAt time.Time
	byMAC   map[[6]byte][]string
}

// KernelObserveActive reports whether this hub currently requests kernel telemetry.
func (h *ObserveHub) KernelObserveActive() bool {
	if h == nil {
		return false
	}
	return h.kernelEventsCfg.Load() && h.FlowCollectionActive()
}

// PrepareMoon stages a configuration update before the daemon accepts it.
func (r *Runtime) PrepareMoon(previous, cfg config.Observability, finder *assets.LocationFinder) (*PreparedMoon, error) {
	hub := r.ObserveHub()
	if !cfg.Enabled {
		if hub == nil {
			return nil, nil
		}
		disable, err := r.KeyLog().PrepareConfig(keylog.Config{PurgeOnDisable: true})
		if err != nil {
			return nil, err
		}
		return &PreparedMoon{runtime: r, disable: disable}, nil
	}
	update := &PreparedMoon{runtime: r}
	if hub == nil {
		hub = NewObserveHub(ObserveHubOptions{
			Keylog:          r.KeyLog(),
			FlowHistorySize: cfg.FlowHistorySize,
		})
		hub.nextFlowID = &r.observeFlowIDs
		hub.borrowKeylog = true
		update.start = hub
	}
	var err error
	if update.start != nil {
		update.settings, err = hub.prepareObservability(nil, cfg, finder)
	} else {
		update.settings, err = hub.PrepareObservability(previous, cfg, finder)
	}
	if err != nil {
		update.Discard()
		return nil, err
	}
	return update, nil
}

type PreparedMoon struct {
	runtime  *Runtime
	start    *ObserveHub
	disable  *keylog.PreparedConfig
	settings *PreparedObservability
}

func (p *PreparedMoon) Discard() {
	if p == nil {
		return
	}
	p.settings.Discard()
	p.disable.Discard()
	p.disable = nil
	if p.start != nil {
		_ = p.start.Close()
		p.start = nil
	}
}

func (p *PreparedMoon) Commit() {
	if p == nil {
		return
	}
	p.settings.Commit()
	if p.start != nil {
		r := p.runtime
		if p.start.FlowCollectionActive() {
			p.start.markFlowSessionStart()
		}
		r.observeHub.Store(p.start)
		r.mu.Lock()
		current := r.current
		r.mu.Unlock()
		current.attachObserveHub(p.start, false)
		p.start = nil
	}
	if p.disable != nil {
		p.disable.Commit()
		r := p.runtime
		hub := r.observeHub.Swap(nil)
		hub.SetControlPlaneHooks(nil)
		r.mu.Lock()
		planes := slices.Collect(maps.Values(r.planes))
		r.mu.Unlock()
		for _, plane := range planes {
			plane.detachObserveHub()
		}
		if err := hub.Close(); err != nil {
			log.WithError(err).Warn("Close Moon observability")
		}
		p.disable = nil
	}
}

// ConfigureFromConfig applies config.Observability settings (GeoIP, history
// ring size, kernel_flow_events, and keylog) onto the process-lifetime hub.
func (h *ObserveHub) ConfigureFromConfig(cfg config.Observability, finder *assets.LocationFinder) error {
	prepared, err := h.prepareObservability(nil, cfg, finder)
	if err != nil {
		return err
	}
	prepared.Commit()
	return nil
}

// ReloadObservability applies changed settings and rechecks GeoIP assets.
func (h *ObserveHub) ReloadObservability(previous, cfg config.Observability, finder *assets.LocationFinder) error {
	prepared, err := h.PrepareObservability(previous, cfg, finder)
	if err != nil {
		return err
	}
	prepared.Commit()
	return nil
}

// PrepareObservability checks the file sink before a reload publishes services.
func (h *ObserveHub) PrepareObservability(previous, cfg config.Observability, finder *assets.LocationFinder) (*PreparedObservability, error) {
	return h.prepareObservability(&previous, cfg, finder)
}

// PreparedObservability holds the settings transaction until commit or discard.
type PreparedObservability struct {
	hub      *ObserveHub
	previous *config.Observability
	config   config.Observability
	finder   *assets.LocationFinder
	keylog   *keylog.PreparedConfig
}

func (h *ObserveHub) prepareObservability(previous *config.Observability, cfg config.Observability, finder *assets.LocationFinder) (*PreparedObservability, error) {
	if h == nil {
		return nil, nil
	}
	h.settingsMu.Lock()
	p := &PreparedObservability{hub: h, previous: previous, config: cfg, finder: finder}
	if h.Keylog != nil && (previous == nil || !reflect.DeepEqual(previous.Keylog, cfg.Keylog)) {
		var err error
		p.keylog, err = PrepareObservabilityKeylog(h.Keylog, cfg.Keylog)
		if err != nil {
			p.Discard()
			return nil, err
		}
	}
	return p, nil
}

// PrepareObservabilityKeylog validates the settings and opens the configured sink when needed.
func PrepareObservabilityKeylog(manager *keylog.Manager, cfg config.ObservabilityKeylog) (*keylog.PreparedConfig, error) {
	legs, err := keylog.ParseLegs(cfg.Legs)
	if err != nil {
		return nil, err
	}
	prepared, err := manager.PrepareConfig(keylog.Config{
		Enabled:      cfg.Enabled,
		Legs:         legs,
		FilePath:     cfg.File,
		MaxFileMB:    cfg.MaxFileMB,
		MaxBackups:   cfg.MaxBackups,
		MaxAgeDays:   cfg.MaxAgeDays,
		RingCapacity: cfg.RingCapacity,
	})
	if err != nil {
		return nil, fmt.Errorf("prepare TLS keylog manager: %w", err)
	}
	return prepared, nil
}

func (p *PreparedObservability) Discard() {
	if p == nil || p.hub == nil {
		return
	}
	p.keylog.Discard()
	p.hub.settingsMu.Unlock()
	p.hub = nil
}

func (p *PreparedObservability) Commit() {
	if p == nil || p.hub == nil {
		return
	}
	defer p.Discard()
	p.keylog.Commit()
	h, previous, cfg := p.hub, p.previous, p.config
	var history *int
	var kernel *bool
	if previous == nil || previous.FlowHistorySize != cfg.FlowHistorySize {
		history = &cfg.FlowHistorySize
	}
	if previous == nil || previous.KernelFlowEvents != cfg.KernelFlowEvents {
		kernel = &cfg.KernelFlowEvents
	}
	if history != nil || kernel != nil {
		h.configureCollection(history, kernel)
	}
	if h.Geo == nil {
		mgr, err := NewObserveGeoManager(cfg.GeoIP, p.finder)
		h.Geo = mgr
		if err != nil {
			log.WithError(err).Warn("Initialize GeoIP engine; continuing with partial/fallback geolocation")
		}
	} else {
		if err := h.Geo.Reload(cfg.GeoIP, p.finder); err != nil {
			log.WithError(err).Warn("Reload GeoIP engine; keeping previous geolocation")
		}
	}
}

// MITMObserver returns a mitm.FlowObserver adapter that records intercepted
// HTTP/WebSocket/gRPC exchanges into this ObserveHub.
func (h *ObserveHub) MITMObserver() mitm.FlowObserver {
	if h == nil {
		return nil
	}
	return hubMITMObserver{hub: h}
}

type hubMITMObserver struct {
	hub *ObserveHub
}

func (o hubMITMObserver) Active() bool {
	return !o.hub.closedAtomic.Load() && o.hub.inspectActive.Load()
}

func (o hubMITMObserver) MetadataSession() *time.Time { return o.hub.l7Session.Load() }

func (o hubMITMObserver) ObserveHTTP(ev *mitm.HTTPExchangeEvent) {
	if ev == nil || !o.hub.beginIngest() {
		return
	}
	defer o.hub.ingestMu.RUnlock()
	if (ev.MetadataSession != nil && ev.MetadataSession != o.MetadataSession()) || (ev.MetadataSession == nil && !o.Active()) {
		return
	}
	o.hub.recordL7Exchange(convertMITMExchangeEvent(ev))
}

func convertMITMExchangeEvent(ev *mitm.HTTPExchangeEvent) ObserveL7RecordInput {
	flowID := ev.FlowID
	if flowID == 0 {
		flowID = ev.Ingress.FlowID
	}
	ex := api.L7Exchange{
		ID:               ev.ID,
		FlowID:           flowID,
		ConnectionID:     ev.ConnectionID,
		RequestID:        ev.RequestID,
		StartedAt:        ev.StartedAt,
		DurationMS:       float64(ev.Duration) / float64(time.Millisecond),
		Scheme:           ev.Scheme,
		Protocol:         ev.Protocol,
		Kind:             ev.Kind,
		ALPN:             ev.ALPN,
		SNI:              ev.SNI,
		ConnectionHost:   ev.ConnectionHost,
		RequestAuthority: ev.RequestAuthority,
		Coalesced:        ev.Coalesced,
		Method:           ev.Method,
		URL:              ev.URL,
		Host:             ev.Host,
		Path:             ev.Path,
		Status:           ev.Status,
		Outcome:          ev.Outcome,
		ContentType:      ev.ContentType,
		RequestBytes:     ev.RequestBytes,
		ResponseBytes:    ev.ResponseBytes,
		HasRequestBody:   ev.RequestBody != nil && len(ev.RequestBody.Data) > 0,
		HasResponseBody:  ev.ResponseBody != nil && len(ev.ResponseBody.Data) > 0,
		PluginMutated:    ev.PluginMutated,
		LocalResponse:    ev.LocalResponse,
		TLSClientRandom:  ev.TLSClientRandom,
		Error:            ev.Error,
	}
	if ev.Upstream != nil {
		ex.Upstream = &api.L7Upstream{
			Outbound:         ev.Upstream.Outbound,
			OriginalOutbound: ev.Upstream.OriginalOutbound,
			Dialer:           ev.Upstream.Dialer,
			Target:           ev.Upstream.DialTarget,
			Mark:             ev.Upstream.Mark,
			Direct:           ev.Upstream.Direct,
			Reused:           ev.Upstream.Reused,
			Policy:           ev.Upstream.Policy,
		}
	}
	client := &api.L7ClientInfo{
		PID:         ev.Client.PID,
		ProcessName: ev.Client.ProcessName,
		IfIndex:     ev.Client.IfIndex,
	}
	if ev.Client.Source.IsValid() {
		client.SourceIP = ev.Client.Source.Addr().Unmap().String()
		client.SourcePort = int(ev.Client.Source.Port())
	}
	if ev.Client.MAC != [6]byte{} {
		client.MAC = net.HardwareAddr(ev.Client.MAC[:]).String()
	} else if ev.Ingress.DeviceMAC != [6]byte{} {
		client.MAC = net.HardwareAddr(ev.Ingress.DeviceMAC[:]).String()
	}
	if client.PID == 0 {
		client.PID = ev.Ingress.Pid
	}
	if client.ProcessName == "" {
		client.ProcessName = ev.Ingress.Pname
	}
	if client.IfIndex == 0 {
		client.IfIndex = ev.Ingress.Ifindex
	}
	ex.Client = client

	detail := api.L7ExchangeDetail{
		Schema:   api.ObserveSchemaVersion,
		Exchange: ex,
		Timings: api.L7Timings{
			TLSMS:        float64(ev.Timings.TLS) / float64(time.Millisecond),
			PluginReqMS:  float64(ev.Timings.PluginReq) / float64(time.Millisecond),
			DialMS:       float64(ev.Timings.Dial) / float64(time.Millisecond),
			TTFBMS:       float64(ev.Timings.TTFB) / float64(time.Millisecond),
			PluginRespMS: float64(ev.Timings.PluginResp) / float64(time.Millisecond),
			TransferMS:   float64(ev.Timings.Transfer) / float64(time.Millisecond),
		},
		RequestHeaders:   convertMITMHeaders(ev.RequestHeaders),
		ResponseHeaders:  convertMITMHeaders(ev.ResponseHeaders),
		ResponseTrailers: convertMITMHeaders(ev.ResponseTrailers),
		PluginSteps:      convertMITMPluginSteps(ev.PluginSteps),
		WSRxBytes:        ev.WSRxBytes,
		WSTxBytes:        ev.WSTxBytes,
		WSRxFrames:       ev.WSRxFrames,
		WSTxFrames:       ev.WSTxFrames,
		WSFrames:         convertMITMWSFrames(ev.WSFrames),
	}
	if ev.GRPC != nil {
		detail.GRPC = &api.L7GRPCInfo{
			Service:         ev.GRPC.Service,
			Method:          ev.GRPC.Method,
			Encoding:        ev.GRPC.Encoding,
			Status:          ev.GRPC.Status,
			Message:         ev.GRPC.Message,
			RequestFrames:   ev.GRPC.RequestFrames,
			ResponseFrames:  ev.GRPC.ResponseFrames,
			RequestLengths:  slices.Clone(ev.GRPC.RequestLengths),
			ResponseLengths: slices.Clone(ev.GRPC.ResponseLengths),
		}
	}

	in := ObserveL7RecordInput{
		Detail:       detail,
		TLSVersion:   ev.TLSVersion,
		TLSCipher:    ev.TLSCipher,
		metadataOnly: ev.MetadataSession != nil,
	}
	if ev.RequestBody != nil {
		in.Detail.RequestBodyTruncated = ev.RequestBody.Truncated
		in.Detail.RequestBodyOmitted = ev.RequestBody.OmittedReason
		in.RequestBody = &ObserveL7BodyInput{
			Data:            ev.RequestBody.Data,
			ContentType:     ev.RequestBody.ContentType,
			ContentEncoding: ev.RequestBody.ContentEncoding,
			GRPCEncoding:    ev.RequestBody.GRPCEncoding,
			RawBytes:        ev.RequestBody.RawBytes,
			Truncated:       ev.RequestBody.Truncated,
			OmittedReason:   ev.RequestBody.OmittedReason,
		}
	}
	if ev.ResponseBody != nil {
		in.Detail.ResponseBodyTruncated = ev.ResponseBody.Truncated
		in.Detail.ResponseBodyOmitted = ev.ResponseBody.OmittedReason
		in.ResponseBody = &ObserveL7BodyInput{
			Data:            ev.ResponseBody.Data,
			ContentType:     ev.ResponseBody.ContentType,
			ContentEncoding: ev.ResponseBody.ContentEncoding,
			GRPCEncoding:    ev.ResponseBody.GRPCEncoding,
			RawBytes:        ev.ResponseBody.RawBytes,
			Truncated:       ev.ResponseBody.Truncated,
			OmittedReason:   ev.ResponseBody.OmittedReason,
		}
	}
	return in
}

func convertMITMHeaders(in []mitm.HeaderField) []api.L7Header {
	if len(in) == 0 {
		return nil
	}
	out := make([]api.L7Header, len(in))
	for i, h := range in {
		out[i] = api.L7Header{Name: h.Name, Value: h.Value, Redacted: h.Redacted, Length: h.Length}
	}
	return out
}

func convertMITMPluginSteps(in []mitm.PluginStepTrace) []api.L7PluginStep {
	if len(in) == 0 {
		return nil
	}
	out := make([]api.L7PluginStep, len(in))
	for i, s := range in {
		var diffs []api.L7HeaderDiff
		if len(s.HeaderChanges) > 0 {
			diffs = make([]api.L7HeaderDiff, len(s.HeaderChanges))
			for j, d := range s.HeaderChanges {
				diffs[j] = api.L7HeaderDiff{Side: d.Side, Action: d.Action, Name: d.Name}
			}
		}
		out[i] = api.L7PluginStep{
			InstanceID:    s.InstanceID,
			Type:          s.Type,
			MatchedScope:  s.MatchedScope,
			DurationMS:    float64(s.Duration) / float64(time.Millisecond),
			Action:        s.Action,
			RewrittenURL:  s.RewrittenURL,
			LocalStatus:   s.LocalStatus,
			HeaderChanges: diffs,
			BodyAction:    s.BodyAction,
			Error:         s.Error,
		}
	}
	return out
}

func convertMITMWSFrames(in []mitm.WSFrameSummary) []api.L7WSFrame {
	if len(in) == 0 {
		return nil
	}
	out := make([]api.L7WSFrame, len(in))
	for i, f := range in {
		frame := api.L7WSFrame{
			Seq:        f.Seq,
			Direction:  f.Direction,
			Timestamp:  f.Timestamp,
			Opcode:     f.Opcode,
			Fin:        f.Fin,
			PayloadLen: f.PayloadLen,
			Truncated:  f.Truncated,
		}
		if len(f.Preview) > 0 {
			if f.Opcode == "text" && utf8.Valid(f.Preview) {
				frame.Encoding = "utf8"
				frame.Preview = string(f.Preview)
			} else {
				frame.Encoding = "base64"
				frame.Preview = base64.StdEncoding.EncodeToString(f.Preview)
			}
		}
		out[i] = frame
	}
	return out
}

// --- ControlPlane <-> ObserveHub Wiring ---

func (c *ControlPlane) observeHub() *ObserveHub {
	if c == nil {
		return nil
	}
	if c.observeHubOverride != nil {
		return c.observeHubOverride
	}
	if c.core != nil && c.core.bpf != nil && c.core.bpf.Runtime != nil {
		return c.core.bpf.Runtime.ObserveHub()
	}
	return nil
}

// An explicitly collected L7 exchange or TLS key may have an ID without an L3 record.
func (h *ObserveHub) diagnosticFlowID() uint64 {
	if h != nil && (h.l7Session.Load() != nil || h.inspectActive.Load() || h.Keylog.Enabled()) {
		return h.NextFlowID()
	}
	return 0
}

// attachObserveHub wires a published ControlPlane generation into the
// process-lifetime ObserveHub: kernel flow sink, ControlPlaneHooks (Explain,
// dynamic kernel observe flags, transactional MITM Inspect update), node geo
// sync, direct-TCP BatchLookup poller, and reload broadcast.
func (c *ControlPlane) attachObserveHub(hub *ObserveHub, isReload bool) {
	if c == nil || hub == nil {
		return
	}
	if c.observeHub() == nil {
		c.observeHubOverride = hub
	}
	if host := c.MITMHost(); host.Observer() != hub.MITMObserver() {
		host.SetObserver(hub.MITMObserver())
	}

	profiles := make(map[uint32]string)
	if c.routingMatcher != nil {
		for _, p := range c.routingMatcher.profileInfo {
			profiles[p.ID] = p.Name
		}
	}
	outbounds := make([]string, len(c.outbounds))
	for i, g := range c.outbounds {
		if g != nil {
			outbounds[i] = g.Name
		}
	}

	hub.kernelObsMu.Lock()
	var clockErr error
	if hub.kernelClock.at.IsZero() {
		hub.kernelClock, clockErr = readKernelMonotonicClock()
	}
	clock := hub.kernelClock
	hub.kernelObsMu.Unlock()
	if clockErr != nil {
		log.WithError(clockErr).Warn("Read kernel flow event clock")
	}
	c.SetFlowEventSink(func(ev KernelFlowEvent, sni string) {
		session := hub.flowSession.Load()
		if session == nil {
			return
		}
		if ev.EventType == FlowEventSNI {
			hub.recordKernelFlowSNI(ev.FlowID, ev.Generation, sni)
			return
		}
		if !hub.KernelObserveActive() {
			if ev.EventType != FlowEventClose {
				return
			}
			hub.flowsMu.RLock()
			_, pending := hub.pendingKernelCloses[ev.FlowID]
			tracked := hub.activeByID[ev.FlowID] != nil || pending
			hub.flowsMu.RUnlock()
			if !tracked {
				return
			}
		}
		if ev.EventType == FlowEventOpen && ev.FlowID == 0 {
			return
		}
		at := clock.anchored(time.Now()).eventTime(ev.TimestampNS)
		// The kernel ring can still contain records from before Moon was enabled.
		// CLOSE carries the original flow's duration, including across reloads.
		if !at.IsZero() && at.Add(-time.Duration(ev.DurationMS)*time.Millisecond).Before(*session) {
			return
		}
		in := c.convertKernelFlowEvent(ev, profiles, outbounds, at)
		in.session = session
		hub.RecordKernelFlowEvent(in)
	})

	hooks := &ObserveControlPlaneHooks{
		Generation:                c.routingGeneration,
		KernelFlowEventsSupported: c.core != nil && c.core.bpf != nil && c.core.bpf.ObserveFlags != nil,
		KernelReaderRunning:       c.kernelEventReaderRunning,
		MITMEnabled:               c.mitmHTTPEnabled(),
		SetKernelFlowEvents: func(enabled bool, session *time.Time) error {
			var flags uint32
			if enabled {
				flags = ObserveFlagFlowEvents
			} else if session != nil {
				flags = routingabi.OBSERVE_DRAIN_FLOWS
			}
			var since uint64
			if session != nil {
				if clockErr != nil {
					return clockErr
				}
				since = uint64(clock.ns + session.Sub(clock.at).Nanoseconds())
			}
			return c.setObserveFlags(flags, since)
		},
		LookupKernelFlow: c.lookupKernelFlow,
		HasPolicy:        c.hasActivePolicy,
		Explain: func(ctx context.Context, req api.ExplainRequest) (api.ExplainResponse, error) {
			resp, err := c.Explain(ctx, req, false)
			if err != nil {
				return api.ExplainResponse{}, err
			}
			if resp == nil {
				return api.ExplainResponse{}, fmt.Errorf("%w: empty explain response", ErrObserveUnavailable)
			}
			return *resp, nil
		},
		InspectStatus: func(context.Context) (api.InspectStatus, error) {
			return c.currentInspectStatus(), nil
		},
		UpdateInspect: func(_ context.Context, cfg api.InspectUpdateRequest) (api.InspectStatus, error) {
			return c.applyRuntimeInspectConfig(cfg)
		},
		DomainEvidence: func(ip netip.Addr) []api.DomainEvidenceRecord {
			if c.core == nil || c.core.domainRegistry == nil {
				return nil
			}
			return c.core.domainRegistry.EvidenceForIP(ip, time.Now())
		},
		InterfaceName: c.interfaceName,
		ResolveClientMAC: func(rawIP string) string {
			return c.resolveLANClientMAC(rawIP)
		},
		ResolveClientHostname: func(rawIP string) string {
			addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
			if err != nil {
				return ""
			}
			return c.resolveLANHostname(addr)
		},
		TrimHostname:      c.trimObserveHostname,
		NodeHealth:        c.collectObserveNodeHealth,
		InterfaceSnapshot: c.collectObserveInterfaces,
		InboundProbes:     c.collectInboundProbeSummary,
	}
	if c.core != nil && c.core.bpf != nil && c.core.bpf.Runtime != nil {
		c.core.bpf.Runtime.kernelLinks.setWanIfindexMap(c.core.bpf.WanIfindexMap)
		if mgr := c.interfaceManager(); mgr != nil {
			c.core.bpf.Runtime.kernelLinks.ensureBridgeFDB(mgr)
		}
	}
	hub.SetControlPlaneHooks(hooks)
	c.rebuildClientSetCache()

	if hub.Geo != nil {
		hub.Geo.SyncNodes(c.collectNodeEndpoints())
	}
	c.RefreshRouterOrigin()
	if c.core != nil && c.core.netmon != nil {
		c.observeOriginWatch.Do(func() {
			c.core.netmon.Register(func(_, next network.HostNetworkSnapshot) {
				if current := c.observeHub(); current != nil && current.generation.Load() == c.routingGeneration {
					c.syncRouterOriginFromSnapshot(current, next)
				}
			})
		})
		if hub.Geo != nil && c.ctx != nil {
			go func() {
				if hub.Geo.WaitGeoReady(c.ctx) == nil && hub.hooks.Load() == hooks {
					c.RefreshRouterOrigin()
				}
			}()
		}
	}

	if isReload {
		hub.EmitReload(c.routingGeneration)
	}
}

// RefreshRouterOrigin reprojects the current WAN addresses against the active GeoIP database.
func (c *ControlPlane) RefreshRouterOrigin() {
	hub := c.observeHub()
	if c == nil || hub == nil || hub.Aggregator == nil {
		return
	}
	if c.core != nil && c.core.netmon != nil {
		c.syncRouterOriginFromSnapshot(hub, c.core.netmon.Snapshot())
	}
}

func (c *ControlPlane) syncRouterOriginFromSnapshot(hub *ObserveHub, snapshot network.HostNetworkSnapshot) {
	if hub == nil || hub.Aggregator == nil || hub.Geo == nil {
		return
	}
	hub.Aggregator.SetRouterOriginLocation(hub.Geo.ResolveRouterOriginFromSnapshot(snapshot))
}

func (c *ControlPlane) mitmHTTPEnabled() bool {
	if c == nil {
		return false
	}
	if c.MITMHost() == nil {
		return false
	}
	// DNS-only plugins construct a mitm.Host with DisableHTTP=true and do not
	// compile the dynamic mitm.inspect eBPF capture gate.
	if c.routingState != nil {
		return c.HasInspectCapture()
	}
	return true
}

func (c *ControlPlane) hasActivePolicy(name string) bool {
	if c == nil || name == "" || c.routingMatcher == nil {
		return false
	}
	for _, p := range c.routingMatcher.profileInfo {
		if p.Name == name {
			return true
		}
	}
	return false
}

func sanitizeNodeEndpointAddress(address, link string) string {
	if s := strings.TrimSpace(address); s != "" {
		if strings.Contains(s, "://") {
			if u, err := url.Parse(s); err == nil {
				return u.Host
			}
			return ""
		}
		if _, after, ok := strings.Cut(s, "@"); ok {
			s = after
		}
		if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
			s = s[:idx]
		}
		return s
	}
	if l := strings.TrimSpace(link); l != "" {
		if u, err := url.Parse(l); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return ""
}

func (c *ControlPlane) collectObserveNodeHealth() map[string]ObserveNodeHealth {
	if c == nil || len(c.outbounds) == 0 {
		return nil
	}
	out := make(map[string]ObserveNodeHealth)
	for _, group := range c.outbounds {
		if group == nil || group.Name == consts.OutboundDirect.String() || group.Name == consts.OutboundBlock.String() {
			continue
		}
		var (
			healthyCount   int
			unhealthyCount int
			unknownCount   int
			latSum         float64
			latCnt         int
		)
		for _, d := range group.Dialers {
			if d == nil {
				continue
			}
			id := cmp.Or(d.StatsID(), d.Name)
			st := d.RuntimeStatus()
			nh := nodeHealthStatus(d.ChecksConnectivity(), st)
			var topoHealth string
			switch nh {
			case api.NodeHealthHealthy:
				topoHealth = "healthy"
				healthyCount++
			case api.NodeHealthConfirming:
				topoHealth = "warning"
			case api.NodeHealthUnhealthy:
				topoHealth = "degraded"
				unhealthyCount++
			default:
				topoHealth = "unknown"
				unknownCount++
			}
			var latMS float64
			if nh == api.NodeHealthHealthy && st.HasLatency {
				latMS = float64(st.Latency.Last) / float64(time.Millisecond)
				latSum += latMS
				latCnt++
			}
			entry := ObserveNodeHealth{Health: topoHealth, LatencyMS: latMS}
			out["out:node:"+id] = entry
			if d.Name != "" && d.Name != id {
				out["out:node:"+d.Name] = entry
			}
		}
		if len(group.Dialers) > 0 {
			groupHealth := "unknown"
			switch {
			case healthyCount == len(group.Dialers):
				groupHealth = "healthy"
			case healthyCount > 0:
				groupHealth = "warning"
			case unhealthyCount > 0:
				groupHealth = "degraded"
			case unknownCount == len(group.Dialers):
				groupHealth = "unknown"
			}
			var avgLat float64
			if latCnt > 0 {
				avgLat = latSum / float64(latCnt)
			}
			out["out:group:"+strings.ToLower(group.Name)] = ObserveNodeHealth{Health: groupHealth, LatencyMS: avgLat}
		}
	}
	return out
}

func (c *ControlPlane) collectNodeEndpoints() []ObserveNodeEndpoint {
	var out []ObserveNodeEndpoint
	seen := make(map[string]struct{})
	for _, group := range c.outbounds {
		if group == nil || group.Name == consts.OutboundDirect.String() || group.Name == consts.OutboundBlock.String() {
			continue
		}
		for _, d := range group.Dialers {
			if d == nil {
				continue
			}
			id := d.StatsID()
			if id == "" {
				id = d.Name
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			addr := sanitizeNodeEndpointAddress(d.Address, d.Link)
			out = append(out, ObserveNodeEndpoint{
				NodeID:   id,
				NodeName: d.Name,
				Outbound: group.Name,
				Address:  addr,
			})
		}
	}
	return out
}

func (c *ControlPlane) applyInitialMITMInspect(cfg config.MITMInspect) error {
	scope, err := cfg.Scope()
	if err != nil {
		return err
	}
	c.observeInspectMu.Lock()
	c.observeInspect = mitmInspectConfigToAPI(cfg)
	c.observeInspectMu.Unlock()
	if !c.HasInspectCapture() {
		return nil
	}
	return c.ApplyInspectCapture(InspectCaptureConfig{
		Enabled: cfg.Enabled,
		Scope:   scope,
	})
}

// SyncMITMInspect synchronizes the MITM host inspect settings, dynamic eBPF
// inspect capture gate, cached API inspect state, and ObserveHub active flag
// during an in-place service reload.
func (c *ControlPlane) SyncMITMInspect(cfg config.MITMInspect) error {
	return c.syncMITMInspect(cfg, true)
}

// SetPreparedMITMInspect restores runtime policy before the plane is published.
func (c *ControlPlane) SetPreparedMITMInspect(cfg config.MITMInspect) error {
	return c.syncMITMInspect(cfg, false)
}

func (c *ControlPlane) syncMITMInspect(cfg config.MITMInspect, published bool) error {
	if c == nil {
		return nil
	}
	c.observeInspectTxMu.Lock()
	defer c.observeInspectTxMu.Unlock()

	scope, err := cfg.Scope()
	if err != nil {
		return err
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = mitm.DefaultInspectMaxBodyBytes
	}
	mitmCfg := mitm.InspectConfig{
		Enabled:       cfg.Enabled,
		Scope:         scope,
		CaptureBody:   cfg.CaptureBody,
		MaxBodyBytes:  maxBody,
		RedactHeaders: cfg.RedactHeaders,
	}

	if err := c.publishInspectPolicy(c.MITMHost(), mitmCfg); err != nil {
		return err
	}

	c.observeInspectMu.Lock()
	c.observeInspect = mitmInspectConfigToAPI(cfg)
	c.observeInspectMu.Unlock()

	if hub := c.observeHub(); published && hub != nil {
		hub.SetInspectActive(c.currentInspectStatus().Active)
	}
	return nil
}

// The map replacement can fail. Publish the new HTTP policy only after it succeeds.
func (c *ControlPlane) publishInspectPolicy(host *mitm.Host, cfg mitm.InspectConfig) error {
	if c.HasInspectCapture() {
		if err := c.ApplyInspectCapture(InspectCaptureConfig{Enabled: cfg.Enabled, Scope: cfg.Scope}); err != nil {
			return err
		}
	}
	host.SetInspect(cfg)
	return nil
}

func mitmInspectConfigToAPI(cfg config.MITMInspect) api.InspectConfig {
	ports := make([]int, len(cfg.Ports))
	for i, p := range cfg.Ports {
		ports[i] = int(p)
	}
	redact := cfg.RedactHeaders
	return api.InspectConfig{
		Enabled:       cfg.Enabled,
		Hosts:         slices.Clone(cfg.Host),
		Ports:         ports,
		CaptureBody:   cfg.CaptureBody,
		MaxBodyBytes:  cfg.MaxBodyBytes,
		RedactHeaders: &redact,
	}
}

func (c *ControlPlane) currentInspectStatus() api.InspectStatus {
	c.observeInspectMu.RLock()
	cfg := c.observeInspect
	c.observeInspectMu.RUnlock()
	cfg.Hosts = slices.Clone(cfg.Hosts)
	cfg.Ports = slices.Clone(cfg.Ports)
	host := c.MITMHost()
	mitmEnabled := c.mitmHTTPEnabled()
	active := false
	omitted := 0
	if mitmEnabled && host != nil {
		actual := host.Inspect()
		active = actual.Enabled && slices.ContainsFunc(actual.Scope, func(rule plugin.HostRule) bool { return !rule.Exclude })
		if c.core != nil && c.core.domainRegistry != nil {
			g := c.core.domainRegistry
			g.mu.Lock()
			if g.inspect != nil {
				omitted = len(g.inspect.waiting)
			}
			g.mu.Unlock()
		}
	}
	return api.InspectStatus{
		Schema:            api.ObserveSchemaVersion,
		MITMEnabled:       mitmEnabled,
		Active:            active,
		Config:            cfg,
		OmittedCandidates: omitted,
	}
}

// RuntimeInspectConfig returns the currently applied inspection policy for a
// successor whose static inspection policy is unchanged.
func (c *ControlPlane) RuntimeInspectConfig() config.MITMInspect {
	state := c.currentInspectStatus().Config
	ports := make([]uint16, len(state.Ports))
	for i, port := range state.Ports {
		ports[i] = uint16(port)
	}
	return config.MITMInspect{
		Enabled:       state.Enabled,
		Host:          state.Hosts,
		Ports:         ports,
		CaptureBody:   state.CaptureBody,
		MaxBodyBytes:  state.MaxBodyBytes,
		RedactHeaders: state.RedactHeaders == nil || *state.RedactHeaders,
	}
}

// applyRuntimeInspectConfig transactionally updates both mitm.Host.SetInspect
// and the dynamic eBPF inspect capture gate (ApplyInspectCapture) without reload.
func (c *ControlPlane) applyRuntimeInspectConfig(update api.InspectUpdateRequest) (api.InspectStatus, error) {
	c.observeInspectTxMu.Lock()
	defer c.observeInspectTxMu.Unlock()

	req := update.Apply(c.currentInspectStatus().Config)
	host := c.MITMHost()
	if host == nil || !c.mitmHTTPEnabled() {
		if req.Enabled {
			return api.InspectStatus{}, fmt.Errorf("%w: mitm is disabled in configuration", ErrObserveConflict)
		}
		return c.currentInspectStatus(), nil
	}

	ports := make([]uint16, 0, len(req.Ports))
	for _, p := range req.Ports {
		if p <= 0 || p > 65535 {
			return api.InspectStatus{}, fmt.Errorf("%w: invalid inspect port %d", ErrObserveInvalid, p)
		}
		ports = append(ports, uint16(p))
	}
	if len(ports) == 0 {
		ports = slices.Clone(config.DefaultMITMInspectPorts)
	}
	scope, err := config.ParseInspectScope(req.Hosts, ports)
	if err != nil {
		return api.InspectStatus{}, fmt.Errorf("%w: %v", ErrObserveInvalid, err)
	}

	if req.Enabled && !slices.ContainsFunc(scope, func(rule plugin.HostRule) bool { return !rule.Exclude }) {
		return api.InspectStatus{}, fmt.Errorf("%w: configure at least one allowed inspect host before enabling inspection", ErrObserveInvalid)
	}
	redact := true
	if req.RedactHeaders != nil {
		redact = *req.RedactHeaders
	}
	maxBody := req.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = mitm.DefaultInspectMaxBodyBytes
	}
	if maxBody > mitm.MaxInspectMaxBodyBytes {
		return api.InspectStatus{}, fmt.Errorf("%w: max_body_bytes exceeds %d", ErrObserveInvalid, mitm.MaxInspectMaxBodyBytes)
	}

	mitmCfg := mitm.InspectConfig{
		Enabled:       req.Enabled,
		Scope:         scope,
		CaptureBody:   req.CaptureBody,
		MaxBodyBytes:  maxBody,
		RedactHeaders: redact,
	}

	if err := c.publishInspectPolicy(host, mitmCfg); err != nil {
		return api.InspectStatus{}, err
	}

	storedPorts := make([]int, len(ports))
	for i, p := range ports {
		storedPorts[i] = int(p)
	}
	normalizedAPI := api.InspectConfig{
		Enabled:       req.Enabled,
		Hosts:         slices.Clone(req.Hosts),
		Ports:         storedPorts,
		CaptureBody:   req.CaptureBody,
		MaxBodyBytes:  maxBody,
		RedactHeaders: &redact,
	}
	c.observeInspectMu.Lock()
	c.observeInspect = normalizedAPI
	c.observeInspectMu.Unlock()

	st := c.currentInspectStatus()
	if hub := c.observeHub(); hub != nil {
		hub.SetInspectActive(st.Active)
	}
	return st, nil
}

// --- Flow Record Conversion Helpers ---

func (c *ControlPlane) ruleAttribution(ruleID uint16, profileID uint32, generation uint32) *api.FlowRuleAttribution {
	if c == nil {
		return nil
	}
	var policy string
	if c.routingMatcher != nil {
		for _, p := range c.routingMatcher.profileInfo {
			if p.ID == profileID {
				policy = p.Name
				break
			}
		}
	}
	if ruleID == RouteRuleNone {
		if policy == "" && generation == 0 {
			return nil
		}
		return &api.FlowRuleAttribution{Generation: generation, Policy: policy}
	}
	expr, _, _, sources, ok := c.RuleMetadata(ruleID)
	if !ok && policy == "" && generation == 0 {
		return nil
	}
	return &api.FlowRuleAttribution{
		Generation: generation,
		Policy:     policy,
		RuleID:     strconv.FormatUint(uint64(ruleID), 10),
		Expression: expr,
		Sources:    sources,
	}
}

func (c *ControlPlane) interfaceManager() *network.InterfaceManager {
	if c == nil || c.core == nil {
		return nil
	}
	if c.core.bpf != nil && c.core.bpf.Runtime != nil && c.core.bpf.Runtime.interfaces != nil {
		return c.core.bpf.Runtime.interfaces
	}
	return c.core.ownedInterfaces
}

func (c *ControlPlane) bridgeFDBTracker() *network.BridgeFDBTracker {
	if c == nil || c.core == nil || c.core.kernelLinks == nil {
		return nil
	}
	mgr := c.interfaceManager()
	if mgr == nil {
		return nil
	}
	return c.core.kernelLinks.ensureBridgeFDB(mgr)
}

func (c *ControlPlane) collectObserveInterfaces() []api.TopologyInterface {
	mgr := c.interfaceManager()
	if mgr == nil {
		return nil
	}
	var lanIfaces, wanIfaces map[uint32]struct{}
	if c.core != nil && c.core.kernelLinks != nil {
		lanIfaces, wanIfaces = c.core.kernelLinks.attachedInterfaceRoles()
	}
	snap := mgr.Snapshot(lanIfaces, wanIfaces)
	if len(snap.Interfaces) == 0 {
		return nil
	}
	out := make([]api.TopologyInterface, len(snap.Interfaces))
	for i, info := range snap.Interfaces {
		out[i] = api.TopologyInterface{
			IfIndex:       info.IfIndex,
			Name:          info.Name,
			Kind:          info.Kind,
			Role:          info.Role,
			MasterIfIndex: info.MasterIfIndex,
			MasterName:    info.MasterName,
			BridgePorts:   info.BridgePorts,
			Up:            info.Up,
		}
	}
	return out
}

func (c *ControlPlane) collectInboundProbeSummary() api.InboundProbeSummary {
	stats := c.ReadInboundProbeStats()
	if len(stats) == 0 {
		return api.InboundProbeSummary{}
	}
	var summary api.InboundProbeSummary
	byIface := make(map[string]uint64)
	for _, st := range stats {
		switch st.Reason {
		case "rate_limited":
			summary.BudgetDropped += st.Packets
		case "no_local_listener":
			if st.Protocol == "udp" {
				summary.UDPNoLocalListener += st.Packets
			} else {
				summary.TCPSYNNoLocalListener += st.Packets
			}
		}
		if name := c.interfaceName(st.Ifindex); name != "" {
			byIface[name] += st.Packets
		} else if st.Ifindex > 0 {
			byIface["if"+strconv.FormatUint(uint64(st.Ifindex), 10)] += st.Packets
		}
	}
	if len(byIface) > 0 {
		summary.ByInterface = byIface
	}
	return summary
}

func (c *ControlPlane) resolveBridgePort(bridgeIfIndex uint32, physinif uint32, mac [6]byte) (portIdx uint32, portName string, vlan int) {
	if physinif > 0 {
		return physinif, c.interfaceName(physinif), 0
	}
	if bridgeIfIndex == 0 || mac == [6]byte{} {
		return 0, "", 0
	}
	mgr := c.interfaceManager()
	if mgr == nil || !mgr.IsBridge(int(bridgeIfIndex)) {
		return 0, "", 0
	}
	fdb := c.bridgeFDBTracker()
	if fdb == nil {
		return 0, "", 0
	}
	entry, ok := fdb.Lookup(bridgeIfIndex, mac)
	if !ok {
		return 0, "", 0
	}
	name := entry.PortName
	if name == "" && entry.PortIfIndex > 0 {
		name = c.interfaceName(entry.PortIfIndex)
	}
	return entry.PortIfIndex, name, int(entry.VLAN)
}

func (c *ControlPlane) resolveInterfaceIndexByName(name string) uint32 {
	if name == "" {
		return 0
	}
	if mgr := c.interfaceManager(); mgr != nil {
		snap := mgr.Snapshot(nil, nil)
		if info, ok := snap.ByName[name]; ok {
			return info.IfIndex
		}
	}
	if iface, err := net.InterfaceByName(name); err == nil && iface.Index > 0 {
		return uint32(iface.Index)
	}
	return 0
}

func (c *ControlPlane) enrichIdentityFields(flow *api.FlowRecord, srcAddr netip.Addr, mac [6]byte, origin plugin.SourceOrigin, ifindex, physinif uint32) {
	switch origin {
	case plugin.SourceLAN:
		flow.Origin = "lan"
	case plugin.SourceLocal:
		flow.Origin = "local"
	}
	if mac != [6]byte{} {
		flow.MAC = net.HardwareAddr(mac[:]).String()
		if sets := c.clientSetsForMAC(mac); len(sets) > 0 {
			flow.ClientSets = sets
		}
	}
	if ifindex > 0 {
		flow.IfIndex = ifindex
		flow.Interface = c.interfaceName(ifindex)
		if origin == plugin.SourceLocal {
			flow.EgressIfIndex = ifindex
			flow.EgressInterface = flow.Interface
		} else {
			flow.IngressIfIndex = ifindex
			flow.IngressInterface = flow.Interface
		}
	}
	if physinif > 0 {
		flow.PhysicalIfIndex = physinif
	}
	if origin != plugin.SourceLocal {
		if portIdx, portName, vlan := c.resolveBridgePort(ifindex, physinif, mac); portIdx > 0 || portName != "" {
			flow.BridgePortIfIndex = portIdx
			flow.BridgePort = portName
			flow.BridgeVLAN = vlan
			if flow.PhysicalIfIndex == 0 && portIdx > 0 {
				flow.PhysicalIfIndex = portIdx
			}
		}
	}
	if srcAddr.IsValid() && origin == plugin.SourceLAN {
		if host := c.resolveLANHostname(srcAddr); host != "" {
			flow.Hostname = host
		}
	}
}

func (c *ControlPlane) resolveLANClientMAC(rawIP string) string {
	if c == nil || c.core == nil || c.core.bpf == nil || c.core.bpf.Runtime == nil {
		return ""
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	mac, ok := c.core.bpf.Runtime.LookupLANClientMAC(ctx, addr)
	if !ok {
		return ""
	}
	return net.HardwareAddr(mac[:]).String()
}

func (c *ControlPlane) rebuildClientSetCache() *observeClientSetCache {
	if c == nil || c.settings == nil || c.routingState == nil {
		return nil
	}
	byMAC := make(map[[6]byte][]string)
	for _, name := range c.clientSets() {
		for _, mac := range c.settings.Members(name) {
			byMAC[mac] = append(byMAC[mac], name)
		}
	}
	cache := &observeClientSetCache{
		builtAt: time.Now(),
		byMAC:   byMAC,
	}
	c.observeClientSets.Store(cache)
	return cache
}

func (c *ControlPlane) clientSetsForMAC(mac [6]byte) []string {
	if c == nil || c.settings == nil || c.routingState == nil {
		return nil
	}
	cache := c.observeClientSets.Load()
	if cache == nil || time.Since(cache.builtAt) > observeClientSetCacheMaxAge {
		if c.observeClientSetsBusy.CompareAndSwap(false, true) {
			cache = c.rebuildClientSetCache()
			c.observeClientSetsBusy.Store(false)
		} else if cache == nil {
			cache = c.observeClientSets.Load()
		}
	}
	if cache == nil {
		return nil
	}
	return cache.byMAC[mac]
}

func (c *ControlPlane) convertKernelFlowEvent(ev KernelFlowEvent, profiles map[uint32]string, outbounds []string, at time.Time) ObserveKernelFlowInput {
	src, dst := ev.SourceAddrPort(), ev.DestAddrPort()
	proto := "tcp"
	switch consts.L4ProtoType(ev.L4Proto) {
	case consts.L4ProtoType_UDP, consts.L4ProtoType_UDP | consts.L4ProtoType_uTP:
		proto = "udp"
	}
	ipVer := 4
	if ev.IsIPv6() {
		ipVer = 6
	}
	direction := "outbound"
	origin := plugin.SourceLocal
	if ev.IsInbound() {
		direction = "inbound"
	} else if !ev.IsWAN() {
		origin = plugin.SourceLAN
	}

	outboundName := consts.OutboundIndex(ev.Outbound).String()
	if i := int(ev.Outbound); i < len(outbounds) && outbounds[i] != "" {
		outboundName = outbounds[i]
	}
	verdict := "direct"
	if consts.OutboundIndex(ev.Outbound) == consts.OutboundBlock {
		verdict = "block"
	} else if consts.OutboundIndex(ev.Outbound) != consts.OutboundDirect {
		verdict = "proxy"
	}

	var origOutbound string
	if ev.OriginalOutbound != ev.Outbound {
		origOutbound = consts.OutboundIndex(ev.OriginalOutbound).String()
		if i := int(ev.OriginalOutbound); i < len(outbounds) && outbounds[i] != "" {
			origOutbound = outbounds[i]
		}
	}

	var reason string
	if int(ev.Reason) < len(kernelRouteReasons) {
		reason = kernelRouteReasons[ev.Reason]
	}
	var closeReason string
	switch ev.CloseReason {
	case FlowCloseFIN:
		closeReason = "fin"
	case FlowCloseRST:
		closeReason = "rst"
	case FlowCloseUDPTimeout:
		closeReason = "udp_timeout"
	}

	var domain string
	if !ev.IsInbound() && c.core != nil && c.core.domainRegistry != nil {
		domain = c.core.domainRegistry.dnsHint(dst.Addr())
	}

	if at.IsZero() {
		at = time.Now()
	}
	flow := api.FlowRecord{
		FlowID:           ev.FlowID,
		Direction:        direction,
		Datapath:         "kernel",
		Verdict:          verdict,
		Protocol:         proto,
		IPVersion:        ipVer,
		StartedAt:        at,
		UpdatedAt:        at,
		DurationMS:       int64(ev.DurationMS),
		CloseReason:      closeReason,
		SourceIP:         src.Addr().Unmap().String(),
		SourcePort:       int(src.Port()),
		DestIP:           dst.Addr().Unmap().String(),
		DestPort:         int(dst.Port()),
		Domain:           domain,
		PID:              ev.PID,
		ProcessName:      ev.ProcessName(),
		DSCP:             int(ev.DSCP),
		Mark:             ev.Mark,
		Outbound:         outboundName,
		OriginalOutbound: origOutbound,
		Reason:           reason,
		Rule:             c.ruleAttribution(ev.RuleID, ev.Profile, ev.Generation),
		UploadBytes:      ev.UploadBytes,
		DownloadBytes:    ev.DownloadBytes,
	}
	if flow.Rule != nil && flow.Rule.Policy == "" {
		flow.Rule.Policy = profiles[ev.Profile]
	}
	if ev.IsInbound() {
		flow.Origin = "wan"
		if ev.MAC != [6]byte{} {
			flow.MAC = net.HardwareAddr(ev.MAC[:]).String()
			if sets := c.clientSetsForMAC(ev.MAC); len(sets) > 0 {
				flow.ClientSets = sets
			}
		}
		if ev.Ifindex > 0 {
			flow.IngressIfIndex = ev.Ifindex
			flow.IngressInterface = c.interfaceName(ev.Ifindex)
			flow.IfIndex = ev.Ifindex
			flow.Interface = flow.IngressInterface
		}
		if ev.EgressIfindex > 0 {
			flow.EgressIfIndex = ev.EgressIfindex
			flow.EgressInterface = c.interfaceName(ev.EgressIfindex)
		}
		if ev.Physinif > 0 {
			flow.PhysicalIfIndex = ev.Physinif
		}
		if !ev.IsWAN() {
			if portIdx, portName, vlan := c.resolveBridgePort(ev.EgressIfindex, ev.Physinif, ev.MAC); portIdx > 0 || portName != "" {
				flow.BridgePortIfIndex = portIdx
				flow.BridgePort = portName
				flow.BridgeVLAN = vlan
				if flow.PhysicalIfIndex == 0 && portIdx > 0 {
					flow.PhysicalIfIndex = portIdx
				}
			}
			if dst.Addr().IsValid() {
				if host := c.resolveLANHostname(dst.Addr()); host != "" {
					flow.Hostname = host
				}
			}
		}
		if ev.IsDNAT() {
			if nat := ev.NATDestAddrPort(); nat.IsValid() {
				flow.NATDestIP = nat.Addr().Unmap().String()
				flow.NATDestPort = int(nat.Port())
			}
		}
	} else {
		primaryIf := ev.RouteLogIfindex()
		c.enrichIdentityFields(&flow, src.Addr(), ev.MAC, origin, primaryIf, ev.Physinif)
		if ev.EgressIfindex > 0 {
			flow.EgressIfIndex = ev.EgressIfindex
			flow.EgressInterface = c.interfaceName(ev.EgressIfindex)
		}
	}

	evType := ObserveKernelFlowOpen
	switch ev.EventType {
	case FlowEventClose:
		evType = ObserveKernelFlowClose
		flow.ClosedAt = at
		flow.StartedAt = at.Add(-time.Duration(ev.DurationMS) * time.Millisecond)
	case FlowEventBlock:
		evType = ObserveKernelFlowBlock
		flow.ClosedAt = at
	}
	return ObserveKernelFlowInput{Type: evType, Flow: flow}
}

func (c *ControlPlane) buildUserspaceFlowRecord(
	proto string,
	src, dst netip.AddrPort,
	domain string,
	rr *routingResult,
	option *DialOption,
	isMITM bool,
	isBlocked bool,
) api.FlowRecord {
	ipVer := 4
	if dst.Addr().Unmap().Is6() {
		ipVer = 6
	}
	verdict := "proxy"
	datapath := "userspace"
	switch {
	case isBlocked:
		verdict = "block"
	case isMITM:
		verdict = "mitm"
		datapath = "mitm"
	case option != nil && option.Direct:
		verdict = "direct"
	}
	flow := api.FlowRecord{
		Direction:  "outbound",
		Datapath:   datapath,
		Verdict:    verdict,
		Protocol:   proto,
		IPVersion:  ipVer,
		SourceIP:   src.Addr().Unmap().String(),
		SourcePort: int(src.Port()),
		DestIP:     dst.Addr().Unmap().String(),
		DestPort:   int(dst.Port()),
		Domain:     domain,
		MITM:       isMITM,
	}
	if rr != nil {
		flow.PID = rr.Pid
		flow.ProcessName = ProcessName2String(rr.Pname[:])
		flow.DSCP = int(rr.Dscp)
		flow.Mark = rr.Mark
		flow.Rule = c.ruleAttribution(rr.RuleId, rr.ProfileId, c.routingGeneration)
		origin, ifindex := rr.sourceOrigin(), rr.Ifindex
		if origin == plugin.SourceLocal {
			// WAN TC saw the intercepted packet, before the userspace dial.
			ifindex = 0
		}
		c.enrichIdentityFields(&flow, src.Addr(), rr.Mac, origin, ifindex, rr.Physinif)
	}
	if option != nil {
		if option.Outbound != nil {
			flow.Outbound = option.Outbound.Name
		}
		if option.OriginalOutbound != nil {
			flow.OriginalOutbound = option.OriginalOutbound.Name
		}
		if option.Dialer != nil && !option.Direct {
			flow.NodeID = option.Dialer.StatsID()
			flow.NodeName = option.Dialer.Name
		}
		if option.Dialer != nil && option.Dialer.Egress != nil && option.Dialer.Egress.Interface != "" {
			flow.EgressInterface = option.Dialer.Egress.Interface
			flow.EgressIfIndex = c.resolveInterfaceIndexByName(flow.EgressInterface)
		}
		if option.Mark > 0 {
			flow.Mark = option.Mark
		}
	} else if isBlocked {
		flow.Outbound = consts.OutboundBlock.String()
	}
	return flow
}

func (c *ControlPlane) buildIngressMeta(flowID uint64, rr *routingResult) mitm.IngressMeta {
	meta := mitm.IngressMeta{
		FlowID:     flowID,
		Generation: uint64(c.routingGeneration),
	}
	if rr != nil {
		meta.RuleID = uint32(rr.RuleId)
		meta.Pid = rr.Pid
		meta.Pname = ProcessName2String(rr.Pname[:])
		meta.Ifindex = rr.Ifindex
		meta.Physinif = rr.Physinif
		meta.Dscp = rr.Dscp
		meta.DeviceMAC = rr.Mac
		meta.SourceOrigin = rr.sourceOrigin()
	}
	return meta
}
