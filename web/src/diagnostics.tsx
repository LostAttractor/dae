import type { FormEvent } from "react";
import type { ClientSetState, DeviceContext, DiagnosticFlow, DiagnosticKind, ExplainRequest, ExplainResponse } from "./types.ts";
import { formControl, formValue } from "./dom.ts";
interface Comparison { sets: Record<string, boolean>; label: string }
interface ExplanationView { response: ExplainResponse; kind?: DiagnosticKind; target: string }
import { Button } from "@cloudflare/kumo/components/button";
import { Banner } from "@cloudflare/kumo/components/banner";
import { Input, InputArea } from "@cloudflare/kumo/components/input";
import { Select } from "@cloudflare/kumo/components/select";
import { createRef, useImperativeHandle, useLayoutEffect, useRef, useState, type Ref } from "react";
import { flushSync } from "react-dom";
import { request } from "./api.ts";
import { createView } from "./react-view.ts";
import { useRequest } from "./use-request.ts";
import { Explanation } from "./trace.tsx";
import { Disclosure } from "./disclosure.tsx";
import { StatusBanner } from "./notice.tsx";
import { codeBlock, groupLabel } from "./ui.ts";

const kinds: Record<DiagnosticKind, string> = { flow: "Connection routing", dns: "DNS policy", domain: "Cached domain records", outbound: "Outbound nodes", plugins: "HTTP plugins" };
const hint = "text-sm text-kumo-subtle";
const fields = {
  flow: ["Destination", "https://example.com, example.com, or 203.0.113.10:443"],
  dns: ["DNS name", "example.com"],
  domain: ["Domain", "example.com"],
  outbound: ["Outbound group", "proxy"],
  plugins: ["Request URL", "https://example.com/path"],
};

function parseTarget(value: string): DiagnosticFlow {
  if (/^https?:\/\//i.test(value)) {
    const url = new URL(value), host = url.hostname.replace(/^\[|\]$/g, "");
    const ip = host.includes(":") || /^\d+\.\d+\.\d+\.\d+$/.test(host);
    return { destination: ip ? { ip: host } : {}, http: { url: value, method: "GET" } };
  }
  const matched = value.match(/^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/);
  if (matched) {
    const host = matched[1] || matched[2], port = Number(matched[3]);
    if (port < 1 || port > 65535) throw new Error("Port must be in 1..65535.");
    const address = host.includes(":") || /^\d+\.\d+\.\d+\.\d+$/.test(host) ? { ip: host } : { domain: host };
    return { destination: { ...address, port } };
  }
  const bare = value.replace(/\.$/, "");
  if (!bare.includes(":") && !/^\d+\.\d+\.\d+\.\d+$/.test(bare) && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i.test(bare)) {
    return { destination: { domain: bare, port: 443 }, http: { url: `https://${bare}`, method: "GET" } };
  }
  throw new Error("Enter a domain, HTTP(S) URL, domain:port, or IP:port.");
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

function parseOptionalInt(raw: string, label: string, min: number, max: number): number | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (!/^\d+$/.test(trimmed)) throw new Error(`${label} must be an integer in ${min}..${max}.`);
  const parsed = Number(trimmed);
  if (parsed < min || parsed > max) throw new Error(`${label} must be in ${min}..${max}.`);
  return parsed;
}

const originItems = { "": "Default (LAN)", lan: "LAN device (lan)", local: "Local process (local)", daemon: "Daemon (daemon)" } as const;
const linkTypeItems = { "": "Unspecified (unknown)", ethernet: "Ethernet (ethernet)", ip: "IP only (ip)" } as const;
const httpMethodItems = { "": "Default (GET)", GET: "GET", POST: "POST", PUT: "PUT", PATCH: "PATCH", DELETE: "DELETE", HEAD: "HEAD", OPTIONS: "OPTIONS" } as const;
const dnsClassItems = { IN: "IN", CH: "CH", HS: "HS" } as const;
const dnsRcodeItems = { "": "Unspecified", "0": "0 · NOERROR", "2": "2 · SERVFAIL", "3": "3 · NXDOMAIN", "5": "5 · REFUSED" } as const;
const networkItems = { "": "Default (auto)", tcp4: "TCP IPv4 (tcp4)", tcp6: "TCP IPv6 (tcp6)", udp4: "UDP IPv4 (udp4)", udp6: "UDP IPv6 (udp6)" } as const;

function mergeFields(base: Record<string, unknown>, overrides: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries([...Object.entries(base), ...Object.entries(overrides).map(([key, value]) => {
    const previous = Object.hasOwn(base, key) ? base[key] : undefined;
    return [key, isObject(previous) && isObject(value) ? mergeFields(previous, value) : value];
  })]);
}

interface DiagnosticActions { invalidate: () => void }

function Diagnostics({ comparisonRequest, deviceKey, ref }: { comparisonRequest: Comparison | null; deviceKey: string; ref: Ref<DiagnosticActions> }) {
  const [kind, setKind] = useState<DiagnosticKind>("flow");
  const [scope, setScope] = useState<"self" | "manual">("self");
  const [resolveMode, setResolveMode] = useState<"auto" | "manual">("auto");
  const [origin, setOrigin] = useState<"" | "lan" | "local" | "daemon">("");
  const [linkType, setLinkType] = useState<"" | "ethernet" | "ip">("");
  const [httpMethod, setHttpMethod] = useState("");
  const [dnsClass, setDnsClass] = useState("IN");
  const [dnsRcode, setDnsRcode] = useState("");
  const [network, setNetwork] = useState("");
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const target = useRef<HTMLInputElement>(null), formRef = useRef<HTMLFormElement>(null), cachedIP = useRef<string | null>(null);
  const explanation = useRequest<ExplanationView>(), context = useRequest<DeviceContext>();
  const flow = kind === "flow" || kind === "plugins", dns = kind === "dns", outbound = kind === "outbound";
  const [label, placeholder] = fields[kind];

  useImperativeHandle(ref, () => ({ invalidate() {
    explanation.reset(); context.reset(); setComparison(null);
  } }), [explanation.reset, context.reset]);

  useLayoutEffect(() => {
    explanation.reset(); context.reset(); setComparison(null);
  }, [deviceKey, explanation.reset, context.reset]);

  useLayoutEffect(() => {
    if (!comparisonRequest) return;
    setComparison(comparisonRequest);
    setKind("flow"); setScope("self"); explanation.reset();
    target.current!.closest("section")!.scrollIntoView({ block: "start" });
    target.current!.focus({ preventScroll: true });
  }, [comparisonRequest, explanation.reset]);

  async function showContext() {
    const operation = context.start();
    try { operation.resolve(await request<DeviceContext>("/api/device/context")); }
    catch (error) { operation.reject(error); }
  }

  function editField(name: string) {
    const input = formControl(formRef.current!, name);
    if (input.closest(".diagnostic-advanced")) flushSync(() => setAdvancedOpen(true));
    input.focus();
    input.scrollIntoView({ block: "center" });
  }

  function useIP(ip: string) {
    formControl(formRef.current!, "ip").value = ip;
    cachedIP.current = ip;
    formRef.current!.requestSubmit();
  }

  function changeInput(event: FormEvent<HTMLFormElement>) {
    if (!(event.target instanceof HTMLInputElement || event.target instanceof HTMLSelectElement || event.target instanceof HTMLTextAreaElement)) return;
    if (event.target.name === "target" && cachedIP.current) {
      if (formControl(formRef.current!, "ip").value === cachedIP.current) formControl(formRef.current!, "ip").value = "";
      cachedIP.current = null;
    }
    if (event.target.name === "ip") cachedIP.current = null;
    explanation.reset();
  }

  async function explain(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const operation = explanation.start();
    try {
      const value = formValue(form, "target").trim();
      let payload: ExplainRequest = { kind, context: {}, flow: { destination: {}, protocol: dns || formValue(form, "protocol") === "udp" ? "udp" : "tcp" }, detail: "predicates" };
      if (outbound) {
        payload.outbound = value;
        if (network) payload.network = network;
      } else if (dns) {
        payload.dns = { name: value, type: formValue(form, "qtype") };
        if (dnsClass && dnsClass !== "IN") payload.dns.class = dnsClass;
        const upstream = formValue(form, "dns_upstream").trim();
        if (upstream) payload.dns.upstream = upstream;
        const answerIPs = formValue(form, "dns_answer_ips").split(/[,\s]+/).map(item => item.trim()).filter(Boolean);
        if (answerIPs.length) payload.dns.answer_ips = answerIPs;
        if (dnsRcode) payload.dns.rcode = Number(dnsRcode);
      } else if (kind === "domain") {
        payload.flow.destination.domain = value;
      } else {
        Object.assign(payload.flow, parseTarget(value));
      }
      const ip = formValue(form, "ip").trim(), sni = formValue(form, "sni").trim();
      if (ip && !dns && !outbound) payload.flow.destination.ip = ip;
      if (sni && flow) payload.flow.sni = sni;
      if (flow && payload.flow.http) {
        if (httpMethod) payload.flow.http.method = httpMethod;
        const httpHost = formValue(form, "http_host").trim();
        if (httpHost) payload.flow.http.host = httpHost;
      }
      if (flow || dns) {
        const sourcePort = parseOptionalInt(formValue(form, "source_port"), "Source port", 0, 65535);
        if (sourcePort !== undefined) payload.context.source_port = sourcePort;
        const dscp = parseOptionalInt(formValue(form, "dscp"), "DSCP", 0, 63);
        if (dscp !== undefined) payload.context.dscp = dscp;
      }
      if (scope === "manual") {
        if (origin) payload.context.origin = origin;
        const policy = formValue(form, "policy").trim();
        if (policy) payload.context.policy = policy;
        if (origin !== "daemon") {
          const sourceIP = formValue(form, "source_ip").trim();
          if (sourceIP) payload.context.source_ip = sourceIP;
          if (linkType) payload.context.link_type = linkType;
          if (linkType !== "ip") {
            const mac = formValue(form, "mac").trim();
            if (mac) payload.context.mac = mac;
          }
          const iface = formValue(form, "interface").trim();
          if (iface) payload.context.interface = iface;
        }
        if (origin === "local") {
          const processName = formValue(form, "process_name").trim();
          if (processName) payload.context.process_name = processName;
        }
      }
      if (kind === "flow" && !payload.flow.destination.ip && resolveMode === "auto") payload.resolve = true;
      const overrides: unknown = JSON.parse(formValue(form, "overrides") || "{}");
      if (!isObject(overrides)) throw new Error("Advanced request must be a JSON object.");
      payload = mergeFields(payload, overrides) as ExplainRequest;
      if (comparison) payload.compare = { ...payload.compare, client_sets: { ...payload.compare?.client_sets, ...comparison.sets } };
      const response = await request<ExplainResponse>(scope === "self" ? "/api/device/diagnostics/explain" : "/api/diagnostics/explain", "POST", payload);
      operation.resolve({ response, kind: payload.kind, target: value });
    } catch (error) { operation.reject(error); }
  }

  return <>
    <form id="diagnostic-form" ref={formRef} onSubmit={explain} onInput={changeInput}>
      <div className="diagnostic-mode mb-4 max-w-sm">
        <Select label="What to check" className="w-full" value={kind} items={kinds} render={<button type="button" id="diagnostic-kind" />}
          onValueChange={(value) => { if (typeof value === "string" && Object.hasOwn(fields, value)) setKind(value as DiagnosticKind); explanation.reset(); }} />
      </div>
      <div className={`diagnostic-target-row mb-4 grid gap-3 sm:gap-4 ${!flow && !dns ? "grid-cols-1" : "sm:grid-cols-[minmax(0,1fr)_9rem]"}`}>
        <Input ref={target} id="diagnostic-target" name="target" label={label} placeholder={placeholder} aria-describedby="diagnostic-target-hint" autoCapitalize="none" spellCheck={false} required className="w-full" />
        <div id="diagnostic-protocol-field" hidden={!flow}>
          <Select label="Transport" name="protocol" className="w-full" defaultValue="tcp" items={{ tcp: "TCP", udp: "UDP" }} onValueChange={() => explanation.reset()} render={<button type="button" id="diagnostic-protocol" />} />
        </div>
        <div id="diagnostic-qtype-field" hidden={!dns}>
          <Select label="Question type" name="qtype" className="w-full" defaultValue="A" items={{ A: "A", AAAA: "AAAA", CNAME: "CNAME", HTTPS: "HTTPS", TXT: "TXT" }} onValueChange={() => explanation.reset()} render={<button type="button" id="diagnostic-qtype" />} />
        </div>
      </div>
      <p id="diagnostic-target-hint" className={`field-hint -mt-2 mb-4 ${hint}`}>{kind === "flow" ? "Enter a domain, HTTP(S) URL, domain:port or IP:port. For a domain or URL, leave Destination IP blank to auto-fill from cached records or DNS." : kind === "dns" ? "Evaluates DNS policy without sending a DNS query." : kind === "plugins" ? "Checks plugin rules without fetching the URL or running scripts." : kind === "domain" ? "Reads existing records without refreshing DNS." : "Reads the current node selection and health without probing nodes."}</p>
      <div className="diagnostic-fields diagnostic-address mb-4 max-w-xl" id="diagnostic-flow-fields" hidden={dns || outbound}>
        <Input id="diagnostic-ip" name="ip" label="Destination IP" description={kind === "flow" ? (resolveMode === "auto" ? "Optional · auto-filled from cache or DNS when blank" : "Needed to check routing for a hostname without DNS lookup") : "Optional · filter by IP"}
          placeholder={kind === "flow" && resolveMode === "auto" ? "Auto-fill for domains, or enter 203.0.113.10" : "203.0.113.10"} autoCapitalize="none" spellCheck={false} className="w-full" />
      </div>
      <Disclosure className="diagnostic-advanced border-t border-kumo-hairline" title="Advanced context" meta="Optional" isOpen={advancedOpen} onOpenChange={setAdvancedOpen}>
        <div className="diagnostic-section grid gap-3" hidden={!flow && !dns && !outbound}>
          <h3 className={groupLabel}>{dns ? "DNS options" : outbound ? "Outbound network" : "Connection & HTTP"}</h3>
          <div className="grid gap-3 sm:grid-cols-2" hidden={!flow}>
            <div className="diagnostic-identity" id="diagnostic-resolve-field" hidden={kind !== "flow"}>
              <Select label="Destination IP lookup" className="w-full" value={resolveMode} render={<button type="button" id="diagnostic-resolve" />}
                items={{ auto: "Auto-fill from cache or DNS", manual: "Manual only (no DNS lookup)" }}
                onValueChange={(value) => { setResolveMode(value === "manual" ? "manual" : "auto"); explanation.reset(); }} />
            </div>
            <div className="diagnostic-identity" id="diagnostic-sni-field">
              <Input id="diagnostic-sni" name="sni" label="TLS hostname (SNI)" description="Optional · override URL hostname" placeholder="example.com" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
            <div className="diagnostic-identity" id="diagnostic-http-method-field">
              <Select label="HTTP method" className="w-full" value={httpMethod} items={httpMethodItems} render={<button type="button" id="diagnostic-http-method" />}
                onValueChange={(value) => { setHttpMethod(typeof value === "string" ? value : ""); explanation.reset(); }} />
            </div>
            <div className="diagnostic-identity" id="diagnostic-http-host-field">
              <Input id="diagnostic-http-host" name="http_host" label="HTTP Host header" description="Optional · applies to HTTP(S) URLs" placeholder="example.com" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-2" hidden={!dns}>
            <div className="diagnostic-identity" id="diagnostic-dns-class-field">
              <Select label="DNS class" className="w-full" value={dnsClass} items={dnsClassItems} render={<button type="button" id="diagnostic-dns-class" />}
                onValueChange={(value) => { setDnsClass(typeof value === "string" ? value : "IN"); explanation.reset(); }} />
            </div>
            <div className="diagnostic-identity" id="diagnostic-dns-upstream-field">
              <Input id="diagnostic-dns-upstream" name="dns_upstream" label="Upstream" placeholder="alidns" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
            <div className="diagnostic-identity" id="diagnostic-dns-rcode-field">
              <Select label="Response code (RCODE)" className="w-full" value={dnsRcode} items={dnsRcodeItems} render={<button type="button" id="diagnostic-dns-rcode" />}
                onValueChange={(value) => { setDnsRcode(typeof value === "string" ? value : ""); explanation.reset(); }} />
            </div>
            <div className="diagnostic-identity" id="diagnostic-dns-answer-ips-field">
              <Input id="diagnostic-dns-answer-ips" name="dns_answer_ips" label="Answer IPs" description="Optional · comma-separated IPs for response rules" placeholder="203.0.113.10, 2001:db8::10" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
          </div>
          <div className="grid gap-3 sm:grid-cols-2" hidden={!flow && !dns}>
            <div className="diagnostic-identity" id="diagnostic-source-port-field">
              <Input id="diagnostic-source-port" name="source_port" label="Source port" description="Optional · 0–65535 (blank remains unknown)" placeholder="40000" inputMode="numeric" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
            <div className="diagnostic-identity" id="diagnostic-dscp-field">
              <Input id="diagnostic-dscp" name="dscp" label="DSCP" description="Optional · 0–63 (blank remains unknown)" placeholder="0" inputMode="numeric" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
          </div>
          <div className="diagnostic-identity max-w-sm" id="diagnostic-network-field" hidden={!outbound}>
            <Select label="Network" className="w-full" value={network} items={networkItems} render={<button type="button" id="diagnostic-network" />}
              onValueChange={(value) => { setNetwork(typeof value === "string" ? value : ""); explanation.reset(); }} />
          </div>
        </div>

        <div className={`diagnostic-section grid gap-3 ${flow || dns || outbound ? "border-t border-kumo-hairline pt-4" : ""}`}>
          <h3 className={groupLabel}>Client identity</h3>
          <div className="diagnostic-identity max-w-sm">
            <Select label="Test as" className="w-full" value={scope} render={<button type="button" id="diagnostic-scope" />}
              items={{ self: "This device", manual: "Custom identity" }}
              onValueChange={(value) => { setScope(value === "manual" ? "manual" : "self"); explanation.reset(); }} />
          </div>
          <div id="diagnostic-manual-identity" className="grid gap-3 sm:grid-cols-2" hidden={scope !== "manual"}>
            <div className="diagnostic-identity" id="diagnostic-origin-field">
              <Select label="Traffic origin" className="w-full" value={origin} items={originItems} render={<button type="button" id="diagnostic-origin" />}
                onValueChange={(value) => { setOrigin(value === "lan" || value === "local" || value === "daemon" ? value : ""); explanation.reset(); }} />
            </div>
            <div className="diagnostic-identity" id="diagnostic-policy-field">
              <Input id="diagnostic-policy" name="policy" label="Routing policy" description="Optional · active policy name" placeholder="main" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
            <div className="diagnostic-identity" id="diagnostic-source-ip-field" hidden={origin === "daemon"}>
              <Input id="diagnostic-source-ip" name="source_ip" label="Source IP" placeholder="192.168.1.10 or 2001:db8::10" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
            <div className="diagnostic-identity" id="diagnostic-link-type-field" hidden={origin === "daemon"}>
              <Select label="Link type" className="w-full" value={linkType} items={linkTypeItems} render={<button type="button" id="diagnostic-link-type" />}
                onValueChange={(value) => { setLinkType(value === "ethernet" || value === "ip" ? value : ""); explanation.reset(); }} />
            </div>
            <div className="diagnostic-identity" id="diagnostic-mac-field" hidden={origin === "daemon" || linkType === "ip"}>
              <Input id="diagnostic-mac" name="mac" label="Source MAC" placeholder="02:00:00:00:00:10" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
            <div className="diagnostic-identity" id="diagnostic-interface-field" hidden={origin === "daemon"}>
              <Input id="diagnostic-interface" name="interface" label="Ingress interface" placeholder="br-lan" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
            <div className="diagnostic-identity" id="diagnostic-process-name-field" hidden={origin !== "local"}>
              <Input id="diagnostic-process-name" name="process_name" label="Process name" description="Linux comm (up to 15 bytes)" placeholder="curl" maxLength={15} autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
          </div>
          <div className="grid justify-items-start gap-3" hidden={scope !== "self"}>
            <Button id="diagnostic-context" type="button" onClick={showContext} disabled={context.pending}>Show inherited context</Button>
            <pre id="diagnostic-context-view" className={`w-full ${codeBlock} whitespace-pre-line empty:hidden`}>{context.pending ? "Loading context…" : context.error || context.value?.fields.map(field => `${field.name}: ${field.value} [${field.source}]`).join("\n")}</pre>
          </div>
        </div>

        <div className="diagnostic-section grid gap-3 border-t border-kumo-hairline pt-4">
          <h3 className={groupLabel}>JSON overrides</h3>
          <p className={hint}>{'Optional JSON fields merge on top of the form values above (for example, custom HTTP headers or compare assumptions). Omitted fields remain unknown.'}</p>
          <InputArea id="diagnostic-overrides" name="overrides" label="Advanced diagnostic request JSON" rows={5} spellCheck={false} defaultValue="{}" className="w-full resize-y font-mono text-sm" />
        </div>
      </Disclosure>
      <div className="diagnostic-actions flex flex-wrap items-center justify-between gap-3 border-t border-kumo-hairline pt-4">
        <div className="diagnostic-comparison flex min-w-0 flex-wrap items-center gap-2"><span className={hint}><span id="diagnostic-comparison">{comparison?.label || "Current settings"}</span>
          {" "}· {scope === "self" ? "This device" : "Custom identity"}</span>
          <Button id="diagnostic-clear-comparison" type="button" hidden={!comparison} onClick={() => { setComparison(null); explanation.reset(); }}>Clear comparison</Button>
        </div>
        <Button variant="primary" id="diagnostic-run" type="submit" className="ml-auto min-w-32 justify-center" disabled={explanation.pending}>{explanation.pending ? "Checking…" : "Run check"}</Button>
      </div>
    </form>
    <div id="diagnostic-result" aria-live="polite" aria-busy={explanation.pending}>
      {explanation.pending && <p className="diagnostic-progress mt-5">Checking the current rules…</p>}
      {explanation.error && <StatusBanner tone="error" title="Could not complete the check" description={explanation.error} />}
      {explanation.value && <Explanation {...explanation.value} onEdit={editField} onUseIP={useIP} />}
    </div>
  </>;
}

export function createDiagnostics(container: HTMLElement) {
  const render = createView(container);
  const actions = createRef<DiagnosticActions>();
  let allowed = false, deviceKey = "";
  let generation = 0;
  let comparisonRequest: Comparison | null = null;
  const update = () => render(allowed
    ? <Diagnostics ref={actions} comparisonRequest={comparisonRequest} deviceKey={JSON.stringify([generation, deviceKey])} />
    : <Banner className="my-3" role="status" title="Administrator access required" description="Log in to inspect routing rules, DNS records and outbound nodes." />);
  update();
  return {
    setAccess: (next: boolean) => { if (allowed !== next) { allowed = next; comparisonRequest = null; update(); } },
    setDevice: (next: string) => { if (deviceKey !== next) { deviceKey = next; update(); } },
    setGeneration: (next: number) => { if (generation !== next) { generation = next; update(); } },
    invalidate: () => actions.current?.invalidate(),
    compare: (set: ClientSetState) => {
      if (!allowed) return;
      comparisonRequest = { sets: { [set.name]: !set.joined }, label: `${set.joined ? "Leave" : "Join"} ${set.description || set.name}` };
      update();
    },
  };
}
