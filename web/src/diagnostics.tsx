import type { FormEvent } from "react";
import type { ClientSetState, DeviceContext, DiagnosticFlow, DiagnosticKind, ObservedExplain, ExplainRequest, ExplainResponse } from "./types.ts";
import { formControl, formValue } from "./dom.ts";
interface Comparison { sets: Record<string, boolean>; label: string }
interface ExplanationView { response: ExplainResponse; kind?: DiagnosticKind; target: string }
import { Button } from "@cloudflare/kumo/components/button";
import { Banner } from "@cloudflare/kumo/components/banner";
import { Field } from "@cloudflare/kumo/components/field";
import { Input, InputArea } from "@cloudflare/kumo/components/input";
import { Popover } from "@cloudflare/kumo/components/popover";
import { Select } from "@cloudflare/kumo/components/select";
import { CaretDownIcon, CheckIcon } from "@phosphor-icons/react";
import { createRef, useImperativeHandle, useLayoutEffect, useRef, useState, type Ref } from "react";
import { flushSync } from "react-dom";
import { request } from "./api.ts";
import { createView } from "./react-view.ts";
import { useRequest } from "./use-request.ts";
import { Explanation } from "./trace.tsx";
import { Disclosure } from "./disclosure.tsx";
import { KnownDevicePicker, type DeviceSelection } from "./known-device-picker.tsx";
import { devicePrimaryIP } from "./known-devices.ts";
import { StatusBanner } from "./notice.tsx";
import { codeBlock, floating, groupLabel } from "./ui.ts";

type ExplainFormKind = Exclude<DiagnosticKind, "outbound">;
const kinds: Record<ExplainFormKind, string> = { flow: "Connection routing", dns: "DNS policy", plugins: "HTTP plugins", domain: "Cached domain records" };
const hint = "text-sm text-kumo-subtle";
const fields: Record<ExplainFormKind, [string, string]> = {
  flow: ["Destination", "https://example.com, example.com, or 203.0.113.10:443"],
  dns: ["DNS name", "example.com"],
  plugins: ["Request URL", "https://example.com/path"],
  domain: ["Domain", "example.com"],
};

class DiagnosticFieldError extends Error {
  constructor(readonly field: "target" | "source_port" | "dscp" | "overrides", message: string) {
    super(message);
  }
}

function parseTarget(value: string): DiagnosticFlow {
  if (/^https?:\/\//i.test(value)) {
    if (!URL.canParse(value)) throw new DiagnosticFieldError("target", "Enter a valid URL, such as https://example.com.");
    const url = new URL(value), host = url.hostname.replace(/^\[|\]$/g, "");
    const ip = host.includes(":") || /^\d+\.\d+\.\d+\.\d+$/.test(host);
    return { destination: ip ? { ip: host } : {}, http: { url: value, method: "GET" } };
  }
  const matched = value.match(/^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/);
  if (matched) {
    const host = matched[1] || matched[2], port = Number(matched[3]);
    if (port < 1 || port > 65535) throw new DiagnosticFieldError("target", "Enter a destination port between 1 and 65535.");
    const address = host.includes(":") || /^\d+\.\d+\.\d+\.\d+$/.test(host) ? { ip: host } : { domain: host };
    return { destination: { ...address, port } };
  }
  const bare = value.replace(/\.$/, "");
  if (!bare.includes(":") && !/^\d+\.\d+\.\d+\.\d+$/.test(bare) && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i.test(bare)) {
    return { destination: { domain: bare, port: 443 }, http: { url: `https://${bare}`, method: "GET" } };
  }
  throw new DiagnosticFieldError("target", "Enter a domain, HTTP(S) URL, domain:port, or IP:port.");
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

function parseOptionalInt(form: FormData, field: "source_port" | "dscp", label: string, max: number): number | undefined {
  const trimmed = formValue(form, field).trim();
  if (!trimmed) return undefined;
  const parsed = Number(trimmed);
  if (!/^\d+$/.test(trimmed) || parsed > max) throw new DiagnosticFieldError(field, `Enter a whole number between 0 and ${max} for ${label}.`);
  return parsed;
}

function parseOverrides(value: string) {
  let overrides: unknown;
  try { overrides = JSON.parse(value || "{}"); }
  catch { throw new DiagnosticFieldError("overrides", 'Enter valid JSON, such as {"context":{"dscp":0}}.'); }
  if (!isObject(overrides)) throw new DiagnosticFieldError("overrides", "Advanced request must be a JSON object.");
  return overrides;
}

const originItems = { "": "Default (LAN)", lan: "LAN device (lan)", local: "Local process (local)", daemon: "Daemon (daemon)" } as const;
const linkTypeItems = { "": "Unspecified (unknown)", ethernet: "Ethernet (ethernet)", ip: "IP only (ip)" } as const;
const httpMethodItems = { "": "Default (GET)", GET: "GET", POST: "POST", PUT: "PUT", PATCH: "PATCH", DELETE: "DELETE", HEAD: "HEAD", OPTIONS: "OPTIONS" } as const;
const dnsClassItems = { IN: "IN", CH: "CH", HS: "HS" } as const;
const dnsRcodeItems = { "": "Unspecified", "0": "0 · NOERROR", "2": "2 · SERVFAIL", "3": "3 · NXDOMAIN", "5": "5 · REFUSED" } as const;

function mergeFields(base: Record<string, unknown>, overrides: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries([...Object.entries(base), ...Object.entries(overrides).map(([key, value]) => {
    const previous = Object.hasOwn(base, key) ? base[key] : undefined;
    return [key, isObject(previous) && isObject(value) ? mergeFields(previous, value) : value];
  })]);
}

const popupLayer = { get current() { return document.getElementById("popup-layer"); } };

type IPFamily = "v4" | "v6";

function ipFamily(value?: string | null): IPFamily | undefined {
  const trimmed = value?.trim();
  if (!trimmed) return undefined;
  if (trimmed.includes(":")) return "v6";
  if (/^\d+\.\d+\.\d+\.\d+$/.test(trimmed)) return "v4";
  return undefined;
}

interface IPCandidateItem {
  ip: string;
  resident?: boolean;
  source?: string;
}

interface IPCandidateSet {
  target: string;
  sourceFamily?: IPFamily;
  activeIP?: string;
  items: IPCandidateItem[];
}

function extractIPCandidates(response: ExplainResponse, target: string): IPCandidateSet | null {
  const context = response.context;
  const decision = response.current.decision;
  const domains = response.current.domains || [];
  const ipField = context.find(field => field.name === "destination.ip");
  const domainField = context.find(field => field.name === "destination.domain")?.value
    || context.find(field => field.name === "hostname")?.value;
  const daemon = context.some(field => field.name === "origin" && field.value === "daemon");
  const sourceIP = !daemon && context.find(field => field.name === "source_ip" && field.source !== "unknown")?.value;
  const sourceFamily = ipFamily(sourceIP || undefined);
  const familyMatch = (ip: string) => !sourceFamily || ipFamily(ip) === sourceFamily;
  const byIP = new Map<string, IPCandidateItem>();

  if (domainField && (!decision.complete || ipField?.source === "cache")) {
    const targetDomain = domainField.replace(/\.$/, "").toLowerCase();
    for (const entry of domains) {
      if (entry.source !== "registry" || entry.domain.replace(/\.$/, "").toLowerCase() !== targetDomain || !familyMatch(entry.ip)) continue;
      const previous = byIP.get(entry.ip);
      if (!previous || (!previous.resident && entry.resident)) {
        byIP.set(entry.ip, { ip: entry.ip, resident: entry.resident, source: entry.source });
      }
    }
  }
  if (!decision.complete && decision.missing?.includes("destination.ip")) {
    for (const candidateTarget of decision.targets || []) {
      const ip = candidateTarget.match(/^\[([^\]]+)\]:\d+$/)?.[1] || candidateTarget.match(/^(\d+\.\d+\.\d+\.\d+):\d+$/)?.[1];
      if (ip && familyMatch(ip) && !byIP.has(ip)) byIP.set(ip, { ip });
    }
  }
  if (!byIP.size) return null;
  return { target, sourceFamily, activeIP: ipField?.value || undefined, items: [...byIP.values()] };
}

interface DiagnosticActions { invalidate: () => void; openObserved: (input: ObservedExplain) => void }

function Diagnostics({ allowed, comparisonRequest, deviceKey, ref }: { allowed: boolean; comparisonRequest: Comparison | null; deviceKey: string; ref: Ref<DiagnosticActions> }) {
  const [kind, setKind] = useState<ExplainFormKind>("flow");
  const [scope, setScope] = useState<"self" | "manual">("self");
  const [resolveMode, setResolveMode] = useState<"auto" | "manual">("auto");
  const [origin, setOrigin] = useState<"" | "lan" | "local" | "daemon">("");
  const [linkType, setLinkType] = useState<"" | "ethernet" | "ip">("");
  const [protocol, setProtocol] = useState<"tcp" | "udp">("tcp");
  const [httpMethod, setHttpMethod] = useState("");
  const [dnsClass, setDnsClass] = useState("IN");
  const [dnsRcode, setDnsRcode] = useState("");
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [fieldError, setFieldError] = useState<DiagnosticFieldError | null>(null);
  const [ipCandidates, setIPCandidates] = useState<IPCandidateSet | null>(null);
  const [ipMenuOpen, setIPMenuOpen] = useState(false);
  const [hasManualIP, setHasManualIP] = useState(false);
  const [autoFillSource, setAutoFillSource] = useState<string | null>(null);
  const [filledAdvanced, setFilledAdvanced] = useState<Record<string, boolean>>({});
  const target = useRef<HTMLInputElement>(null), formRef = useRef<HTMLFormElement>(null), cachedIP = useRef<string | null>(null), autoFilledIP = useRef<string | null>(null);
  const explanation = useRequest<ExplanationView>(), context = useRequest<DeviceContext>();
  const flow = kind === "flow" || kind === "plugins", dns = kind === "dns";
  const [label, placeholder] = fields[kind];
  function validation(field: DiagnosticFieldError["field"]) {
    return fieldError?.field === field ? { error: fieldError.message, "aria-invalid": true as const } : {};
  }

  function clearAutoFilledIP() {
    if (autoFilledIP.current && formRef.current) {
      const input = formControl(formRef.current, "ip");
      if (input.value === autoFilledIP.current) input.value = "";
    }
    autoFilledIP.current = null;
    setAutoFillSource(null);
  }

  function clearDerivedIPs() {
    clearAutoFilledIP();
    if (cachedIP.current && formRef.current) {
      const input = formControl(formRef.current, "ip");
      if (input.value === cachedIP.current) {
        input.value = "";
        setHasManualIP(false);
      }
    }
    cachedIP.current = null;
    setIPCandidates(null);
    setIPMenuOpen(false);
  }

  function openObserved({ request, field = "target", ip }: ObservedExplain) {
    const { context: captured, flow } = request;
    const { domain, ip: destIP, port } = flow.destination;
    const host = domain || (destIP?.includes(":") ? `[${destIP}]` : destIP);
    const extraContext = { ifindex: captured.ifindex, physical_ifindex: captured.physical_ifindex };
    const overrides: Record<string, unknown> = {};
    if (extraContext.ifindex || extraContext.physical_ifindex) overrides.context = extraContext;
    if (flow.http && (domain || port)) overrides.flow = { destination: { domain, port } };
    const values = {
      target: flow.http?.url || (host && port ? `${host}:${port}` : host || ""),
      ip: ip || destIP, sni: flow.sni, http_host: flow.http?.host, source_port: captured.source_port,
      dscp: captured.dscp, policy: captured.policy, mac: captured.mac, source_ip: captured.source_ip,
      interface: captured.interface, process_name: captured.process_name,
      overrides: JSON.stringify(overrides, null, 2),
    };
    flushSync(() => {
      clearDerivedIPs(); explanation.reset(); context.reset(); setComparison(null); setFieldError(null);
      setKind("flow"); setScope("manual"); setResolveMode("manual"); setProtocol(flow.protocol || "tcp");
      setHttpMethod(flow.http?.method || ""); setOrigin(captured.origin || ""); setLinkType(captured.link_type || "");
      setAdvancedOpen(field !== "ip" && field !== "target"); setHasManualIP(Boolean(values.ip));
      setFilledAdvanced(Object.fromEntries(Object.entries(values).map(([key, value]) => [key, value != null && value !== "" && value !== "{}"])));
    });
    const form = formRef.current!;
    for (const [name, value] of Object.entries(values)) formControl(form, name).value = String(value ?? "");
    editField(field);
    if (ip) form.requestSubmit();
  }

  useImperativeHandle(ref, () => ({ openObserved, invalidate() {
    explanation.reset(); context.reset(); setComparison(null); clearDerivedIPs(); setFieldError(null);
  } }));

  useLayoutEffect(() => {
    explanation.reset(); context.reset(); setComparison(null); clearDerivedIPs(); setFieldError(null);
  }, [deviceKey, explanation.reset, context.reset]);

  useLayoutEffect(() => {
    if (!comparisonRequest) return;
    setComparison(comparisonRequest);
    setKind("flow"); setScope("self"); explanation.reset(); clearDerivedIPs(); setFieldError(null);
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
    autoFilledIP.current = null;
    setAutoFillSource(null);
    formControl(formRef.current!, "ip").value = ip;
    cachedIP.current = ip;
    setHasManualIP(true);
    setIPMenuOpen(false);
    formRef.current!.requestSubmit();
  }

  function clearIP() {
    autoFilledIP.current = null;
    setAutoFillSource(null);
    formControl(formRef.current!, "ip").value = "";
    cachedIP.current = null;
    setHasManualIP(false);
    setIPMenuOpen(false);
    formRef.current!.requestSubmit();
  }

  function fillFromKnownDevice(selection: DeviceSelection) {
    if (selection.kind !== "device" || !formRef.current) return;
    const primaryIP = selection.device ? devicePrimaryIP(selection.device) ?? "" : "";
    const mac = selection.mac;

    const sourceIPInput = formControl(formRef.current, "source_ip");
    const nextFamily = ipFamily(primaryIP);
    const currentFamily = ipCandidates?.sourceFamily ?? ipFamily(cachedIP.current) ?? ipFamily(autoFilledIP.current);
    if (currentFamily && nextFamily !== currentFamily) {
      clearDerivedIPs();
    }
    sourceIPInput.value = primaryIP;

    if (linkType === "ip") setLinkType("");
    const macInput = formControl(formRef.current, "mac");
    macInput.value = mac;

    setFilledAdvanced(previous => ({
      ...previous,
      source_ip: Boolean(primaryIP),
      mac: Boolean(mac),
    }));
    explanation.reset();
  }

  function changeInput(event: FormEvent<HTMLFormElement>) {
    if (!(event.target instanceof HTMLInputElement || event.target instanceof HTMLSelectElement || event.target instanceof HTMLTextAreaElement)) return;
    if (event.target.name === fieldError?.field) setFieldError(null);
    if (event.target.name === "target") {
      clearDerivedIPs();
    }
    if (event.target.name === "source_ip") {
      const nextFamily = ipFamily(event.target.value);
      const currentFamily = ipCandidates?.sourceFamily ?? ipFamily(cachedIP.current) ?? ipFamily(autoFilledIP.current);
      if (currentFamily && nextFamily !== currentFamily) {
        clearDerivedIPs();
      }
    }
    if (event.target.name === "ip") {
      autoFilledIP.current = null;
      setAutoFillSource(null);
      cachedIP.current = null;
      setHasManualIP(Boolean(event.target.value.trim()));
    }
    if (event.target.closest(".diagnostic-advanced") && event.target.name) {
      const name = event.target.name;
      const trimmed = event.target.value.trim();
      const active = name === "overrides" ? Boolean(trimmed && trimmed !== "{}") : Boolean(trimmed);
      setFilledAdvanced(previous => (Boolean(previous[name]) === active ? previous : { ...previous, [name]: active }));
    }
    explanation.reset();
  }

  async function explain(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setFieldError(null);
    const operation = explanation.start();
    try {
      const value = formValue(form, "target").trim();
      let payload: ExplainRequest = { kind, context: {}, flow: { destination: {}, protocol: dns || formValue(form, "protocol") === "udp" ? "udp" : "tcp" }, detail: "predicates" };
      if (dns) {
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
      const rawIP = formValue(form, "ip").trim(), sni = formValue(form, "sni").trim();
      const isAutoFilled = Boolean(rawIP && autoFilledIP.current && rawIP === autoFilledIP.current);
      const ip = isAutoFilled ? "" : rawIP;
      setHasManualIP(Boolean(ip && !dns));
      if (ip && !dns) payload.flow.destination.ip = ip;
      if (sni && flow) payload.flow.sni = sni;
      if (flow && payload.flow.http) {
        if (httpMethod) payload.flow.http.method = httpMethod;
        const httpHost = formValue(form, "http_host").trim();
        if (httpHost) payload.flow.http.host = httpHost;
      }
      if (flow || dns) {
        const sourcePort = parseOptionalInt(form, "source_port", "the source port", 65535);
        if (sourcePort !== undefined) payload.context.source_port = sourcePort;
        const dscp = parseOptionalInt(form, "dscp", "DSCP", 63);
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
      if (flow && !payload.flow.destination.ip && resolveMode === "auto") payload.resolve = true;
      payload = mergeFields(payload, parseOverrides(formValue(form, "overrides"))) as ExplainRequest;
      if (comparison) payload.compare = { ...payload.compare, client_sets: { ...payload.compare?.client_sets, ...comparison.sets } };
      const response = await request<ExplainResponse>(scope === "self" ? "/api/device/diagnostics/explain" : "/api/diagnostics/explain", "POST", payload);
      if (!operation.current()) return;
      if (payload.kind === "flow" || payload.kind === "plugins") {
        const extracted = extractIPCandidates(response, value);
        const ipField = response.context.find(field => field.name === "destination.ip");
        const activeIP = ipField?.value || undefined;
        const ipSource = ipField?.source;
        if (!ip && activeIP && formRef.current) {
          formControl(formRef.current, "ip").value = activeIP;
          autoFilledIP.current = activeIP;
          setAutoFillSource(ipSource || null);
        } else if (!ip) {
          clearAutoFilledIP();
        } else {
          autoFilledIP.current = null;
          setAutoFillSource(null);
        }
        const daemonResponse = response.context.some(field => field.name === "origin" && field.value === "daemon");
        const responseSourceFamily = daemonResponse
          ? undefined
          : ipFamily(response.context.find(field => field.name === "source_ip" && field.source !== "unknown")?.value);
        setIPCandidates(previous => {
          if (ipSource === "dns") return null;
          if (extracted) return extracted;
          const compatibleFamily = daemonResponse
            ? previous?.sourceFamily === undefined
            : !responseSourceFamily || !previous?.sourceFamily || previous.sourceFamily === responseSourceFamily;
          if (previous && previous.target === value && compatibleFamily) {
            return { ...previous, activeIP };
          }
          return null;
        });
      } else {
        clearAutoFilledIP();
        setIPCandidates(null);
      }
      operation.resolve({ response, kind: payload.kind, target: value });
    } catch (error) {
      if (error instanceof DiagnosticFieldError) {
        flushSync(() => { explanation.reset(); setFieldError(error); });
        editField(error.field);
      } else operation.reject(error);
    }
  }

  const missingDestinationIP = Boolean(
    explanation.value &&
    !explanation.value.response.current.decision.complete &&
    explanation.value.response.current.decision.missing?.includes("destination.ip") &&
    (explanation.value.response.current.decision.targets || []).length > 0
  );
  const showIPCandidates = flow && !missingDestinationIP && ipCandidates != null
    && (ipCandidates.items.length > 1 || (ipCandidates.items.length === 1 && ipCandidates.activeIP !== ipCandidates.items[0].ip));

  const customizedCount = [
    flow && resolveMode === "manual",
    flow && Boolean(httpMethod),
    flow && filledAdvanced.sni,
    flow && filledAdvanced.http_host,
    dns && dnsClass !== "IN",
    dns && Boolean(dnsRcode),
    dns && filledAdvanced.dns_upstream,
    dns && filledAdvanced.dns_answer_ips,
    (flow || dns) && filledAdvanced.source_port,
    (flow || dns) && filledAdvanced.dscp,
    scope === "manual",
    scope === "manual" && Boolean(origin),
    scope === "manual" && filledAdvanced.policy,
    scope === "manual" && origin !== "daemon" && filledAdvanced.source_ip,
    scope === "manual" && origin !== "daemon" && Boolean(linkType),
    scope === "manual" && origin !== "daemon" && linkType !== "ip" && filledAdvanced.mac,
    scope === "manual" && origin !== "daemon" && filledAdvanced.interface,
    scope === "manual" && origin === "local" && filledAdvanced.process_name,
    filledAdvanced.overrides,
  ].filter(Boolean).length;

  const queryGridClass = flow
    ? "@md:grid-cols-[minmax(0,1fr)_8rem] @[42rem]:grid-cols-[13rem_minmax(0,1fr)_7.5rem] @[66rem]:grid-cols-[12.5rem_minmax(17rem,1.4fr)_7rem_minmax(17rem,1fr)]"
    : dns
      ? "@md:grid-cols-[minmax(0,1fr)_8.5rem] @[42rem]:grid-cols-[13rem_minmax(0,1fr)_8.5rem]"
      : "@[42rem]:grid-cols-[13rem_minmax(16rem,1.35fr)_minmax(15rem,1fr)]";

  return <div className="grid min-w-0 gap-0">
    <form id="diagnostic-form" ref={formRef} className="@container min-w-0" onSubmit={explain} onInput={changeInput}>
      <div className={`diagnostic-query-row mb-3.5 grid items-start gap-3 @[42rem]:gap-3.5 ${queryGridClass}`}>
        <div className={`diagnostic-mode min-w-0 ${!flow && !dns ? "max-w-sm @[42rem]:max-w-none" : "@md:col-span-2 @md:max-w-sm @[42rem]:col-span-1 @[42rem]:max-w-none"}`}>
          <Select label="What to check" className="w-full" value={kind} items={kinds} render={<button type="button" id="diagnostic-kind" />}
            onValueChange={(value) => { if (typeof value === "string" && Object.hasOwn(fields, value)) { setKind(value as ExplainFormKind); clearAutoFilledIP(); setIPCandidates(null); setIPMenuOpen(false); setFieldError(null); } explanation.reset(); }} />
        </div>
        <div className="diagnostic-target-field min-w-0">
          <Input ref={target} id="diagnostic-target" name="target" label={label} placeholder={placeholder} {...validation("target")}
            description={kind === "flow" ? "Enter a domain, HTTP(S) URL, domain:port, or IP:port." : kind === "dns" ? "Evaluates DNS policy without sending a DNS query." : kind === "plugins" ? "Enter a request URL, domain, domain:port, or IP:port. Checks plugin rules without fetching the URL or running scripts." : "Reads existing records without refreshing DNS."}
            autoCapitalize="none" spellCheck={false} required className="w-full" />
        </div>
        <div id="diagnostic-protocol-field" className="min-w-0" hidden={!flow}>
          <Select label="Transport" name="protocol" className="w-full" value={protocol} items={{ tcp: "TCP", udp: "UDP" }} onValueChange={value => { setProtocol(value === "udp" ? "udp" : "tcp"); explanation.reset(); }} render={<button type="button" id="diagnostic-protocol" />} />
        </div>
        <div id="diagnostic-qtype-field" className="min-w-0" hidden={!dns}>
          <Select label="Question type" name="qtype" className="w-full" defaultValue="A" items={{ A: "A", AAAA: "AAAA", CNAME: "CNAME", HTTPS: "HTTPS", TXT: "TXT" }} onValueChange={() => explanation.reset()} render={<button type="button" id="diagnostic-qtype" />} />
        </div>
        <div
          className={`diagnostic-fields diagnostic-address min-w-0 ${flow ? "@md:col-span-2 @[42rem]:col-span-3 @[42rem]:max-w-xl @[66rem]:col-span-1 @[66rem]:max-w-none" : ""}`}
          id="diagnostic-flow-fields"
          hidden={dns}
        >
          <Field label="Destination IP" description={flow ? (autoFillSource === "cache" ? "Auto-filled from cached DNS · edit to override" : autoFillSource === "dns" ? "Auto-filled via DNS (simulated mapping) · edit to override" : autoFillSource === "input" ? "From target address · edit to override" : resolveMode === "auto" ? "Optional · auto-filled from cache or DNS when blank" : kind === "flow" ? "Needed to check routing for a hostname without DNS lookup" : "Optional · supply a destination IP without DNS lookup") : "Optional · filter cached records by IP"}>
            <div className="flex flex-wrap items-center gap-2">
              <Input id="diagnostic-ip" name="ip" aria-label="Destination IP"
                placeholder={flow && resolveMode === "auto" ? "Auto-fill when blank, or enter 203.0.113.10" : "203.0.113.10"}
                autoCapitalize="none" spellCheck={false} className="min-w-[9.5rem] flex-1" />
              {showIPCandidates && ipCandidates && (
                <Popover open={ipMenuOpen} onOpenChange={setIPMenuOpen}>
                  <Popover.Trigger render={<Button id="diagnostic-ip-candidates" type="button" className="shrink-0" />}>
                    Cached IPs ({ipCandidates.items.length})
                    <CaretDownIcon className="text-kumo-subtle" size={14} weight="bold" aria-hidden />
                  </Popover.Trigger>
                  <Popover.Content container={popupLayer} side="bottom" align="end" sideOffset={6}
                    className={`diagnostic-ip-menu [&>[data-side]]:hidden w-72 max-w-[calc(100vw-24px)] gap-0 p-1.5 text-sm outline-0 ${floating}`}>
                    <Popover.Title className="sr-only">Choose a cached destination IP</Popover.Title>
                    <ul className="grid max-h-64 gap-0.5 overflow-y-auto overscroll-contain">
                      {ipCandidates.items.map(item => {
                        const current = item.ip === ipCandidates.activeIP;
                        const meta = [item.resident ? "in kernel" : item.resident === false ? "absent from kernel" : "", item.source ? item.source.replaceAll("_", " ") : ""].filter(Boolean).join(" · ");
                        return <li key={item.ip}>
                          <button type="button" onClick={() => useIP(item.ip)}
                            className="diagnostic-ip-option flex w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-kumo-default outline-none hover:bg-kumo-tint focus-visible:ring-2 focus-visible:ring-kumo-brand">
                            <span className="grid min-w-0 gap-0.5">
                              <span className="truncate font-mono text-sm font-medium">{item.ip}</span>
                              {meta && <span className="truncate text-xs text-kumo-subtle">{meta}</span>}
                            </span>
                            {current && <CheckIcon className="shrink-0 text-kumo-success" size={14} weight="bold" aria-label="Current" />}
                          </button>
                        </li>;
                      })}
                    </ul>
                    {hasManualIP && (
                      <div className="mt-1 border-t border-kumo-hairline pt-1">
                        <button type="button" onClick={clearIP}
                          className="diagnostic-ip-auto flex w-full cursor-pointer items-center rounded-md px-2.5 py-2 text-left text-xs font-medium text-kumo-subtle outline-none hover:bg-kumo-tint hover:text-kumo-default focus-visible:ring-2 focus-visible:ring-kumo-brand">
                          Auto-fill from cache or DNS
                        </button>
                      </div>
                    )}
                  </Popover.Content>
                </Popover>
              )}
            </div>
          </Field>
        </div>
      </div>
      <Disclosure className="diagnostic-advanced border-t border-kumo-hairline" title="Advanced context" meta={customizedCount > 0 ? `Optional · ${customizedCount} customized` : "Optional"} isOpen={advancedOpen} onOpenChange={setAdvancedOpen}>
        <div className="diagnostic-section grid gap-3" hidden={!flow && !dns}>
          <h3 className={groupLabel}>{dns ? "DNS options" : "Connection & HTTP"}</h3>
          <div className="grid gap-3 sm:grid-cols-2 @3xl:grid-cols-3 @6xl:grid-cols-4">
            <div className="diagnostic-identity" id="diagnostic-resolve-field" hidden={!flow}>
              <Select label="Destination IP lookup" className="w-full" value={resolveMode} render={<button type="button" id="diagnostic-resolve" />}
                items={{ auto: "Auto-fill from cache or DNS", manual: "Manual only (no DNS lookup)" }}
                onValueChange={(value) => { const next = value === "manual" ? "manual" : "auto"; setResolveMode(next); if (next === "manual") clearAutoFilledIP(); explanation.reset(); }} />
            </div>
            <div className="diagnostic-identity" id="diagnostic-sni-field" hidden={!flow}>
              <Input id="diagnostic-sni" name="sni" label="TLS hostname (SNI)" description="Optional · override URL hostname" placeholder="example.com" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
            <div className="diagnostic-identity" id="diagnostic-http-method-field" hidden={!flow}>
              <Select label="HTTP method" className="w-full" value={httpMethod} items={httpMethodItems} render={<button type="button" id="diagnostic-http-method" />}
                onValueChange={(value) => { setHttpMethod(typeof value === "string" ? value : ""); explanation.reset(); }} />
            </div>
            <div className="diagnostic-identity" id="diagnostic-http-host-field" hidden={!flow}>
              <Input id="diagnostic-http-host" name="http_host" label="HTTP Host header" description="Optional · applies to HTTP(S) URLs" placeholder="example.com" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
            <div className="diagnostic-identity" id="diagnostic-dns-class-field" hidden={!dns}>
              <Select label="DNS class" className="w-full" value={dnsClass} items={dnsClassItems} render={<button type="button" id="diagnostic-dns-class" />}
                onValueChange={(value) => { setDnsClass(typeof value === "string" ? value : "IN"); explanation.reset(); }} />
            </div>
            <div className="diagnostic-identity" id="diagnostic-dns-upstream-field" hidden={!dns}>
              <Input id="diagnostic-dns-upstream" name="dns_upstream" label="Upstream" placeholder="alidns" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
            <div className="diagnostic-identity" id="diagnostic-dns-rcode-field" hidden={!dns}>
              <Select label="Response code (RCODE)" className="w-full" value={dnsRcode} items={dnsRcodeItems} render={<button type="button" id="diagnostic-dns-rcode" />}
                onValueChange={(value) => { setDnsRcode(typeof value === "string" ? value : ""); explanation.reset(); }} />
            </div>
            <div className="diagnostic-identity" id="diagnostic-dns-answer-ips-field" hidden={!dns}>
              <Input id="diagnostic-dns-answer-ips" name="dns_answer_ips" label="Answer IPs" description="Optional · comma-separated IPs for response rules" placeholder="203.0.113.10, 2001:db8::10" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
            <div className="diagnostic-identity" id="diagnostic-source-port-field">
              <Input id="diagnostic-source-port" name="source_port" label="Source port" {...validation("source_port")} description="Optional · 0–65535 (blank remains unknown)" placeholder="40000" inputMode="numeric" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
            <div className="diagnostic-identity" id="diagnostic-dscp-field">
              <Input id="diagnostic-dscp" name="dscp" label="DSCP" {...validation("dscp")} description="Optional · 0–63 (blank remains unknown)" placeholder="0" inputMode="numeric" autoCapitalize="none" spellCheck={false} className="w-full" />
            </div>
          </div>
        </div>

        <div className={`diagnostic-section grid gap-3 ${flow || dns ? "border-t border-kumo-hairline pt-4" : ""}`}>
          <h3 className={groupLabel}>Client identity</h3>
          <div className="grid items-end gap-3 sm:grid-cols-2 @3xl:grid-cols-3 @6xl:grid-cols-4">
            <div className="diagnostic-identity">
              <Select label="Test as" className="w-full" value={scope} render={<button type="button" id="diagnostic-scope" />}
                items={{ self: "This device", manual: "Custom identity" }}
                onValueChange={(value) => { const next = value === "manual" ? "manual" : "self"; if (next !== scope) clearDerivedIPs(); setScope(next); explanation.reset(); }} />
            </div>
            <div className="flex items-end" hidden={scope !== "self"}>
              <Button id="diagnostic-context" type="button" onClick={showContext} disabled={context.pending}>Show inherited context</Button>
            </div>
            {allowed && (
              <div className="flex items-end" hidden={scope !== "manual" || origin === "daemon"}>
                <KnownDevicePicker
                  id="diagnostic-known-device"
                  enabled={allowed && advancedOpen && scope === "manual"}
                  request={request}
                  allowSelf={false}
                  allowManualMac
                  triggerLabel="Fill from known device"
                  ariaLabel="Fill source IP and MAC from a known device"
                  align="start"
                  onSelect={fillFromKnownDevice}
                />
              </div>
            )}
          </div>
          <pre id="diagnostic-context-view" hidden={scope !== "self"} className={`w-full ${codeBlock} whitespace-pre-line empty:hidden`}>{context.pending ? "Loading context…" : context.error || context.value?.fields.map(field => `${field.name}: ${field.value} [${field.source}]`).join("\n")}</pre>
          <div id="diagnostic-manual-identity" className="grid gap-3 sm:grid-cols-2 @3xl:grid-cols-3 @6xl:grid-cols-4" hidden={scope !== "manual"}>
            <div className="diagnostic-identity" id="diagnostic-origin-field">
              <Select label="Traffic origin" className="w-full" value={origin} items={originItems} render={<button type="button" id="diagnostic-origin" />}
                onValueChange={(value) => { const next = value === "lan" || value === "local" || value === "daemon" ? value : ""; if ((next === "daemon") !== (origin === "daemon")) clearDerivedIPs(); setOrigin(next); explanation.reset(); }} />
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
        </div>

        <div className="diagnostic-section grid gap-3 border-t border-kumo-hairline pt-4">
          <h3 className={groupLabel}>JSON overrides</h3>
          <p className={hint}>{'Optional JSON fields merge on top of the form values above (for example, custom HTTP headers or compare assumptions). Omitted fields remain unknown.'}</p>
          <InputArea id="diagnostic-overrides" name="overrides" label="Advanced diagnostic request JSON" {...validation("overrides")} rows={5} spellCheck={false} defaultValue="{}" className="w-full resize-y font-mono text-sm" />
        </div>
      </Disclosure>
      <div className="diagnostic-actions flex flex-wrap items-center justify-between gap-3 border-t border-kumo-hairline pt-3.5">
        <div className="diagnostic-comparison flex min-w-0 flex-wrap items-center gap-2"><span className={hint}><span id="diagnostic-comparison">{comparison?.label || "Current settings"}</span>
          {" "}· {scope === "self" ? "This device" : "Custom identity"}</span>
          <Button id="diagnostic-clear-comparison" type="button" hidden={!comparison} onClick={() => { setComparison(null); explanation.reset(); }}>Clear comparison</Button>
        </div>
        <Button variant="primary" id="diagnostic-run" type="submit" className="ml-auto min-w-32 justify-center" disabled={explanation.pending}>{explanation.pending ? "Checking…" : "Run check"}</Button>
      </div>
    </form>
    <div id="diagnostic-result" className="min-w-0" aria-live="polite" aria-busy={explanation.pending}>
      {explanation.pending && <p className="diagnostic-progress mt-5 border-t border-kumo-hairline pt-4 text-sm text-kumo-subtle">Checking the current rules…</p>}
      {explanation.error && <div className="mt-5 border-t border-kumo-hairline pt-4"><StatusBanner tone="error" title="Could not complete the check" description={explanation.error} /></div>}
      {explanation.value && <Explanation {...explanation.value} onEdit={editField} onUseIP={useIP} />}
    </div>
  </div>;
}

export function createDiagnostics(container: HTMLElement) {
  let render: ReturnType<typeof createView> | undefined;
  const actions = createRef<DiagnosticActions>();
  let allowed = false, deviceKey = "";
  let generation = 0;
  let comparisonRequest: Comparison | null = null;
  const update = () => render?.(allowed
    ? <Diagnostics ref={actions} allowed={allowed} comparisonRequest={comparisonRequest} deviceKey={JSON.stringify([generation, deviceKey])} />
    : <Banner className="my-3" role="status" title="Administrator access required" description="Log in to inspect routing rules, DNS policies, HTTP plugins and cached domain records." />);
  return {
    mount() {
      if (render) return;
      render = createView(container);
      update();
    },
    setAccess: (next: boolean) => { if (allowed !== next) { allowed = next; comparisonRequest = null; update(); } },
    setDevice: (next: string) => { if (deviceKey !== next) { deviceKey = next; update(); } },
    setGeneration: (next: number) => { if (generation !== next) { generation = next; update(); } },
    invalidate: () => actions.current?.invalidate(),
    openObserved: (input: ObservedExplain) => actions.current?.openObserved(input),
    compare: (set: ClientSetState) => {
      if (!allowed) return;
      comparisonRequest = { sets: { [set.name]: !set.joined }, label: `${set.joined ? "Leave" : "Join"} ${set.description || set.name}` };
      update();
    },
  };
}
