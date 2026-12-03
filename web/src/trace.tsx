import type { KeyboardEvent, ReactNode } from "react";
import type { ExplainStep, ExplainCondition, ExplainResult, ExplainDecision, ExplainResponse, DiagnosticField, DiagnosticKind } from "./types.ts";
interface TraceActions { onEdit: (name: string) => void; onUseIP: (ip: string) => void }
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { Collapsible } from "@cloudflare/kumo/components/collapsible";
import { Select } from "@cloudflare/kumo/components/select";
import { ArrowRightIcon, CaretDownIcon, CheckIcon, ProhibitIcon, WarningIcon } from "@phosphor-icons/react";
import { useId, useMemo, useRef, useState } from "react";
import { Disclosure, hasSelectedText } from "./disclosure.tsx";
import { cardTitle, codeBlock, framed, framedOutline, nested } from "./ui.ts";

const note = "text-sm text-kumo-subtle";
const code = `code-block ${codeBlock} whitespace-pre-wrap`;
const section = "trace-disclosure border-t border-kumo-hairline";
// Long lists grow with the page; they never scroll inside their section.
const rows = "[&>*+*]:border-t [&>*+*]:border-kumo-hairline text-sm [&>*]:py-2.5 [&>*:first-child]:pt-0 [&>*:last-child]:pb-0";
const factList = "grid gap-x-6 gap-y-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 [&>div]:grid [&>div]:min-w-0 [&>div]:content-start [&>div]:gap-0.5 [&_dt]:text-xs [&_dt]:font-medium [&_dt]:text-kumo-subtle [&_dd]:min-w-0 [&_dd]:text-sm [&_dd]:break-words";

const words = (value: string = "") => value.replaceAll("_", " ");
const reasons: Record<string, string> = {
  terminal_decision: "This rule determines the route at this stage.",
  ambiguous_handoff: "Shared IP matches multiple domains; handed off to userspace to inspect the hostname.",
  flow_control_handoff: "Flow rules triggered a handoff to userspace before outbound routing.",
  predicate_match: "The conditions match.",
  predicate_miss: "The conditions do not match.",
  predicate_ambiguous: "The IP is shared by multiple domains, so kernel routing is ambiguous.",
  predicate_unknown: "More information is needed to evaluate this predicate.",
  missing_context: "More information is needed to evaluate this rule.",
  earlier_terminal_rule: "An earlier rule already determined the route.",
  condition_not_matched: "Skipped because the enclosing rule_set condition did not match.",
  outbound_unavailable: "Skipped because the outbound is unavailable.",
  not_bound_to_active_policy: "This rule is not part of the active policy.",
  different_ingress_policy: "This rule belongs to another ingress policy.",
  missing_policy_context: "The ingress policy is unknown; this rule has not been evaluated.",
  remaining_predicates_and_rule_order: "Other conditions and earlier rules still affect the outcome.",
  client_reference: "This rule references the client group. Its full match and routing effect have not been evaluated.",
  client_block_rule: "Inside a conditional use() block controlled by this client group.",
  membership_change: "Client predicate before and after the proposed membership change.",
  configured_upstream: "Selected this configured DNS upstream.",
  no_active_plugins: "No plugins are active.",
  http_disabled: "HTTP interception is disabled.",
  client_not_allowed: "HTTPS modules are disabled for this device.",
  module_scope_miss: "Skipped because this request is outside the module scope.",
  script_execution_required: "The script must run before its effect can be known. This check does not run scripts.",
};
const reasonText = (reason?: string) => (reason ? reasons[reason] : undefined) || words(reason);

type BadgeVariant = "success" | "info" | "warning" | "error" | "secondary" | "outline";
type StepCategory = "selected" | "matched" | "skipped" | "miss" | "uncertain" | "not_reached" | "inactive" | "referenced" | "error";
type StepOrigin = "internal" | "plugin" | "";

function stepOrigin(step: ExplainStep): StepOrigin {
  if (step.origin === "internal" || step.origin === "plugin") return step.origin;
  const parent = step.parent || "";
  if (parent.endsWith("/api_bypass") || parent.endsWith("/flow_control")) return "internal";
  if (step.action === "capture" && step.section !== "rules") return "internal";
  if (parent.endsWith("/plugin_early") || parent.endsWith("/plugin_late") || parent.endsWith("/destination")) return "plugin";
  return "";
}

function splitRuleExpression(expression: string): { condition: string; target: string } {
  let quote: "" | '"' | "'" = "";
  let escaped = false;
  let depth = 0;
  let splitAt = -1;
  for (let i = 0; i < expression.length; i++) {
    const ch = expression[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = "";
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === "(") depth++;
    else if (ch === ")" && depth > 0) depth--;
    else if (depth === 0 && expression.startsWith(" -> ", i)) splitAt = i;
  }
  if (splitAt < 0) return { condition: expression, target: "" };
  return {
    condition: expression.slice(0, splitAt).trimEnd(),
    target: expression.slice(splitAt + 4).trimStart(),
  };
}

type InactiveBucketKind = "other_policy" | "unbound_policy" | "unused_rule_set" | "other";

interface InactiveStepInfo {
  kind: InactiveBucketKind;
  kindLabel: string;
  owner: string;
  explanation: string;
}

function inactiveStepInfo(step: ExplainStep, activePolicy?: string): InactiveStepInfo {
  if (step.reason === "different_ingress_policy") {
    const owner = step.policy || step.parent || "";
    const explanation = activePolicy
      ? `Bound to a different ingress interface; this request used policy "${activePolicy}", so these rules were not evaluated.`
      : owner
        ? `Bound to ingress policy "${owner}", which was not selected for this request.`
        : "Belongs to another ingress policy that was not selected for this request.";
    return { kind: "other_policy", kindLabel: "Other ingress policy", owner, explanation };
  }
  if (step.reason === "not_bound_to_active_policy") {
    const parent = step.parent || "";
    if (parent.startsWith("rule_set/")) {
      return {
        kind: "unused_rule_set",
        kindLabel: "Unused rule set",
        owner: parent.slice("rule_set/".length),
        explanation: "Defined as a rule_set in configuration, but never referenced by use() in any active policy.",
      };
    }
    if (parent.startsWith("policy/") || step.policy) {
      return {
        kind: "unbound_policy",
        kindLabel: "Unbound policy",
        owner: step.policy || parent.slice("policy/".length),
        explanation: "Defined as a routing policy in configuration, but not bound to any active interface or hook.",
      };
    }
  }
  return {
    kind: "other",
    kindLabel: step.stage === "mitm" ? "HTTP & plugins" : "Inactive",
    owner: step.policy || step.parent || "",
    explanation: reasonText(step.reason),
  };
}

interface StepClassification {
  label: string;
  variant: BadgeVariant;
  badgeClass?: string;
  warningText: boolean;
  category: StepCategory;
  important: boolean;
  muted: boolean;
  origin: StepOrigin;
  hint?: string;
}

interface MembershipTransition {
  state: "activating" | "deactivating" | "inactive";
  label: string;
  detail: string;
  variant: BadgeVariant;
  warningText: boolean;
}

function useTargetName(expression: string): string {
  const match = expression.match(/->\s*use\((?:"([^"]+)"|'([^']+)'|([^)\s]+))\)\s*$/);
  return match?.[1] || match?.[2] || match?.[3] || "";
}

function membershipTransition(step: ExplainStep): MembershipTransition | null {
  if (step.policy_match === "miss") {
    return { state: "inactive", label: "Policy inactive", detail: "policy does not apply", variant: "secondary", warningText: false };
  }
  const changes = (step.conditions || []).filter(condition => condition.reason === "membership_change");
  if (!changes.length) return null;
  const becomingFalse = changes.some(condition => condition.actual === "true" && condition.expected === "false");
  const becomingTrue = changes.some(condition => condition.actual === "false" && condition.expected === "true");
  if (becomingFalse && !becomingTrue) {
    return { state: "deactivating", label: "Membership condition: Match → Miss", detail: "other conditions not evaluated", variant: "warning", warningText: true };
  }
  if (becomingTrue && !becomingFalse) {
    return { state: "activating", label: "Membership condition: Miss → Match", detail: "other conditions not evaluated", variant: "success", warningText: false };
  }
  return null;
}

function actionHint(step: ExplainStep, target = splitRuleExpression(step.expression).target): string | undefined {
  if (step.action === "flow_end") return "→ userspace";
  if (step.outbound) {
    if (target === step.outbound) return step.mark ? `mark ${step.mark}` : undefined;
    return step.mark ? `→ ${step.outbound} (mark ${step.mark})` : `→ ${step.outbound}`;
  }
  if (step.action === "destination" && step.targets?.length) return `→ ${step.targets.join(", ")}`;
  if (step.action === "must") return "forces route";
  if (step.action === "bump") return "defers to userspace";
  if (step.action === "capture") return "captures to userspace";
  if (step.action === "dnat" && !target.startsWith("dnat(")) return "DNAT";
  return undefined;
}

const matchedOutlineBadge = "border-kumo-success/55 text-kumo-success";

function classifyStep(step: ExplainStep): StepClassification {
  const origin = stepOrigin(step);
  const { target } = splitRuleExpression(step.expression);
  if (step.status === "error") {
    return { label: "Error", variant: "error", warningText: false, category: "error", important: true, muted: false, origin };
  }
  if (step.status === "referenced") {
    const muted = step.policy_match === "miss";
    if (step.reason === "client_block_rule") {
      if (step.action === "use") {
        return { label: "Rule set", variant: "secondary", warningText: false, category: "referenced", important: true, muted, origin };
      }
      return { label: "Rule", variant: "secondary", warningText: false, category: "referenced", important: true, muted, origin, hint: actionHint(step, target) };
    }
    return { label: "Referenced", variant: "secondary", warningText: false, category: "referenced", important: true, muted: false, origin };
  }
  if (step.status === "selected") {
    if (step.match === "ambiguous" || step.reason === "ambiguous_handoff") {
      return { label: "Handoff", variant: "warning", warningText: true, category: "selected", important: true, muted: false, origin, hint: "ambiguous → userspace" };
    }
    return { label: "Selected", variant: "success", warningText: false, category: "selected", important: true, muted: false, origin, hint: actionHint(step, target) };
  }
  if (step.status === "skipped") {
    const notable = step.reason === "outbound_unavailable" || (step.reason === "client_not_allowed" && !origin);
    const hint = step.reason === "outbound_unavailable"
      ? "outbound unavailable"
      : step.reason === "client_not_allowed"
        ? "HTTPS modules disabled"
        : step.reason === "condition_not_matched"
          ? "condition missed"
          : undefined;
    return { label: "Skipped", variant: notable ? "warning" : "secondary", warningText: notable, category: "skipped", important: notable, muted: !notable, origin, hint };
  }
  if (step.status === "conditional" || step.status === "unknown") {
    return { label: step.status === "conditional" ? "Uncertain" : "Unknown", variant: "warning", warningText: true, category: "uncertain", important: true, muted: false, origin };
  }
  if (step.status === "not_reached") {
    return { label: "Not reached", variant: "secondary", warningText: false, category: "not_reached", important: false, muted: true, origin };
  }
  if (step.status === "inactive") {
    return { label: "Inactive", variant: "secondary", warningText: false, category: "inactive", important: false, muted: true, origin };
  }
  if (step.match === "match") {
    if (step.action === "use") {
      return { label: "Entered", variant: "outline", badgeClass: matchedOutlineBadge, warningText: false, category: "matched", important: true, muted: false, origin, hint: "entered block" };
    }
    const hint = step.action === "must"
      ? "forces route"
      : step.action === "bump"
        ? "defers to userspace"
        : step.action === "capture"
          ? "captures to userspace"
          : undefined;
    return { label: "Matched", variant: "outline", badgeClass: matchedOutlineBadge, warningText: false, category: "matched", important: true, muted: false, origin, hint };
  }
  if (step.match === "ambiguous") {
    return { label: "Ambiguous", variant: "warning", warningText: true, category: "uncertain", important: true, muted: false, origin, hint: "shared IP" };
  }
  if (step.match === "miss") {
    return { label: "No match", variant: "secondary", warningText: false, category: "miss", important: false, muted: true, origin };
  }
  return { label: "Unknown", variant: "warning", warningText: true, category: "uncertain", important: true, muted: false, origin };
}

function classifyCondition(condition: ExplainCondition): { label: string; variant: BadgeVariant; warningText: boolean } {
  if (condition.status === "short_circuit") {
    return { label: "Short-circuited", variant: "secondary", warningText: false };
  }
  if (condition.match === "match") {
    return { label: "Matched", variant: "success", warningText: false };
  }
  if (condition.match === "miss") {
    return { label: "No match", variant: "secondary", warningText: false };
  }
  if (condition.match === "ambiguous") {
    return { label: "Ambiguous", variant: "warning", warningText: true };
  }
  return { label: "Unknown", variant: "warning", warningText: true };
}

const policyStates = {
  match: { label: "Applies", variant: "success", description: "This policy is selected for the current context. The rule still depends on its conditions and earlier decisions." },
  miss: { label: "Does not apply", variant: "secondary", description: "This policy is not selected for the current context, so this rule cannot apply." },
  unknown: { label: "Unknown", variant: "warning", description: "The ingress interface is unknown, so policy applicability cannot be determined." },
} as const;

function policyMatchState(step: ExplainStep): "match" | "miss" | "unknown" {
  return step.policy_match || (step.status === "inactive" ? "miss" : "unknown");
}

function PolicyBadge({ step }: { step: ExplainStep }) {
  if (!step.policy) return null;
  const state = policyStates[policyMatchState(step)];
  return <span className="trace-policy inline-flex min-w-0 max-w-full items-center" title={state.description}><Badge className={`max-w-full whitespace-normal ${state.variant === "warning" ? "text-kumo-default" : ""}`} variant={state.variant}>{`Policy: ${step.policy} · ${state.label}`}</Badge></span>;
}

function PolicyIndicator({ step }: { step: ExplainStep }) {
  if (!step.policy || step.status !== "referenced") return null;
  const match = policyMatchState(step);
  const state = policyStates[match];
  const label = `Policy: ${step.policy} · ${state.label}`;
  const color = match === "match" ? "bg-kumo-success" : match === "miss" ? "bg-kumo-badge-neutral" : "bg-kumo-badge-orange";
  return <span className={`trace-policy-indicator inline-block size-2 flex-none rounded-full ${color}`} data-state={match} role="img" aria-label={label} title={label} />;
}

interface StepNode {
  step: ExplainStep;
  index: number;
  info: StepClassification;
  children: StepNode[];
  descendantCount: number;
  skippedDescendantCount: number;
  hasImportantDescendant: boolean;
}

interface StageGroup {
  key: string;
  title: string;
  subtitle: string;
  steps: ExplainStep[];
  roots: StepNode[];
  counts: Record<StepCategory, number>;
}

function stageInfo(step: ExplainStep): { key: string; title: string; subtitle: string } {
  if (step.id.startsWith("dns_transport/")) {
    return { key: "dns_transport", title: "DNS upstream transport", subtitle: "Routing the upstream DNS connection" };
  }
  const stage = step.stage || "other";
  if (stage === "kernel") return { key: "kernel", title: "Kernel routing", subtitle: "eBPF fast-path evaluation" };
  if (stage === "userspace") return { key: "userspace", title: "Userspace routing", subtitle: "Re-evaluated with verified hostname or rewritten target" };
  if (stage.startsWith("destination")) return { key: "destination", title: "Destination rewrite", subtitle: "Exact userspace DNAT target matching" };
  if (stage === "mitm" || stage === "http" || stage.startsWith("surge")) return { key: "mitm", title: "HTTP & plugins", subtitle: "MITM scopes and plugin rules" };
  if (stage.startsWith("dns")) return { key: "dns", title: "DNS handling", subtitle: "Policy, cache and host rules" };
  const label = words(stage);
  return { key: stage, title: label.charAt(0).toUpperCase() + label.slice(1), subtitle: "" };
}

function buildStepTree(steps: ExplainStep[]): StepNode[] {
  const byId = new Map<string, StepNode>();
  const nodes: StepNode[] = steps.map((step, index) => {
    const node: StepNode = {
      step, index, info: classifyStep(step), children: [],
      descendantCount: 0, skippedDescendantCount: 0, hasImportantDescendant: false,
    };
    if (step.id) byId.set(step.id, node);
    return node;
  });
  const roots: StepNode[] = [];
  for (const node of nodes) {
    const parent = node.step.parent ? byId.get(node.step.parent) : undefined;
    if (parent && parent !== node) parent.children.push(node);
    else roots.push(node);
  }
  function summarize(node: StepNode) {
    let total = 0, skipped = 0, important = false;
    for (const child of node.children) {
      summarize(child);
      total += 1 + child.descendantCount;
      skipped += (child.info.category === "skipped" ? 1 : 0) + child.skippedDescendantCount;
      important = important || child.info.important || child.hasImportantDescendant;
    }
    node.descendantCount = total;
    node.skippedDescendantCount = skipped;
    node.hasImportantDescendant = important;
  }
  for (const root of roots) summarize(root);
  return roots;
}

function groupStages(steps: ExplainStep[]): { active: StageGroup[]; inactive: ExplainStep[] } {
  const active: StageGroup[] = [];
  const inactive: ExplainStep[] = [];
  for (const step of steps) {
    if (step.stage === "configuration" || step.status === "inactive") {
      inactive.push(step);
      continue;
    }
    const meta = stageInfo(step);
    const previous = active[active.length - 1];
    if (previous && previous.key === meta.key) {
      previous.steps.push(step);
    } else {
      active.push({
        ...meta,
        steps: [step],
        roots: [],
        counts: { selected: 0, matched: 0, skipped: 0, miss: 0, uncertain: 0, not_reached: 0, inactive: 0, referenced: 0, error: 0 },
      });
    }
  }
  for (const group of active) {
    for (const step of group.steps) group.counts[classifyStep(step).category]++;
    group.roots = buildStepTree(group.steps);
  }
  return { active, inactive };
}

function countLabel(count: number, singular: string, plural = `${singular}s`) {
  return `${count} ${count === 1 ? singular : plural}`;
}

function stageSummaryParts(counts: Record<StepCategory, number>, includeInactive = false): string[] {
  const parts: string[] = [];
  if (counts.selected) parts.push(`${counts.selected} selected`);
  if (counts.matched) parts.push(`${counts.matched} matched`);
  if (counts.skipped) parts.push(`${counts.skipped} skipped`);
  if (counts.uncertain) parts.push(`${counts.uncertain} uncertain`);
  if (counts.error) parts.push(`${counts.error} error`);
  if (counts.miss) parts.push(`${counts.miss} no match`);
  if (counts.not_reached) parts.push(`${counts.not_reached} not reached`);
  if (includeInactive && counts.inactive) parts.push(`${counts.inactive} inactive`);
  return parts;
}

function stageVerdict(stage: StageGroup): { label: string; variant: BadgeVariant; warningText: boolean } | null {
  const selected = [...stage.steps].reverse().find(step => step.status === "selected");
  if (selected) {
    if (selected.match === "ambiguous" || selected.reason === "ambiguous_handoff") {
      return { label: "Handoff → userspace", variant: "warning", warningText: true };
    }
    if (selected.action === "flow_end") {
      return { label: "Handoff → userspace", variant: "secondary", warningText: false };
    }
    if (selected.outbound) {
      return { label: `Selected → ${selected.outbound}`, variant: "success", warningText: false };
    }
    return { label: "Selected", variant: "success", warningText: false };
  }
  if (stage.counts.error) return { label: "Error", variant: "error", warningText: false };
  return null;
}

function sameStringList(a?: string[], b?: string[]): boolean {
  const left = a || [], right = b || [];
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function decisionChanged(current: ExplainResult, compared: ExplainResult): boolean {
  const a = current.decision, b = compared.decision;
  return a.complete !== b.complete
    || a.verdict !== b.verdict
    || (a.outbound || "") !== (b.outbound || "")
    || (a.rule_id || "") !== (b.rule_id || "")
    || (a.policy || "") !== (b.policy || "")
    || !sameStringList(a.targets, b.targets);
}

const impactBlockPreviewLimit = 10;
const impactBlockCollapseThreshold = 12;

function ImpactTreeNode({ node }: { node: StepNode }) {
  const [expanded, setExpanded] = useState(true);
  const [showAll, setShowAll] = useState(false);
  if (!node.children.length) {
    return <TraceStep step={node.step} />;
  }
  const transition = membershipTransition(node.step);
  const target = useTargetName(node.step.expression);
  const countText = countLabel(node.descendantCount, "rule");
  const rail = transition?.state === "deactivating"
    ? "border-kumo-warning/70"
    : transition?.state === "activating"
      ? "border-kumo-success/60"
      : "border-kumo-fill";
  const hiddenCount = !showAll && node.children.length > impactBlockCollapseThreshold
    ? node.children.length - impactBlockPreviewLimit
    : 0;
  const visibleChildren = hiddenCount > 0 ? node.children.slice(0, impactBlockPreviewLimit) : node.children;

  return <div className="trace-use-node group/use" data-transition={transition?.state || "inherited"}>
    <TraceStep step={node.step} />
    <div className={`trace-use-block mb-2.5 group-last/use:mb-0 border-l-2 pl-3.5 ${rail}`}>
      <div className="trace-use-header flex flex-wrap items-center justify-between gap-x-2 gap-y-1 py-0.5">
        <span className="flex min-w-0 flex-wrap items-center gap-1.5 text-xs">
          {transition && transition.state !== "inactive" && (
            <Badge className={transition.warningText ? "text-kumo-default" : undefined} variant={transition.variant}>{transition.label}</Badge>
          )}
          <span className="text-kumo-subtle">
            {target ? <>Rule set <span className="font-mono text-kumo-default">{target}</span></> : "Rule set"}
            {transition ? ` · ${transition.detail} · ${countText}` : ` · ${countText}`}
          </span>
        </span>
        <button type="button"
          className="trace-use-toggle -mr-2 inline-flex min-h-9 shrink-0 cursor-pointer items-center gap-1 rounded-md px-2 text-xs text-kumo-subtle hover:text-kumo-default focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
          aria-expanded={expanded} onClick={() => setExpanded(value => !value)}>
          <span>{expanded ? "Hide" : `Show ${countText}`}</span>
          <CaretDownIcon className={`transition-transform ${expanded ? "" : "-rotate-90"}`} size={11} weight="bold" aria-hidden />
        </button>
      </div>
      {expanded && <div className="trace-use-children [&>*+*]:border-t [&>*+*]:border-kumo-hairline">
        {visibleChildren.map(child => <ImpactTreeNode key={`${child.step.id || child.step.expression}:${child.index}`} node={child} />)}
        {hiddenCount > 0 && (
          <button type="button"
            className="trace-use-more flex min-h-9 w-full cursor-pointer items-center gap-1.5 rounded-md py-2 text-left text-xs text-kumo-subtle hover:text-kumo-default focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
            onClick={() => setShowAll(true)}>
            <span>Show {countLabel(hiddenCount, "more rule")}{target ? ` in ${target}` : ""}</span>
          </button>
        )}
      </div>}
    </div>
  </div>;
}

// Collapsed rules keep a one-line expression; expanding wraps it in place.
export function TraceSteps({ steps = [], activePolicy }: { steps?: ExplainStep[]; activePolicy?: string }) {
  const roots = useMemo(() => buildStepTree(steps), [steps]);
  const hasTree = roots.some(root => root.children.length > 0);
  if (!hasTree) {
    return <div className="trace-steps [&>*+*]:border-t [&>*+*]:border-kumo-hairline">{steps.map((step, index) => <TraceStep key={`${step.id || step.expression}:${index}`} step={step} activePolicy={activePolicy} />)}</div>;
  }
  return <div className="trace-steps trace-impact-tree [&>*+*]:border-t [&>*+*]:border-kumo-hairline">
    {roots.map(root => <ImpactTreeNode key={`${root.step.id || root.step.expression}:${root.index}`} node={root} />)}
  </div>;
}

function TraceStep({ step, extraHint, activePolicy }: { step: ExplainStep; extraHint?: string; activePolicy?: string }) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLDivElement>(null);
  const info = classifyStep(step);
  const { condition, target } = splitRuleExpression(step.expression);
  const originTag = info.origin === "internal" ? "dae internal" : info.origin === "plugin" ? "plugin" : "";
  const hint = extraHint || (originTag && !info.muted ? (info.hint ? `${originTag} · ${info.hint}` : originTag) : info.hint);
  const textTone = info.muted ? "text-kumo-subtle" : info.category === "selected" ? "font-medium text-kumo-default" : "text-kumo-default";
  const targetTone = info.muted ? "text-kumo-subtle" : "font-medium text-kumo-default";
  const detailReason = step.status === "inactive" || step.stage === "configuration"
    ? inactiveStepInfo(step, activePolicy).explanation
    : reasonText(step.reason);
  return <Collapsible.Root className="trace-step" data-category={info.category} data-origin={info.origin || "user"} open={open} onOpenChange={(next, details) => {
    if (details.event instanceof MouseEvent && hasSelectedText(triggerRef.current)) {
      details.cancel();
      return;
    }
    setOpen(next);
  }}>
    <Collapsible.Trigger nativeButton={false} render={<div ref={triggerRef} />} className="disclosure-trigger group grid w-full cursor-pointer grid-cols-[minmax(0,1fr)_auto] items-start gap-2 rounded-md px-1.5 py-2.5 text-left text-kumo-default select-text transition-colors outline-none hover:bg-kumo-tint/45 focus-visible:ring-2 focus-visible:ring-kumo-brand">
      <span className="trace-step-label grid min-w-0 items-start gap-x-3 gap-y-1 @md:grid-cols-[6.5rem_minmax(0,1fr)]">
        <span className="trace-step-badges flex flex-wrap items-center gap-1.5 justify-self-start">
          <Badge className={info.badgeClass || (info.warningText ? "text-kumo-default" : undefined)} variant={info.variant}>{info.label}</Badge>
          <PolicyIndicator step={step} />
        </span>
        <span className={`trace-step-rule grid min-w-0 items-start gap-x-3 gap-y-0.5 ${target ? "@lg:grid-cols-[minmax(0,1fr)_11rem] @2xl:grid-cols-[minmax(0,1fr)_13.5rem] @5xl:grid-cols-[minmax(0,1fr)_16rem]" : ""}`}>
          <span className={`trace-expression -my-0.5 min-w-0 max-w-full truncate py-0.5 font-mono text-sm leading-5 group-data-[panel-open]:overflow-visible group-data-[panel-open]:whitespace-pre-wrap group-data-[panel-open]:[text-overflow:clip] ${textTone}`}>{condition}</span>
          {target && (
            <span className={`trace-target -my-0.5 flex min-w-0 max-w-full items-start gap-1.5 py-0.5 font-mono text-sm leading-5 @lg:border-l @lg:border-kumo-hairline @lg:pl-3 ${targetTone}`} title={target}>
              <span className="sr-only">{" -> "}</span>
              <span className="inline-flex h-5 shrink-0 items-center"><ArrowRightIcon className="text-kumo-subtle" size={12} aria-hidden /></span>
              <span className="min-w-0 truncate group-data-[panel-open]:overflow-visible group-data-[panel-open]:whitespace-pre-wrap group-data-[panel-open]:break-all group-data-[panel-open]:[text-overflow:clip]">{target}</span>
            </span>
          )}
          {hint && <span className="trace-step-hint text-xs text-kumo-subtle @lg:col-start-1">{hint}</span>}
        </span>
      </span>
      <span className="inline-flex h-5 items-center">
        <CaretDownIcon className="text-kumo-subtle group-data-[panel-open]:rotate-180" size={12} weight="bold" aria-hidden />
      </span>
    </Collapsible.Trigger>
    <Collapsible.Panel keepMounted className={`trace-step-content mb-3.5 in-[.trace-step:last-child]:mb-1 grid gap-2 pt-1.5 ${nested}`}>
      {open && <>
        {(step.section === "rules" || step.policy || info.origin) && <div className="trace-step-meta flex flex-wrap items-center gap-1.5">
          {step.section === "rules" && <Badge variant="secondary">Rules</Badge>}
          {info.origin && <Badge variant="secondary">{info.origin === "internal" ? "dae internal" : "Plugin"}</Badge>}
          <PolicyBadge step={step} />
        </div>}
        <p>{detailReason}</p>
        {step.policy && step.status !== "inactive" && <p className={note}>{policyStates[policyMatchState(step)].description}</p>}
        <div className="trace-step-facts flex flex-wrap items-baseline gap-x-4 gap-y-1 text-sm">
          <span className={note}>Stage: <span className="text-kumo-default">{words(step.stage)}</span></span>
          {step.parent && step.parent !== step.policy && <span className={note}>Context: <span className="font-mono text-xs text-kumo-default">{step.parent}</span></span>}
          {step.outbound && <span>Outbound: <strong className="font-medium">{step.outbound}</strong>{step.mark ? ` · mark ${step.mark}` : ""}</span>}
          {!!step.targets?.length && <span>Targets: <span className="font-mono">{step.targets.join(", ")}</span></span>}
        </div>
        <p className={code}>{step.expression}</p>
        {(step.sources || []).map((source, index) => <p key={index} className={code}>{source.file || "configuration"}:{source.line || 0}:{source.column || 0} {source.expression}</p>)}
        {(step.conditions || []).map((condition, index) => {
          const cond = classifyCondition(condition);
          return <div key={index} className="trace-condition mt-1 grid gap-1.5 border-t border-kumo-hairline pt-3">
            <div className="flex flex-wrap items-baseline gap-2">
              {condition.reason !== "membership_change" && <Badge className={cond.warningText ? "text-kumo-default" : undefined} variant={cond.variant}>{cond.label}</Badge>}
              <strong className="min-w-0 break-all font-mono text-sm font-semibold">{condition.expression}</strong>
            </div>
            <p className={note}>{condition.reason === "membership_change" ? reasonText(condition.reason) : `${words(condition.status)} · ${reasonText(condition.reason)}`}</p>
            <div className={`${code} grid gap-x-4 gap-y-1 sm:grid-cols-2`}>
              <div>{condition.reason === "membership_change" ? `Before: ${condition.actual || "—"}` : `Actual: ${condition.actual || "—"}`}</div>
              <div>{condition.reason === "membership_change" ? `After: ${condition.expected || "—"}` : `Expected: ${condition.expected || "—"}`}</div>
            </div>
          </div>;
        })}
      </>}
    </Collapsible.Panel>
  </Collapsible.Root>;
}

type FoldKind = "injected" | "miss" | "not_reached" | "skipped";
type TreeMode = "flow" | "key" | "all";
type TreeSegment =
  | { kind: "node"; node: StepNode }
  | { kind: "folded"; foldKind: FoldKind; nodes: StepNode[] };

function partitionNodes(nodes: StepNode[], mode: TreeMode): TreeSegment[] {
  if (mode === "all") return nodes.map(node => ({ kind: "node", node }));
  const segments: TreeSegment[] = [];
  for (const node of nodes) {
    const activeImportant = node.info.important || node.hasImportantDescendant;
    let foldKind: FoldKind | null = null;
    if (mode === "flow") {
      if (node.info.origin && !activeImportant) {
        foldKind = node.info.category === "not_reached" ? "not_reached" : "injected";
      } else if (node.info.category === "not_reached" && !activeImportant) {
        foldKind = "not_reached";
      }
    } else if (!activeImportant) {
      foldKind = node.info.origin
        ? (node.info.category === "not_reached" ? "not_reached" : "injected")
        : node.info.category === "not_reached"
          ? "not_reached"
          : node.info.category === "skipped"
            ? "skipped"
            : "miss";
    }
    if (!foldKind) {
      segments.push({ kind: "node", node });
      continue;
    }
    const last = segments[segments.length - 1];
    if (last && last.kind === "folded" && last.foldKind === foldKind) {
      last.nodes.push(node);
    } else {
      segments.push({ kind: "folded", foldKind, nodes: [node] });
    }
  }
  return segments;
}

function injectedRunSummary(nodes: StepNode[]): string {
  const hasInternal = nodes.some(node => node.info.origin === "internal");
  const hasPlugin = nodes.some(node => node.info.origin === "plugin");
  const noun = hasInternal && hasPlugin ? "dae internal / plugin rule" : hasInternal ? "dae internal rule" : "plugin rule";
  const allCapture = nodes.every(node => node.step.action === "capture");
  const allBypass = nodes.every(node => node.step.parent?.endsWith("/api_bypass"));
  const allSkipped = nodes.every(node => node.info.category === "skipped");
  const allMiss = nodes.every(node => node.info.category === "miss");
  const details: string[] = [];
  if (allCapture) details.push("userspace capture");
  else if (allBypass) details.push("API bypass");
  if (allSkipped) details.push(nodes.every(node => node.step.reason === "client_not_allowed") ? "HTTPS modules disabled" : "skipped");
  else if (allMiss) details.push("did not match");
  else details.push("not triggered");
  return `${countLabel(nodes.length, noun)} (${details.join(" · ")})`;
}

function FoldedRun({ foldKind, nodes, blockName }: { foldKind: FoldKind; nodes: StepNode[]; blockName?: string }) {
  const [open, setOpen] = useState(false);
  const toggleRef = useRef<HTMLDivElement>(null);
  const skippedInBlocks = nodes.reduce((sum, node) => sum + node.skippedDescendantCount, 0);
  const summary = foldKind === "injected"
    ? injectedRunSummary(nodes)
    : foldKind === "not_reached"
      ? `${countLabel(nodes.length, "rule")} not reached after deciding rule`
      : foldKind === "skipped"
        ? `${countLabel(nodes.length, "rule")}${blockName ? ` in ${blockName}` : ""} skipped because enclosing condition did not match`
        : skippedInBlocks > 0
          ? `${countLabel(nodes.length, "rule")} did not match · ${countLabel(skippedInBlocks, "skipped rule")} inside blocks`
          : `${countLabel(nodes.length, "rule")} did not match`;
  function toggle() {
    if (hasSelectedText(toggleRef.current)) return;
    setOpen(value => !value);
  }
  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      setOpen(value => !value);
    }
  }
  return <div className="trace-folded-run group/fold" data-fold={foldKind}>
    <div ref={toggleRef} role="button" tabIndex={0} className="trace-folded-toggle flex min-h-9 w-full cursor-pointer items-center gap-2 rounded-md px-1.5 py-2 text-left text-xs text-kumo-subtle select-text transition-colors hover:bg-kumo-tint/45 hover:text-kumo-default focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
      aria-expanded={open} onClick={toggle} onKeyDown={onKeyDown}>
      <CaretDownIcon className={`shrink-0 transition-transform ${open ? "" : "-rotate-90"}`} size={11} weight="bold" aria-hidden />
      <span>{summary}</span>
    </div>
    {open && <div className={`mb-2 group-last/fold:mb-0 ${nested}`}><TraceTreeNodes nodes={nodes} mode="all" collapseSkippedChildren /></div>}
  </div>;
}

function TraceTreeNode({ node, mode, collapseSkippedChildren }: { node: StepNode; mode: TreeMode; collapseSkippedChildren: boolean }) {
  const skippedBlock = node.children.length > 0 && node.skippedDescendantCount === node.descendantCount;
  const target = useTargetName(node.step.expression);
  const extraHint = node.children.length > 0
    ? (skippedBlock ? `skipped ${countLabel(node.descendantCount, "rule")}` : `${node.info.hint ? `${node.info.hint} · ` : ""}${countLabel(node.descendantCount, "rule")}`)
    : undefined;
  const rail = !skippedBlock && node.info.category === "matched"
    ? "border-l-2 border-kumo-success/45 pl-4"
    : nested;
  return <div className="trace-tree-node group/tree">
    <TraceStep step={node.step} extraHint={extraHint} />
    {node.children.length > 0 && (
      <div className={`trace-children mb-2 group-last/tree:mb-0 ${rail}`}>
        {skippedBlock && (mode !== "all" || collapseSkippedChildren)
          ? <FoldedRun foldKind="skipped" nodes={node.children} blockName={target || undefined} />
          : <TraceTreeNodes nodes={node.children} mode={mode} collapseSkippedChildren={collapseSkippedChildren} />}
      </div>
    )}
  </div>;
}

function TraceTreeNodes({ nodes, mode, collapseSkippedChildren = false }: { nodes: StepNode[]; mode: TreeMode; collapseSkippedChildren?: boolean }) {
  const segments = partitionNodes(nodes, mode);
  // Render top-level TraceStep rows directly under .trace-steps when there is no nesting/folding.
  const simple = segments.every(seg => seg.kind === "node" && seg.node.children.length === 0);
  if (simple) {
    return <div className="trace-steps [&>*+*]:border-t [&>*+*]:border-kumo-hairline">
      {segments.map(seg => seg.kind === "node" && <TraceStep key={`${seg.node.step.id || seg.node.step.expression}:${seg.node.index}`} step={seg.node.step} />)}
    </div>;
  }
  return <div className="trace-steps trace-tree [&>*+*]:border-t [&>*+*]:border-kumo-hairline">
    {segments.map((seg, index) => seg.kind === "folded"
      ? <FoldedRun key={`fold:${seg.foldKind}:${index}`} foldKind={seg.foldKind} nodes={seg.nodes} />
      : <TraceTreeNode key={`${seg.node.step.id || seg.node.step.expression}:${seg.node.index}`} node={seg.node} mode={mode} collapseSkippedChildren={collapseSkippedChildren} />)}
  </div>;
}

interface InactiveBucket extends InactiveStepInfo {
  key: string;
  steps: ExplainStep[];
}

function groupInactiveSteps(steps: ExplainStep[], activePolicy?: string): InactiveBucket[] {
  const byKey = new Map<string, InactiveBucket>();
  for (const step of steps) {
    const info = inactiveStepInfo(step, activePolicy);
    const key = `${info.kind}:${info.owner}:${step.reason}`;
    const existing = byKey.get(key);
    if (existing) existing.steps.push(step);
    else byKey.set(key, { key, ...info, steps: [step] });
  }
  return [...byKey.values()];
}

function InactiveBucketView({ bucket, activePolicy }: { bucket: InactiveBucket; activePolicy?: string }) {
  const [showAll, setShowAll] = useState(false);
  const hiddenCount = !showAll && bucket.steps.length > impactBlockCollapseThreshold
    ? bucket.steps.length - impactBlockPreviewLimit
    : 0;
  const visibleSteps = hiddenCount > 0 ? bucket.steps.slice(0, impactBlockPreviewLimit) : bucket.steps;
  return <section className="trace-inactive-bucket grid gap-1.5 border-t border-kumo-hairline pt-3 first:border-t-0 first:pt-0" data-kind={bucket.kind}>
    <div className="trace-inactive-header flex flex-wrap items-center gap-x-2 gap-y-1">
      <Badge variant="secondary">{bucket.kindLabel}</Badge>
      {bucket.owner && <span className="font-mono text-sm font-medium text-kumo-default">{bucket.owner}</span>}
      <span className="ml-auto text-xs text-kumo-subtle tabular-nums">{countLabel(bucket.steps.length, "rule")}</span>
    </div>
    <p className="trace-inactive-reason text-xs text-kumo-subtle">{bucket.explanation}</p>
    <div className={nested}>
      <TraceSteps steps={visibleSteps} activePolicy={activePolicy} />
      {hiddenCount > 0 && (
        <button type="button"
          className="trace-inactive-more flex min-h-9 w-full cursor-pointer items-center gap-1.5 rounded-md py-2 text-left text-xs text-kumo-subtle hover:text-kumo-default focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-kumo-brand"
          onClick={() => setShowAll(true)}>
          <span>Show {countLabel(hiddenCount, "more rule")}{bucket.owner ? ` in ${bucket.owner}` : ""}</span>
        </button>
      )}
    </div>
  </section>;
}

function RuleTrace({ steps, activePolicy, defaultOpen = false }: { steps: ExplainStep[]; activePolicy?: string; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen);
  const [filter, setFilter] = useState("flow");
  const { active, inactive } = useMemo(() => groupStages(steps), [steps]);
  const [inactiveOpen, setInactiveOpen] = useState(() => active.length === 0 && inactive.length > 0);
  const inactiveBuckets = useMemo(() => groupInactiveSteps(inactive, activePolicy), [inactive, activePolicy]);
  const counts = useMemo(() => {
    const c: Record<StepCategory, number> = { selected: 0, matched: 0, skipped: 0, miss: 0, uncertain: 0, not_reached: 0, inactive: 0, referenced: 0, error: 0 };
    for (const step of steps) c[classifyStep(step).category]++;
    return c;
  }, [steps]);
  const keyCount = steps.filter(step => classifyStep(step).important).length;
  const flatFilters: Record<string, (step: ExplainStep) => boolean> = {
    selected: step => classifyStep(step).category === "selected",
    matched: step => ["selected", "matched"].includes(classifyStep(step).category),
    skipped: step => classifyStep(step).category === "skipped",
    miss: step => classifyStep(step).category === "miss",
    uncertain: step => classifyStep(step).category === "uncertain",
    inactive: step => ["inactive", "not_reached"].includes(classifyStep(step).category),
  };
  const filterLabels: Record<string, string> = {
    flow: "Execution flow",
    key: `Matched & deciding only (${keyCount})`,
    all: `All rules (${steps.length})`,
    selected: `Selected (${counts.selected})`,
    matched: `Matched (${counts.selected + counts.matched})`,
    skipped: `Skipped (${counts.skipped})`,
    miss: `No match (${counts.miss})`,
    uncertain: `Uncertain (${counts.uncertain})`,
    inactive: `Inactive / not reached (${counts.inactive + counts.not_reached})`,
  };
  const flatFiltered = open && filter in flatFilters ? steps.filter(flatFilters[filter]) : [];
  const treeMode: TreeMode = filter === "all" ? "all" : filter === "key" ? "key" : "flow";
  const inactiveMeta = inactiveBuckets.length > 1
    ? `${countLabel(inactiveBuckets.length, "group")} · ${countLabel(inactive.length, "rule")}`
    : countLabel(inactive.length, "rule");

  const globalSummary = stageSummaryParts(counts, true);
  const filterLabelId = useId();

  return <Disclosure className={`${section} trace-rule-list`} title="Rule trace" meta={countLabel(steps.length, "rule")} isOpen={open} onOpenChange={setOpen}>
    {open && <>
      <div className="trace-toolbar flex flex-wrap items-center justify-between gap-x-4 gap-y-2 rounded-lg bg-kumo-recessed/45 px-3 py-2 ring-1 ring-inset ring-kumo-hairline">
        <p className="trace-summary text-xs text-kumo-subtle tabular-nums">
          {globalSummary.length > 0 ? globalSummary.join(" · ") : countLabel(steps.length, "rule")}
        </p>
        <div className="trace-filter flex items-center gap-2 max-sm:w-full">
          <span id={filterLabelId} className="shrink-0 text-xs font-medium text-kumo-subtle">Show</span>
          <Select aria-labelledby={filterLabelId} className="w-56 max-sm:min-w-0 max-sm:flex-1" value={filter} onValueChange={value => setFilter(String(value))} items={filterLabels} />
        </div>
      </div>
      {filter === "flow" || filter === "key" || filter === "all" ? (
        <div className="trace-stages grid gap-4">
          {active.map((stage, index) => {
            const parts = stageSummaryParts(stage.counts);
            const verdict = stageVerdict(stage);
            return <section key={`${stage.key}:${index}`} className={`trace-stage grid ${framedOutline}`}>
              <div className="trace-stage-header flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 border-b border-kumo-hairline px-3.5 py-2.5 sm:px-4 sm:py-3">
                <div className="flex min-w-0 items-start gap-2.5">
                  {active.length > 1 && (
                    <span className="inline-flex size-5 shrink-0 items-center justify-center rounded-full bg-kumo-fill text-xs font-semibold text-kumo-default tabular-nums" aria-hidden>{index + 1}</span>
                  )}
                  <div className="grid min-w-0 gap-0.5">
                    <h4 className="text-sm font-semibold text-kumo-default">{active.length > 1 && <span className="sr-only">{`${index + 1}. `}</span>}{stage.title}</h4>
                    {stage.subtitle && <p className="text-xs text-kumo-subtle">{stage.subtitle}</p>}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {verdict && <Badge className={`trace-stage-verdict ${verdict.warningText ? "text-kumo-default" : ""}`} variant={verdict.variant}>{verdict.label}</Badge>}
                  {parts.length > 0 && <span className="text-xs text-kumo-subtle tabular-nums">{parts.join(" · ")}</span>}
                </div>
              </div>
              <div className="trace-stage-body px-2 py-1 sm:px-2.5">
                <TraceTreeNodes nodes={stage.roots} mode={treeMode} collapseSkippedChildren={treeMode !== "all"} />
              </div>
            </section>;
          })}
          {!active.length && !inactive.length && <p className={note}>No rules evaluated.</p>}
          {inactive.length > 0 && (
            <div className="border-t border-kumo-hairline pt-2">
              <Disclosure nested className="trace-inactive-group" title={<span className="text-sm font-medium text-kumo-subtle">Inactive policies & rule sets</span>} meta={inactiveMeta} isOpen={inactiveOpen} onOpenChange={setInactiveOpen}>
                {inactiveOpen && (
                  <div className="trace-inactive-buckets grid gap-4 pt-1">
                    {inactiveBuckets.map(bucket => <InactiveBucketView key={bucket.key} bucket={bucket} activePolicy={activePolicy} />)}
                  </div>
                )}
              </Disclosure>
            </div>
          )}
        </div>
      ) : (
        <div className={`${framedOutline} px-2 py-1 sm:px-2.5`}>
          {flatFiltered.length ? <TraceSteps steps={flatFiltered} activePolicy={activePolicy} /> : <p className={`${note} px-1.5 py-2`}>No rules in this category.</p>}
        </div>
      )}
    </>}
  </Disclosure>;
}

const runtimeMissingFields = ["domain_mapping", "quic"];

function outcome(result: ExplainResult, kind: DiagnosticKind) {
  const decision = result.decision;
  if (!decision.complete) {
    const canEdit = decision.missing?.some(field => !runtimeMissingFields.includes(field));
    return [decision.missing?.includes("destination.ip") ? "Destination IP needed" : "Cannot determine the result yet", canEdit ? "Some information needed by the rules is missing. Complete it below and run the check again." : "The result depends on runtime behavior or a choice that this read-only check cannot make."];
  }
  switch (decision.verdict) {
    case "kernel_direct": return ["Direct in the kernel", "This connection passes through the kernel without a userspace handoff."];
    case "drop": return ["Connection blocked", "The current rules or outbound availability policy block this connection."];
    case "userspace": return [decision.outbound === "direct" ? "Direct through userspace" : decision.outbound ? `Routed via ${decision.outbound}` : "Handled in userspace", "The connection is handed to dae in userspace."];
    case "local_response": return ["Answered locally", "A plugin provides a local response."];
    case "analysis": {
      if (kind === "domain") return [result.domains?.length ? `${result.domains.length} cached domain records` : "No cached domain records", "The details show each record's source and kernel presence. No DNS lookup is sent."];
      if (kind === "outbound") {
        const group = result.outbounds?.[0], selected = group?.nodes?.filter(node => node.selected) || [];
        return [!group?.available ? "Outbound unavailable" : group.random ? "Node chosen at connection time" : selected.length === 1 ? `Selected node: ${selected[0].name}` : "Outbound available", "Selection and availability reflect the current snapshot. No connection test is sent."];
      }
      const disabled = result.steps?.find(step => ["no_active_plugins", "http_disabled", "client_not_allowed"].includes(step.reason));
      return [disabled ? reasonText(disabled.reason) : kind === "dns" ? "DNS policy evaluated" : "HTTP plugins evaluated", "Review the matching rules below. This analysis alone does not determine the connection route."];
    }
    default: return ["Result undetermined", "Review the details for the available evidence."];
  }
}

const missingFields: Record<string, [string, string]> = {
  "destination.ip": ["Destination IP", "A URL or hostname does not identify one destination IP. Enter the actual IP, or check a cached candidate below."],
  "destination.port": ["Destination port", "Include a port in the target, such as example.com:443."],
  domain_mapping: ["Kernel domain mapping", "Kernel domain rules use existing DNS-to-IP mappings. Entering a hostname or SNI does not create a mapping."],
  quic: ["QUIC classification", "The kernel determines whether a UDP packet carries QUIC. The inspect rule depends on that classification."],
  hostname: ["TLS / HTTP hostname", "Supply TLS SNI or an HTTP(S) URL. Use advanced JSON with flow.sni set to an empty string to explicitly declare no hostname."],
  hostname_verification: ["Hostname verification", "Resolver evidence is needed to verify the hostname. This check does not query DNS."],
  trusted_hostname: ["Trusted hostname", "The current hostname evidence is insufficient for this routing stage."],
  rewritten_target_address: ["Rewritten destination IP", "A plugin changed the target. Its destination address is needed to continue."],
  mitm_client_identity: ["Device identity", "A known device is needed to evaluate its HTTPS module settings."],
};

function MissingContext({ decision, context, onEdit, onUseIP }: TraceActions & { decision: ExplainDecision; context: DiagnosticField[] }) {
  const missing = decision.missing || [];
  const editable = missing.filter(field => !runtimeMissingFields.includes(field));
  const [candidate, setCandidate] = useState("");
  const daemon = context.some(field => field.name === "origin" && field.value === "daemon");
  const source = !daemon && context.find(field => field.name === "source_ip" && field.source !== "unknown")?.value;
  // An inherited IPv4 identity cannot simulate an IPv6 connection (or vice versa).
  const candidates = [...new Set((decision.targets || []).map(target => target.match(/^\[([^\]]+)\]:\d+$/)?.[1] || target.match(/^(\d+\.\d+\.\d+\.\d+):\d+$/)?.[1]).filter(ip => ip && (!source || ip.includes(":") === source.includes(":"))))];
  if (!missing.length) return null;
  const hasCandidates = missing.includes("destination.ip") && candidates.length > 0;
  return <div className={`trace-missing mb-4 grid gap-4 ${hasCandidates ? "@2xl:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)] @2xl:items-start @2xl:gap-5" : ""}`}>
    <div className="grid min-w-0 gap-3">
      <h4 className="text-base font-semibold">{editable.length ? "Complete the missing information" : "Runtime context needed"}</h4>
      <ul className="grid gap-2.5">{missing.map(field => <li key={field} className="grid gap-0.5"><strong className="font-medium">{missingFields[field]?.[0] || words(field)}</strong><span className="text-kumo-subtle">{missingFields[field]?.[1] || "Supply this field in Advanced context if it is known. Omitted values remain unknown."}</span></li>)}</ul>
      {editable.length > 0 && <div className="button-row flex flex-wrap gap-2">
        {editable.includes("destination.ip") && <Button type="button" onClick={() => onEdit("ip")}>Enter destination IP</Button>}
        {editable.includes("hostname") && <Button type="button" onClick={() => onEdit("sni")}>Enter hostname</Button>}
        {editable.some(field => !["destination.ip", "hostname"].includes(field)) && <Button type="button" onClick={() => onEdit(editable.includes("destination.port") ? "target" : "overrides")}>Edit test context</Button>}
      </div>}
    </div>
    {hasCandidates && <div className="trace-candidates grid min-w-0 gap-2 border-t border-kumo-hairline pt-4 @2xl:border-t-0 @2xl:border-l @2xl:pt-0 @2xl:pl-5">
      <div className="trace-candidate-controls flex max-w-xl flex-wrap items-end gap-2">
        <div className="min-w-0 flex-[1_1_14rem]">
          <Select className="w-full" label={<span className="flex flex-wrap gap-x-3 gap-y-1">Check one cached IP <span className="font-normal text-kumo-subtle">{candidates.length} candidates{source ? ` · ${source.includes(":") ? "IPv6" : "IPv4"}` : ""} · no DNS query</span></span>}
            placeholder="Choose an IP…" value={candidate || null} onValueChange={value => setCandidate(typeof value === "string" ? value : "")}
            items={Object.fromEntries(candidates.map(ip => [ip, ip]))} />
        </div>
        <Button type="button" className="check-candidate flex-none" disabled={!candidate} onClick={() => onUseIP(candidate)}>Check this IP</Button>
      </div>
      <p className={note}>The result applies to the selected IP only. Your client may use another address.</p>
    </div>}
  </div>;
}

function TraceResult({ title, result, kind, context, changed = false, onEdit, onUseIP }: TraceActions & { title: string; result: ExplainResult; kind: DiagnosticKind; context: DiagnosticField[]; changed?: boolean }) {
  const decision = result.decision, steps = result.steps || [];
  const [headline, description] = outcome(result, kind);
  const selected = decision.complete && steps.find(step => step.id === decision.rule_id);
  const { active: activeStages } = useMemo(() => groupStages(steps), [steps]);
  const targets = decision.targets || [];
  const domains = result.domains || [], group = result.outbounds?.[0];
  const state = !decision.complete ? "unknown" : decision.verdict === "drop" ? "blocked" : "complete";

  const ipField = context.find(field => field.name === "destination.ip");
  const destinationValue = targets.length === 1 ? targets[0] : targets.length ? `${targets.length} candidates · see details` : decision.original_target || ipField?.value || "—";
  const ipShown = ipField?.value && destinationValue.includes(ipField.value);
  const autoSource = ipField?.source === "cache"
    ? (ipShown ? "from cached DNS" : `cached IP ${ipField.value}`)
    : ipField?.source === "dns"
      ? (ipShown ? "resolved via DNS · simulated mapping" : `resolved to ${ipField.value} via DNS · simulated mapping`)
      : "";
  const facts: [string, ReactNode][] = kind === "domain" ? [
    ["Cached records", domains.length], ["Present in kernel", domains.filter(entry => entry.resident).length], ["DNS lookup", "Not sent"],
  ] : kind === "outbound" ? [
    ["Group", group?.name || "—"], ["Selection policy", group?.policy || "builtin"], ["Network", group?.network || "—"],
  ] : [
    ["Outbound", decision.outbound ? <>{decision.outbound}{!decision.complete && <span className="font-normal text-kumo-subtle"> · provisional</span>}</> : decision.complete ? "Not applicable" : "Not determined"],
    ["Policy", decision.policy || "—"],
    [!decision.complete && targets.length > 1 ? "Candidate destinations" : "Destination", <span className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5"><span className="font-mono text-sm">{destinationValue}</span>{autoSource && <span className="text-xs font-normal text-kumo-subtle">{autoSource}</span>}</span>],
  ];

  const matchedConditions = selected ? (selected.conditions || []).filter(c => c.match === "match" && c.expression !== "fallback") : [];

  return <section className="trace-result @container grid min-w-0 content-start gap-0">
    {/* The surface stays neutral so labels keep their contrast; the ring and icon carry the state. */}
    <div className={`trace-outcome mb-4 ${framed} data-[state=blocked]:ring-kumo-danger/60 data-[state=unknown]:ring-kumo-warning/70 ${selected ? "grid gap-4 @3xl:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)] @3xl:items-start @3xl:gap-6" : ""}`} data-state={state}>
      <div className="trace-outcome-main @container min-w-0">
        <div className="mb-1 flex flex-wrap items-center gap-2">
          <p className="trace-label text-sm text-kumo-subtle">{title}</p>
          {changed && <Badge className="text-kumo-default" variant="warning">Changed</Badge>}
        </div>
        <h3 className="mb-1 flex items-center gap-2 text-xl font-semibold max-sm:text-lg">
          {state === "unknown" && <WarningIcon className="trace-outcome-icon shrink-0 text-kumo-warning" size={20} weight="fill" aria-hidden />}
          {state === "blocked" && <ProhibitIcon className="trace-outcome-icon shrink-0 text-kumo-danger" size={20} weight="bold" aria-hidden />}
          <span>{headline}</span>
        </h3>
        <p className="mb-3.5 max-w-[70ch] text-sm text-kumo-subtle">{description}</p>
        <dl className="trace-facts grid grid-cols-2 gap-3 @xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,2fr)] @xl:gap-5 [&>div:last-child]:col-span-full @xl:[&>div:last-child]:col-auto">
          {facts.map(([label, value]) => <div key={label} className="min-w-0 wrap-anywhere"><dt className="text-xs font-medium text-kumo-subtle">{label}</dt><dd className="mt-0.5 font-medium">{value}</dd></div>)}
        </dl>
        {decision.complete && activeStages.length > 1 && (
          <div className="trace-pipeline mt-4 flex flex-wrap items-center gap-1.5 border-t border-kumo-hairline pt-3 text-xs text-kumo-subtle" aria-label="Processing stages">
            {activeStages.map((stage, index) => <span key={`${stage.key}:${index}`} className="inline-flex items-center gap-1.5">
              {index > 0 && <ArrowRightIcon size={12} aria-hidden />}
              <span className={index === activeStages.length - 1 ? "font-medium text-kumo-default" : undefined}>{stage.title}</span>
            </span>)}
          </div>
        )}
        {decision.original_outbound && decision.original_outbound !== decision.outbound && <p className="trace-fallback mt-4 border-t border-kumo-hairline pt-4">{decision.original_outbound} is unavailable; fallback outbound: {decision.outbound || "undetermined"}.</p>}
      </div>
      {selected && <div className="trace-selected grid min-w-0 content-start gap-2 border-t border-kumo-hairline pt-4 @3xl:border-t-0 @3xl:border-l @3xl:pt-0 @3xl:pl-6">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <strong className="font-semibold">Deciding rule</strong>
          <span className="text-xs text-kumo-subtle">{stageInfo(selected).title}</span>
        </div>
        <code className={`block break-all whitespace-pre-wrap ${codeBlock}`}>{selected.expression}</code>
        <span className="text-sm text-kumo-subtle">{reasonText(selected.reason)}</span>
        {matchedConditions.length > 0 && <ul className="trace-deciding-conditions mt-0.5 grid gap-1 text-xs text-kumo-subtle">
          {matchedConditions.map((cond, index) => <li key={index} className="flex items-start gap-x-1.5">
            <span className="inline-flex h-4 shrink-0 items-center"><CheckIcon className="text-kumo-success" size={12} weight="bold" aria-hidden /></span>
            <span className="flex min-w-0 flex-wrap items-baseline gap-x-1.5 gap-y-0.5">
              <span className="font-mono text-kumo-default">{cond.expression}</span>
              {cond.actual && cond.actual !== "always" && <span>· actual <span className="font-mono">{cond.actual}</span></span>}
            </span>
          </li>)}
        </ul>}
      </div>}
    </div>
    {!decision.complete && <MissingContext decision={decision} context={context} onEdit={onEdit} onUseIP={onUseIP} />}
    {!decision.complete && !decision.missing?.length && result.notes?.length > 0 && <p className="trace-runtime-note mb-4">{result.notes.filter(note => !note.startsWith("Fresh unfragmented flow")).join(" ")}</p>}
    {steps.length > 0 && <RuleTrace key={`${kind}:${decision.verdict}:${decision.complete}:${decision.rule_id || ""}:${steps.length}`} steps={steps} activePolicy={decision.policy} defaultOpen={kind === "dns" || kind === "plugins" || (decision.complete && decision.verdict !== "analysis" && activeStages.length > 0)} />}
    {(result.outbounds || []).map((group, index) => <Disclosure className={section} key={`${kind}:outbound:${index}`} title={`Outbound nodes · ${group.name}`} meta={group.available ? "available" : "unavailable"} defaultOpen={kind === "outbound"}>
      <p className={note}>{group.policy || "builtin"} · {group.network}{group.random ? " · random selection at connection time" : ""}</p>
      <ul className={rows}>{group.nodes.map((node, index) => <li key={index} className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <span className="flex flex-wrap items-center gap-2"><strong className="font-medium">{node.name}</strong>{node.selected && <Badge variant="info">Selected</Badge>}</span>
        <span className="text-xs text-kumo-subtle tabular-nums">{words(node.reason)}{node.selection ? ` · priority ${node.selection.priority} · adjusted score ${node.selection.score / 1e6} ms` : ""}</span>
      </li>)}</ul>
    </Disclosure>)}
    {domains.length > 0 && <Disclosure key={`${kind}:domains`} className={`${section} trace-domain-evidence`} title={kind === "domain" ? "Cached domain records" : "Domain evidence"} meta={`${domains.length} records`} defaultOpen={kind === "domain"}>
      <ul className={rows}>{domains.map((entry, index) => {
        const source = entry.source === "dns"
          ? (entry.ip === ipField?.value ? "simulated DNS mapping" : "DNS candidate, not evaluated")
          : entry.source === "assumption" ? "assumed mapping" : `${entry.resident ? "present in kernel" : "absent from kernel"} · ${words(entry.source)}`;
        return <li key={index} className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <span className="min-w-0 break-all">{entry.domain} → <span className="font-mono">{entry.ip}</span></span>
          <span className="text-xs text-kumo-subtle tabular-nums">{source}{entry.retain_until ? ` · retained until ${entry.retain_until}` : ""}</span>
        </li>;
      })}</ul>
    </Disclosure>}
    <Disclosure className={section} title="Technical details">
      <dl className={`trace-technical ${factList}`}>
        {Object.entries({ Verdict: decision.verdict, Complete: String(decision.complete), "Rule ID": decision.rule_id || "—", "Original target": decision.original_target || "—", "Original outbound": decision.original_outbound || "—", ...(decision.mark ? { Mark: decision.mark } : {}), Must: String(decision.must), Capture: (decision.capture || []).join(", ") || "none" }).map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
      </dl>
      {targets.length > 0 && <Disclosure nested title="Destination list" meta={`${targets.length}`}><ul className={`${rows} font-mono`}>{targets.map((target, index) => <li key={index}>{target}</li>)}</ul></Disclosure>}
      {(result.notes || []).map((text, index) => <p key={index} className={note}>{text}</p>)}
    </Disclosure>
  </section>;
}

export function Explanation({ response, kind = "flow", target, onEdit, onUseIP }: TraceActions & { response: ExplainResponse; kind?: DiagnosticKind; target: string }) {
  const comparedChanged = response.compared ? decisionChanged(response.current, response.compared) : false;
  const beforeHeadline = response.compared ? outcome(response.current, kind)[0] : "";
  const afterHeadline = response.compared ? outcome(response.compared, kind)[0] : "";
  const targetsChanged = response.compared ? !sameStringList(response.current.decision.targets, response.compared.decision.targets) : false;
  const beforeTargets = (response.current.decision.targets || []).join(", ") || "—";
  const afterTargets = (response.compared?.decision.targets || []).join(", ") || "—";

  return <div className="explanation mt-5 border-t border-kumo-hairline pt-5">
    {/* The scope qualifies every result below, so it sits under the heading rather than after them. */}
    <div className="mb-3.5 grid gap-1.5">
      <div className="trace-heading flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
          <h2 className={cardTitle}>Result</h2>
          {target && <span className="truncate font-mono text-sm text-kumo-subtle">{target}</span>}
        </div>
        {kind === "flow" && <p className={`trace-scope ${note}`}>For a new connection using the current state. Existing connections may keep their earlier route.</p>}
      </div>
      {response.compared && (
        <div className="trace-comparison-delta flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
          <Badge className={comparedChanged ? "text-kumo-default" : undefined} variant={comparedChanged ? "warning" : "secondary"}>{comparedChanged ? "Route changes" : "No route change"}</Badge>
          <span className="text-kumo-subtle">
            {comparedChanged
              ? <>
                  {beforeHeadline !== afterHeadline || !targetsChanged
                    ? <><span className="text-kumo-default">{beforeHeadline}</span>{" → "}<span className="font-medium text-kumo-default">{afterHeadline}</span></>
                    : <span className="text-kumo-default">{beforeHeadline}</span>}
                  {targetsChanged && <>{" · target "}<span className="font-mono text-kumo-default">{beforeTargets}</span>{" → "}<span className="font-mono font-medium text-kumo-default">{afterTargets}</span></>}
                </>
              : `Both resolve to ${beforeHeadline}.`}
          </span>
        </div>
      )}
      {response.compared && <p className={note}>Compare the same target and context. Proposed changes have not been applied.</p>}
    </div>
    <div className={`trace-results grid gap-4 ${response.compared ? "trace-comparison min-[960px]:grid-cols-2" : ""}`}>
      <TraceResult title="Current settings" result={response.current} kind={kind} context={response.context} onEdit={onEdit} onUseIP={onUseIP} />
      {response.compared && <TraceResult title="With proposed changes" result={response.compared} kind={kind} context={response.context} changed={comparedChanged} onEdit={onEdit} onUseIP={onUseIP} />}
    </div>
    <Disclosure className={section} last title="Input context and raw response">
      <p className={note}>Generation {response.generation} · {response.observed_at}</p>
      <dl className={`trace-technical ${factList}`}>{response.context.map((field, index) => <div key={index}><dt>{field.name}</dt><dd>{field.value || "—"} <span className="text-kumo-subtle">[{field.source}]</span></dd></div>)}</dl>
      <Disclosure nested title="Response JSON"><pre className={code}>{JSON.stringify(response, null, 2)}</pre></Disclosure>
    </Disclosure>
  </div>;
}
