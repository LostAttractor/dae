const domainModes = ["suffix:", "full:", "keyword:", "regexp:", "contains:", "regex:"];
const protocols = ["tcp", "udp"];
const ports = ["443", "80", "53"];

// Names and argument forms accepted by compilePredicate in control/observe_filter.go.
const predicates = new Map<string, readonly string[]>([
  ["domain", domainModes], ["sni", domainModes], ["dip", []], ["sip", []],
  ["dport", ports], ["sport", ports], ["l4proto", protocols], ["proto", protocols],
  ["mac", []], ["pname", []], ["process", []], ["outbound", []],
  ["verdict", ["direct", "proxy", "block", "mitm"]], ["node", []], ["country", []], ["asn", []],
  ["datapath", ["kernel", "userspace", "mitm"]], ["l7", ["http", "h2", "h3", "ws", "grpc"]],
  ["status", ["200-299", "300-399", "400-499", "500-599", "200", "404", "500"]],
  ["method", ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]],
  ["state", ["active", "closed", "blocked"]], ["ipversion", ["4", "6"]],
]);

export interface Completion {
  label: string;
  value: string;
  caret: number;
}

export function filterCompletions(value: string, start: number, end = start): Completion[] {
  const prefix = /^\s*expr\s*:/i.exec(value)?.[0] ?? "";
  if (start < prefix.length) return [];
  const tokens = value.slice(prefix.length).matchAll(/"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|&&|\|\||[(),!&|]|[^\s"'(),!&|]+/g);
  const before: string[] = [];
  let from = start;
  let to = end;
  let quoted = false;
  let withinToken = false;
  for (const t of tokens) {
    const left = prefix.length + t.index;
    const right = left + t[0].length;
    const isWord = !/^[(),!&|]/.test(t[0]);
    if (isWord && left <= start && end <= right) {
      withinToken = true;
      quoted = /^["']/.test(t[0]);
      from = left + Number(quoted);
      const closedQuote = quoted && t[0].length > 1 && t[0].endsWith(t[0][0]!);
      to = right - Number(closedQuote);
      if (start < from || end > to) return [];
      break;
    }
    if (right <= start) before.push(t[0]);
    else break;
  }
  // A selection spanning multiple tokens is an edit in its own right.
  if (end > start && !withinToken) return [];

  const previous = before.at(-1);
  // Commas only occur in function calls. Quoted parentheses and commas are single tokens.
  const open = before.lastIndexOf("(");
  const name = open > 0 ? before[open - 1]!.toLowerCase() : "";
  const inArguments = (previous === "(" || (previous === "," && open > before.lastIndexOf(")"))) && predicates.has(name);
  if (!inArguments && (quoted || (previous && !["!", "&&", "||", "("].includes(previous)))) return [];
  if (!inArguments && previous === "(" && name && !["(", "!", "&&", "||"].includes(name)) return [];

  const values = inArguments ? predicates.get(name)! : [...predicates.keys()];
  if (values === domainModes) {
    const colon = value.slice(from, to).indexOf(":");
    if (colon >= 0) {
      to = from + colon + 1;
      if (end > to) return [];
    }
  }

  const left = value.slice(from, start).toLowerCase();
  const right = value.slice(end, to).toLowerCase();
  // Ordinary empty search and pasted/selected plain text retain native Tab navigation.
  if (!inArguments && !prefix && !before.length && left.length < 2) return [];
  const after = value.slice(to);
  const nextParen = !inArguments && /^\s*\(/.exec(after)?.[0];
  const closeCall = inArguments && !quoted && !after.trim();
  return values.flatMap(text => {
    const lower = text.toLowerCase();
    if (!lower.startsWith(left) || !lower.endsWith(right) || left.length + right.length > text.length) return [];
    const insert = !inArguments && !nextParen ? text + "()" : closeCall ? text + ")" : text;
    const next = value.slice(0, from) + insert + after;
    if (next === value) return [];
    const caret = from + text.length + (inArguments ? 0 : nextParen ? nextParen.length : 1);
    return [{ label: inArguments ? text : text + "()", value: next, caret }];
  });
}
