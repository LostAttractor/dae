// Network URL and inert HTML APIs needed by Sparkle/Bilijump. These do not
// create a browser, run page scripts, or load external HTML resources.
(function (host) {
  "use strict";
  const plusRe = /\+/g;
  const leadingQRe = /^\?/;
  const pct20Re = /%20/g;
  const extraEncodeRe = /[!'()~]/g;
  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder("utf-8", {ignoreBOM: true});
  const hex = byte => byte >= 48 && byte <= 57 ? byte - 48 :
    byte >= 65 && byte <= 70 ? byte - 55 : byte >= 97 && byte <= 102 ? byte - 87 : -1;
  const decode = text => {
    if (text.indexOf("+") >= 0) text = text.replace(plusRe, " ");
    if (text.indexOf("%") < 0) return text;
    try { return decodeURIComponent(text); }
    catch (_) {}
    const input = textEncoder.encode(text);
    const bytes = new Uint8Array(input.length);
    let length = 0;
    for (let i = 0; i < input.length; i++) {
      if (input[i] === 37 && i + 2 < input.length) {
        const hi = hex(input[i + 1]), lo = hex(input[i + 2]);
        if (hi >= 0 && lo >= 0) {
          bytes[length++] = (hi << 4) | lo;
          i += 2;
          continue;
        }
      }
      bytes[length++] = input[i];
    }
    return textDecoder.decode(bytes.subarray(0, length));
  };
  const string = value => `${value}`.toWellFormed();
  const encode = value => encodeURIComponent(string(value)).replace(pct20Re, "+")
    .replace(extraEncodeRe, char => "%" + char.charCodeAt(0).toString(16).toUpperCase());
  class URLSearchParams {
    constructor(init = "") {
      this._pairs = [];
      if (init == null) return;
      if (typeof init === "string") {
        if (!init) return;
        for (const part of init.toWellFormed().replace(leadingQRe, "").split("&")) {
          if (!part) continue;
          const index = part.indexOf("=");
          this._pairs.push([decode(index < 0 ? part : part.slice(0, index)), decode(index < 0 ? "" : part.slice(index + 1))]);
        }
      } else if (typeof init[Symbol.iterator] === "function") {
        for (const pair of init) {
          const values = Array.from(pair);
          if (values.length !== 2) throw new TypeError("URLSearchParams entries must contain two values");
          this._pairs.push(values.map(string));
        }
      } else {
        this._pairs = Object.entries(init).map(([key, value]) => [string(key), string(value)]);
      }
    }
    get size() { return this._pairs.length; }
    get(name) { name = string(name); return this._pairs.find(pair => pair[0] === name)?.[1] ?? null; }
    getAll(name) { name = string(name); return this._pairs.filter(pair => pair[0] === name).map(pair => pair[1]); }
    has(name, value) {
      name = string(name); if (value !== undefined) value = string(value);
      return this._pairs.some(pair => pair[0] === name && (value === undefined || pair[1] === value));
    }
    append(name, value) { this._pairs.push([string(name), string(value)]); this._changed?.(); }
    delete(name, value) {
      name = string(name); if (value !== undefined) value = string(value);
      this._pairs = this._pairs.filter(pair => pair[0] !== name || value !== undefined && pair[1] !== value);
      this._changed?.();
    }
    set(name, value) {
      name = string(name); value = string(value);
      const index = this._pairs.findIndex(pair => pair[0] === name);
      this._pairs = this._pairs.filter((pair, i) => pair[0] !== name || i === index);
      if (index < 0) this._pairs.push([name, value]); else this._pairs[index][1] = value;
      this._changed?.();
    }
    sort() { this._pairs.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0); this._changed?.(); }
    toString() { return this._pairs.map(([key, value]) => encode(key) + "=" + encode(value)).join("&"); }
    *entries() { for (let i = 0; i < this._pairs.length; i++) yield [...this._pairs[i]]; }
    *keys() { for (const [key] of this) yield key; }
    *values() { for (const [, value] of this) yield value; }
    [Symbol.iterator]() { return this.entries(); }
    forEach(callback, thisArg) { for (const [key, value] of this) callback.call(thisArg, value, key, this); }
  }
  class URL {
    constructor(value, base) {
      this._parts = JSON.parse(host("url", "parse", String(value), base === undefined ? "" : String(base), ""));
      this._searchParams = null;
    }
    _update(key, value) {
      this._parts = JSON.parse(host("url", "set", this.href, key, String(value)));
    }
    get searchParams() {
      if (this._searchParams === null) {
        const sp = new URLSearchParams(this._parts.search);
        sp._changed = () => this._update("search", sp.toString());
        this._searchParams = sp;
      }
      return this._searchParams;
    }
    get href() { return this._parts.href; }
    set href(value) {
      this._parts = JSON.parse(host("url", "parse", String(value), "", ""));
      if (this._searchParams !== null) this._searchParams._pairs = new URLSearchParams(this._parts.search)._pairs;
    }
    get origin() { return this._parts.origin; }
    get username() { return this._parts.username; }
    get password() { return this._parts.password; }
    get protocol() { return this._parts.protocol; }
    get host() { return this._parts.host; }
    get hostname() { return this._parts.hostname; }
    set hostname(value) { this._update("hostname", value); }
    get port() { return this._parts.port; }
    get pathname() { return this._parts.pathname; }
    set pathname(value) { this._update("pathname", value); }
    get search() { return this._parts.search; }
    set search(value) {
      this._update("search", value);
      if (this._searchParams !== null) this._searchParams._pairs = new URLSearchParams(this._parts.search)._pairs;
    }
    get hash() { return this._parts.hash; }
    set hash(value) { this._update("hash", value); }
    toString() { return this.href; }
    toJSON() { return this.href; }
  }
  const nodeIDs = new WeakMap();
  const nodes = new Map();
  function wrap(id) {
    if (id === "0") return null;
    if (!nodes.has(id)) {
      const node = new HTMLNode();
      nodeIDs.set(node, id); nodes.set(id, node);
    }
    return nodes.get(id);
  }
  class HTMLNode {
    get documentElement() { return wrap(host("dom", "documentElement", nodeIDs.get(this), "")); }
    get head() { return wrap(host("dom", "head", nodeIDs.get(this), "")); }
    get body() { return wrap(host("dom", "body", nodeIDs.get(this), "")); }
    get outerHTML() { return host("dom", "outerHTML", nodeIDs.get(this), ""); }
    set textContent(value) { host("dom", "textContent", nodeIDs.get(this), String(value)); }
    createElement(name) { return wrap(host("dom", "create", String(name), "")); }
    appendChild(node) {
      if (!nodeIDs.has(node)) throw new TypeError("appendChild expects an HTML node");
      host("dom", "appendChild", nodeIDs.get(this), nodeIDs.get(node)); return node;
    }
    querySelectorAll() { throw new TypeError("DOMParser querySelectorAll is not supported by this inert HTML subset"); }
  }
  class DOMParser {
    parseFromString(source, type) {
      if (type !== "text/html") throw new TypeError("DOMParser only supports text/html");
      return wrap(host("dom", "parse", String(source), ""));
    }
  }
  return { URL, URLSearchParams, DOMParser };
});
