// Host capabilities are captured and removed from the global namespace.
(function (host, hostBin, input, loadChunk, reqBodyBin, respBodyBin) {
  "use strict";
  delete globalThis.__daeHost;
  delete globalThis.__daeHostBin;
  delete globalThis.__daeInput;
  delete globalThis.__daeLoad;
  delete globalThis.__daeRequestBody;
  delete globalThis.__daeResponseBody;

  // Capture the backend's base64 intrinsics before running user scripts. Native
  // encoding avoids building one temporary JS string for every three bytes.
  const toBase64 = Function.prototype.call.bind(Uint8Array.prototype.toBase64);
  const decodeBase64 = Uint8Array.fromBase64;
  const jsonStringify = JSON.stringify;
  const jsonParse = JSON.parse;
  const hasOwn = Object.prototype.hasOwnProperty;

  const b64SpaceRe = /[\t\n\f\r ]/g;
  const b64PadRe = /={1,2}$/;
  const b64InvalidRe = /[^A-Za-z0-9+/]/;
  const badStoreKeyRe = /[\\/\0]/;

  function fromBase64(text) {
    text = String(text).replace(b64SpaceRe, "");
    if (text.length % 4 === 0) text = text.replace(b64PadRe, "");
    if (text.length % 4 === 1 || b64InvalidRe.test(text)) throw new TypeError("Invalid base64");
    return decodeBase64(text);
  }
  function bytes(value) {
    if (value instanceof Uint8Array) return value;
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    throw new TypeError("Expected an ArrayBuffer or typed array");
  }
  globalThis.atob = text => {
    const data = fromBase64(text), len = data.length;
    if (len <= 8192) return String.fromCharCode.apply(null, data);
    const chunks = [];
    for (let i = 0; i < len; i += 8192) chunks.push(String.fromCharCode.apply(null, data.subarray(i, i + 8192)));
    return chunks.join("");
  };
  globalThis.btoa = text => {
    text = String(text);
    const len = text.length;
    const data = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const n = text.charCodeAt(i);
      if (n > 255) throw new TypeError("btoa only accepts Latin-1 data");
      data[i] = n;
    }
    return toBase64(data);
  };

  function encodeUTF8Into(str, dest) {
    const len = str.length, destLen = dest.length;
    let read = 0, written = 0;
    while (read < len && written < destLen) {
      let c = str.charCodeAt(read);
      if (c < 0x80) {
        dest[written++] = c;
        read++;
      } else if (c < 0x800) {
        if (written + 2 > destLen) break;
        dest[written++] = 0xc0 | (c >> 6);
        dest[written++] = 0x80 | (c & 0x3f);
        read++;
      } else if (c >= 0xd800 && c <= 0xdbff) {
        if (read + 1 < len) {
          const low = str.charCodeAt(read + 1);
          if (low >= 0xdc00 && low <= 0xdfff) {
            if (written + 4 > destLen) break;
            const cp = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00);
            dest[written++] = 0xf0 | (cp >> 18);
            dest[written++] = 0x80 | ((cp >> 12) & 0x3f);
            dest[written++] = 0x80 | ((cp >> 6) & 0x3f);
            dest[written++] = 0x80 | (cp & 0x3f);
            read += 2;
            continue;
          }
        }
        if (written + 3 > destLen) break;
        dest[written++] = 0xef;
        dest[written++] = 0xbf;
        dest[written++] = 0xbd;
        read++;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        if (written + 3 > destLen) break;
        dest[written++] = 0xef;
        dest[written++] = 0xbf;
        dest[written++] = 0xbd;
        read++;
      } else {
        if (written + 3 > destLen) break;
        dest[written++] = 0xe0 | (c >> 12);
        dest[written++] = 0x80 | ((c >> 6) & 0x3f);
        dest[written++] = 0x80 | (c & 0x3f);
        read++;
      }
    }
    return { read, written };
  }

  function encodeUTF8(str) {
    const len = str.length;
    if (len === 0) return new Uint8Array(0);
    const out = new Uint8Array(len);
    let i = 0;
    for (; i < len; i++) {
      const c = str.charCodeAt(i);
      if (c >= 0x80) break;
      out[i] = c;
    }
    if (i === len) return out;
    const wide = new Uint8Array(i + (len - i) * 3);
    if (i > 0) wide.set(out.subarray(0, i));
    let written = i;
    while (i < len) {
      const c = str.charCodeAt(i);
      if (c < 0x80) {
        wide[written++] = c;
        i++;
      } else if (c < 0x800) {
        wide[written++] = 0xc0 | (c >> 6);
        wide[written++] = 0x80 | (c & 0x3f);
        i++;
      } else if (c >= 0xd800 && c <= 0xdbff) {
        if (i + 1 < len) {
          const low = str.charCodeAt(i + 1);
          if (low >= 0xdc00 && low <= 0xdfff) {
            const cp = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00);
            wide[written++] = 0xf0 | (cp >> 18);
            wide[written++] = 0x80 | ((cp >> 12) & 0x3f);
            wide[written++] = 0x80 | ((cp >> 6) & 0x3f);
            wide[written++] = 0x80 | (cp & 0x3f);
            i += 2;
            continue;
          }
        }
        wide[written++] = 0xef;
        wide[written++] = 0xbf;
        wide[written++] = 0xbd;
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        wide[written++] = 0xef;
        wide[written++] = 0xbf;
        wide[written++] = 0xbd;
        i++;
      } else {
        wide[written++] = 0xe0 | (c >> 12);
        wide[written++] = 0x80 | ((c >> 6) & 0x3f);
        wide[written++] = 0x80 | (c & 0x3f);
        i++;
      }
    }
    return written === wide.length ? wide : wide.slice(0, written);
  }

  globalThis.TextEncoder = class TextEncoder {
    get encoding() { return "utf-8"; }
    encode(text = "") { return encodeUTF8(String(text)); }
    encodeInto(text, dest) {
      if (!(dest instanceof Uint8Array)) throw new TypeError("Expected Uint8Array");
      return encodeUTF8Into(String(text), dest);
    }
  };
  globalThis.TextDecoder = class TextDecoder {
    constructor(label = "utf-8", options = {}) {
      if (!["utf-8", "utf8", "unicode-1-1-utf-8"].includes(String(label).trim().toLowerCase()))
        throw new RangeError("Only UTF-8 decoding is supported");
      this.encoding = "utf-8"; this.fatal = !!options.fatal; this.ignoreBOM = !!options.ignoreBOM;
    }
    decode(data = new Uint8Array(), options = {}) {
      if (options.stream) throw new TypeError("Streaming TextDecoder is not supported");
      const raw = bytes(data);
      if (raw.byteLength === 0) return "";
      if (hostBin) return hostBin(raw, "decode", this.fatal ? "fatal" : "", this.ignoreBOM ? "keep-bom" : "");
      return host("decode", toBase64(raw), this.fatal ? "fatal" : "", this.ignoreBOM ? "keep-bom" : "");
    }
  };

  function headerObject(value) {
    const target = value ?? {};
    let index = null;
    const ensureIndex = () => {
      if (index === null) {
        index = new Map();
        for (const k of Object.keys(target)) index.set(k.toLowerCase(), k);
      }
      return index;
    };
    const keyFor = (object, key) => {
      if (typeof key !== "string") return key;
      if (hasOwn.call(object, key)) return key;
      return ensureIndex().get(key.toLowerCase()) ?? key;
    };
    return new Proxy(target, {
      get: (object, key) => Reflect.get(object, keyFor(object, key)),
      has: (object, key) => Reflect.has(object, keyFor(object, key)),
      set: (object, key, data) => {
        const actual = keyFor(object, key);
        const ok = Reflect.set(object, actual, data);
        if (ok && index !== null && typeof actual === "string") index.set(actual.toLowerCase(), actual);
        return ok;
      },
      deleteProperty: (object, key) => {
        const actual = keyFor(object, key);
        const ok = Reflect.deleteProperty(object, actual);
        if (ok && index !== null && typeof actual === "string") index.delete(actual.toLowerCase());
        return ok;
      },
      defineProperty: (object, key, descriptor) => {
        const ok = Reflect.defineProperty(object, key, descriptor);
        if (ok) index = null;
        return ok;
      },
      getOwnPropertyDescriptor: (object, key) => Reflect.getOwnPropertyDescriptor(object, keyFor(object, key))
    });
  }

  // Keep trailers and legacy h2_trailers synchronized on a shared slot so
  // legacy reassignments ($response.h2_trailers = ...) propagate to trailers.
  function attachTrailers(target, fullHeaders) {
    if (target.trailers == null) return;
    let slot = fullHeaders ? target.trailers : headerObject(target.trailers);
    Object.defineProperties(target, {
      trailers: { enumerable: true, configurable: true, get() { return slot; }, set(v) { slot = v; } },
      h2_trailers: { enumerable: true, configurable: true, get() { return slot; }, set(v) { slot = v; } }
    });
  }

  function message(value, binaryBody) {
    if (!value) return undefined;
    value.headers = input.fullHeaders ? value.headers : headerObject(value.headers);
    attachTrailers(value, input.fullHeaders);
    if (binaryBody !== undefined) {
      value.body = binaryBody;
    } else if (hasOwn.call(value, "bodyBase64")) {
      // Go's JSON encoder already produces padded, standard base64.
      value.body = input.binary ? decodeBase64(value.bodyBase64) : host("decode", value.bodyBase64, "", "");
      delete value.bodyBase64;
    }
    return value;
  }
  if (input.request) globalThis.$request = message(input.request, reqBodyBin);
  if (input.response) globalThis.$response = message(input.response, respBodyBin);
  if (input.argumentSet) globalThis.$argument = input.argument;
  if (input.type === "dns") globalThis.$domain = input.domain;
  if (input.type === "cron") globalThis.$cronexp = input.cronexp;
  if (input.trigger) globalThis.$trigger = input.trigger;
  globalThis.$script = { name: input.name, type: input.type, startTime: input.startTime, sessionID: input.sessionID, binaryBodyMode: input.binary };
  globalThis.$environment = input.environment;

  function storeKey(key) {
    if (key === undefined) return "";
    if (typeof key !== "string" || !key || badStoreKeyRe.test(key)) throw new TypeError("Store key must be a plain name");
    return key;
  }
  globalThis.$persistentStore = {
    read: key => host("read", storeKey(key)),
    write: (value, key) => {
      const k = storeKey(key);
      if (value === null) return host("write", k, "", "delete");
      let encoded;
      if (typeof value === "string") {
        encoded = value;
      } else {
        try { encoded = jsonStringify(value); }
        catch (_) { return false; }
        if (typeof encoded !== "string") return false;
      }
      return host("write", k, encoded, "");
    }
  };

  function formatError(value) {
    try {
      const name = value.name != null ? String(value.name) : "Error";
      const msg = value.message != null ? String(value.message) : "";
      const head = msg ? name + ": " + msg : name;
      if (typeof value.stack === "string" && value.stack) {
        return value.stack.startsWith(head) ? value.stack : head + "\n" + value.stack;
      }
      return head;
    } catch (_) {
      return "[Error]";
    }
  }
  function safeStringify(value) {
    const ancestors = [];
    function serialize(v) {
      if (v === null) return null;
      const t = typeof v;
      if (t === "boolean" || t === "string") return v;
      if (t === "number") return Number.isFinite(v) ? v : null;
      if (t === "bigint") return v.toString() + "n";
      if (t === "symbol") return v.toString();
      if (t === "function") return v.name ? "[Function: " + v.name + "]" : "[Function]";
      if (t === "undefined") return undefined;
      if (v instanceof Error) return formatError(v);
      if (ancestors.includes(v)) return "[Circular]";
      ancestors.push(v);
      try {
        if (typeof v.toJSON === "function") {
          const converted = v.toJSON();
          if (converted !== v) return serialize(converted);
        }
        if (Array.isArray(v)) {
          return v.map(item => {
            const out = serialize(item);
            return out === undefined ? null : out;
          });
        }
        const out = Object.create(null);
        for (const key of Object.keys(v)) {
          let prop;
          try { prop = v[key]; }
          catch (e) { prop = "[Thrown: " + formatError(e) + "]"; }
          const encoded = serialize(prop);
          if (encoded !== undefined) out[key] = encoded;
        }
        return out;
      } finally {
        ancestors.pop();
      }
    }
    try {
      const out = jsonStringify(serialize(value));
      if (typeof out === "string") return out;
    } catch (_) {}
    try { return String(value); }
    catch (_) { return Object.prototype.toString.call(value); }
  }
  function formatLogValue(v) {
    if (typeof v === "string") return v;
    if (v === undefined) return "undefined";
    if (v === null) return "null";
    if (typeof v === "boolean" || typeof v === "number") return String(v);
    if (typeof v === "bigint") return v.toString() + "n";
    if (typeof v === "symbol") return v.toString();
    if (typeof v === "function") return v.name ? "[Function: " + v.name + "]" : "[Function]";
    if (v instanceof Error) return formatError(v);
    return safeStringify(v);
  }
  function log(level, ...args) {
    host("log", level, args.map(formatLogValue).join(" "));
  }
  globalThis.console = {
    log: (...args) => log("info", ...args),
    info: (...args) => log("info", ...args),
    warn: (...args) => log("warn", ...args),
    error: (...args) => log("error", ...args),
    debug: (...args) => log("debug", ...args)
  };
  globalThis.$notification = { post: (title, subtitle, body) => {
    const values = [title, subtitle, body].map(v => v === undefined ? "" : formatLogValue(v));
    host("notify", ...values);
  } };
  globalThis.$utils = {
    ungzip: data => {
      const raw = bytes(data);
      if (hostBin) return hostBin(raw, "ungzip");
      const result = host("ungzip", toBase64(raw));
      return result === null ? null : decodeBase64(result);
    },
    geoip: ip => typeof ip === "string" ? host("geoip", ip) : null,
    ipasn: ip => {
      if (typeof ip !== "string") return null;
      const result = host("ipasn", ip);
      return result === null ? null : Number(result);
    },
    ipaso: ip => typeof ip === "string" ? host("ipaso", ip) : null
  };

  function headers(value) {
    if (value == null) return undefined;
    const out = Object.create(null);
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i++) {
        const item = value[i];
        if (!item || typeof item.field !== "string" || typeof item.value !== "string")
          throw new TypeError("Header array requires {field, value} strings");
        const k = item.field.toLowerCase();
        (out[k] ??= []).push(item.value);
      }
      return out;
    }
    for (const [key, val] of Object.entries(value)) {
      const k = key.toLowerCase();
      const s = Array.isArray(val) ? val.join(k === "cookie" ? "; " : ", ") : String(val);
      (out[k] ??= []).push(s);
    }
    return out;
  }
  function normalize(value, binState, targetName) {
    if (value == null) return {};
    if (typeof value !== "object") throw new TypeError("$done expects an object");
    const out = {};
    if (value.url != null) out.url = String(value.url);
    if (value.headers != null) out.headers = headers(value.headers);
    if (value.trailers != null) out.trailers = headers(value.trailers);
    else if (value.h2_trailers != null) out.trailers = headers(value.h2_trailers);
    if (value.status != null) out.status = value.status;
    if (value.abort != null) out.abort = !!value.abort;
    if (hasOwn.call(value, "body") && value.body != null) {
      if (typeof value.body === "string") {
        out.body = value.body;
      } else {
        const raw = bytes(value.body);
        if (binState && binState.body === null) {
          binState.body = raw;
          binState.target = targetName;
        } else {
          out.bodyBase64 = toBase64(raw);
        }
      }
    }
    if (value.response != null) {
      const nestedState = binState && binState.body === null && typeof value.response.toJSON !== "function" ? binState : null;
      out.response = normalize(value.response, nestedState, "response");
    }
    return out;
  }
  function encodeGenericDone(value) {
    if (value === undefined) return {};
    if (typeof value === "string") return { output: value };
    try {
      const encoded = jsonStringify(value);
      return typeof encoded === "string" ? { output: encoded } : {};
    } catch (_) {
      return {};
    }
  }
  let completed = false;
  globalThis.$done = value => {
    if (completed) return;
    const stringify = JSON.stringify;
    if (input.type === "cron") {
      host("done", "{}");
    } else if (input.type === "generic") {
      host("done", stringify(encodeGenericDone(value)));
    } else if (input.type === "dns") {
      host("done", stringify(value ?? {}));
    } else if (
      hostBin &&
      stringify === jsonStringify &&
      Object.prototype.toJSON === undefined &&
      value != null &&
      typeof value === "object" &&
      typeof value.toJSON !== "function"
    ) {
      const binState = { body: null, target: "" };
      const normalized = normalize(value, binState, "body");
      if (binState.body !== null) {
        hostBin(binState.body, "done", jsonStringify(normalized), binState.target);
      } else {
        host("done", jsonStringify(normalized));
      }
    } else {
      host("done", stringify(normalize(value, null, "")));
    }
    completed = true;
    intervalIDs.clear();
  };

  let sequence = 0;
  const callbacks = new Map();
  const intervalIDs = new Set();
  function registerCallback(callback, operation, payload, mode) {
    const id = ++sequence;
    callbacks.set(id, callback);
    try {
      if (mode !== undefined) host(operation, String(id), payload, mode);
      else host(operation, String(id), payload);
    } catch (error) {
      callbacks.delete(id);
      throw error;
    }
    return id;
  }
  globalThis.__daeDispatch = (id, json) => {
    const callback = callbacks.get(id);
    if (!callback || completed) return;
    if (!intervalIDs.has(id)) callbacks.delete(id);
    callback(json === "null" ? null : jsonParse(json));
  };
  function clearTimer(id) {
    intervalIDs.delete(id);
    callbacks.delete(id);
    host("clear-timer", String(id));
  }
  globalThis.setTimeout = (fn, ms = 0, ...args) => {
    if (typeof fn !== "function") throw new TypeError("setTimeout expects a function");
    return registerCallback(() => fn(...args), "timer", String(Math.max(0, Math.floor(Number(ms) || 0))));
  };
  globalThis.clearTimeout = clearTimer;
  globalThis.setInterval = (fn, ms = 0, ...args) => {
    if (typeof fn !== "function") throw new TypeError("setInterval expects a function");
    const delay = String(Math.max(0, Math.floor(Number(ms) || 0)));
    const id = registerCallback(() => {
      if (completed || !intervalIDs.has(id)) return;
      fn(...args);
    }, "timer", delay, "interval");
    intervalIDs.add(id);
    return id;
  };
  globalThis.clearInterval = clearTimer;

  function httpRequest(method, options, callback, fetch = false) {
    if (typeof callback !== "function") throw new TypeError("$httpClient expects a callback");
    options = typeof options === "string" ? { url: options } : options;
    let request = options;
    if (options.body !== null && typeof options.body === "object" &&
        !(options.body instanceof ArrayBuffer) && !ArrayBuffer.isView(options.body)) {
      const fields = headers(options.headers) ?? {};
      for (const key of Object.keys(fields)) if (key.toLowerCase() === "content-type") delete fields[key];
      fields["Content-Type"] = ["application/json"];
      request = {...options, headers: fields, body: JSON.stringify(options.body)};
    }
    const payload = normalize(request, null, "");
    payload.method = method; payload.timeout = options.timeout; payload.fetch = fetch;
    if (options.policy !== undefined && typeof options.policy !== "string") throw new TypeError("policy must be a string");
    if (options["policy-descriptor"] !== undefined) throw new TypeError("policy-descriptor is not supported");
    if (options.insecure !== undefined && typeof options.insecure !== "boolean") throw new TypeError("insecure must be a boolean");
    if (options.insecure && !input.allowInsecure) throw new TypeError("insecure is not supported unless allow_insecure is enabled");
    payload.policy = options.policy;
    payload.insecure = !!options.insecure;
    payload["binary-mode"] = !!options["binary-mode"];
    for (const key of ["auto-redirect", "auto-cookie", "full-header-mode"]) {
      if (options[key] !== undefined && typeof options[key] !== "boolean") throw new TypeError(key + " must be a boolean");
      payload[key] = options[key];
    }
    const id = registerCallback(event => {
      let body = null;
      if (event.body !== undefined) {
        body = event.body;
      } else if (event.bodyBase64 != null) {
        body = options["binary-mode"] ? decodeBase64(event.bodyBase64) : host("decode", event.bodyBase64, "", "");
      }
      if (event.response) {
        if (!options["full-header-mode"]) {
          event.response.headers = headerObject(event.response.headers);
        }
        attachTrailers(event.response, options["full-header-mode"]);
      }
      callback(event.error || null, event.response || null, body);
    }, "http", JSON.stringify(payload));
    return () => host("cancel-http", String(id));
  }
  globalThis.$httpClient = {};
  for (const method of ["get", "post", "put", "delete", "head", "options", "patch"]) {
    $httpClient[method] = (options, callback) => { httpRequest(method.toUpperCase(), options, callback); };
  }

  // Lazily load optional Web/Fetch/Crypto feature chunks on first global access
  // so ordinary rewrite scripts pay zero initialization cost for unused APIs.
  const featureTarget = globalThis;
  const defineProperty = Object.defineProperty;
  const getOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
  function defineLazy(names, install, readonlyName) {
    const getters = Object.create(null);
    let feature;
    const defineValue = (name, value) => defineProperty(featureTarget, name, {
      __proto__: null, value, writable: name !== readonlyName, enumerable: true, configurable: true
    });
    for (const name of names) {
      const get = () => {
        feature ??= install();
        for (let i = 0; i < names.length; i++) {
          const key = names[i];
          if (getOwnPropertyDescriptor(featureTarget, key)?.get === getters[key]) {
            defineValue(key, feature[key]);
          }
        }
        return feature[name];
      };
      getters[name] = get;
      defineProperty(featureTarget, name, {
        __proto__: null, get, enumerable: true, configurable: true,
        set: name === readonlyName ? undefined : value => defineValue(name, value)
      });
    }
  }
  // Feature loaders return installers privately; scripts see only the installed exports.
  defineLazy(["URL", "URLSearchParams", "DOMParser"], () => loadChunk("web")(host));
  defineLazy(["fetch", "Headers", "Request", "Response", "AbortController", "AbortSignal"],
    () => loadChunk("fetch")((method, options, callback) => httpRequest(method, options, callback, true)));
  defineLazy(["crypto", "Crypto", "SubtleCrypto", "CryptoKey"],
    () => loadChunk("crypto")(host, toBase64, decodeBase64, hostBin), "crypto");
})(globalThis.__daeHost, globalThis.__daeHostBin, globalThis.__daeInput, globalThis.__daeLoad, globalThis.__daeRequestBody, globalThis.__daeResponseBody);
