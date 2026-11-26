// SPDX-License-Identifier: AGPL-3.0-only
"use strict";

const fs = require("node:fs");
const {promiseHooks} = require("node:v8");
const vm = require("node:vm");
const maxFrame = Number(process.argv[1]);

const SCRIPT_CACHE_MAX_ENTRIES = 256;
const SCRIPT_CACHE_MAX_BYTES = 16 << 20;

const WIRE_REQ_CONTEXT = 0x00;
const WIRE_REQ_RUN = 0x01;
const WIRE_REQ_REPLY = 0x02;

const WIRE_RESP_DONE = 0x00;
const WIRE_RESP_HOST_BIN = 0x01;
const WIRE_RESP_OK = 0x02;

const REPLY_FLAG_BYTES = 1 << 0;
const REPLY_FLAG_DONE = 1 << 1;
const REPLY_FLAG_STRING = 1 << 2;

const okFrame = Buffer.from([0, 0, 0, 1, WIRE_RESP_OK]);
const lenBuf = Buffer.allocUnsafe(4);

function readExact(size) {
  const data = Buffer.allocUnsafe(size);
  let offset = 0;
  while (offset < size) {
    const n = fs.readSync(0, data, offset, size - offset, null);
    if (!n) process.exit(0);
    offset += n;
  }
  return data;
}
function readLen() {
  let offset = 0;
  while (offset < 4) {
    const n = fs.readSync(0, lenBuf, offset, 4 - offset, null);
    if (!n) process.exit(0);
    offset += n;
  }
  return lenBuf.readUInt32BE(0);
}
function read() {
  const size = readLen();
  if (!size || size > maxFrame) process.exit(1);
  const data = readExact(size);
  const tag = data[0];
  if (tag === WIRE_REQ_CONTEXT) return {op: "context", text: data.toString("utf8", 1)};
  if (tag === WIRE_REQ_RUN) {
    if (size < 25) process.exit(1);
    const scriptID = data.readBigUInt64BE(1);
    const srcLen = data.readUInt32BE(9);
    const inLen = data.readUInt32BE(13);
    const reqLen = data.readUInt32BE(17);
    const respLen = data.readUInt32BE(21);
    let pos = 25;
    if (pos + srcLen + inLen + reqLen + respLen !== size) process.exit(1);
    const text = srcLen > 0 ? data.toString("utf8", pos, pos + srcLen) : "";
    pos += srcLen;
    const input = data.toString("utf8", pos, pos + inLen);
    pos += inLen;
    const reqBody = reqLen > 0 ? data.subarray(pos, pos + reqLen) : null;
    pos += reqLen;
    const respBody = respLen > 0 ? data.subarray(pos, pos + respLen) : null;
    return {op: "run", scriptID, srcLen, text, input, reqBody, respBody};
  }
  if (tag === WIRE_REQ_REPLY) {
    if (size < 2) process.exit(1);
    const flags = data[1];
    const done = (flags & REPLY_FLAG_DONE) !== 0;
    if ((flags & REPLY_FLAG_BYTES) !== 0) {
      return {op: "reply", bytes: data.subarray(2), done};
    }
    if ((flags & REPLY_FLAG_STRING) !== 0) {
      return {op: "reply", value: data.toString("utf8", 2), done};
    }
    return {op: "reply", value: null, done};
  }
  return JSON.parse(data.toString("utf8"));
}
function writeRaw(buf) {
  let offset = 0;
  while (offset < buf.length) offset += fs.writeSync(1, buf, offset, buf.length - offset);
}
function write(message) {
  writeFrame(Buffer.from(JSON.stringify(message)), -1);
}
function writeFrame(data, tag) {
  const hasTag = tag >= 0;
  const headerLen = hasTag ? 5 : 4;
  const size = data.length + (hasTag ? 1 : 0);
  if (size > maxFrame) process.exit(1);
  if (headerLen + data.length <= 65536) {
    const out = Buffer.allocUnsafe(headerLen + data.length);
    out.writeUInt32BE(size, 0);
    if (hasTag) out[4] = tag;
    data.copy(out, headerLen);
    writeRaw(out);
    return;
  }
  const header = Buffer.allocUnsafe(headerLen);
  header.writeUInt32BE(size, 0);
  if (hasTag) header[4] = tag;
  writeRaw(header);
  writeRaw(data);
}
function writeBinHostFrame(argsJSON, binBuf) {
  const argsBuf = Buffer.from(argsJSON);
  const binLen = binBuf ? binBuf.length : 0;
  const size = 1 + 4 + argsBuf.length + binLen;
  if (size > maxFrame) process.exit(1);
  if (4 + size <= 65536) {
    const out = Buffer.allocUnsafe(4 + size);
    out.writeUInt32BE(size, 0);
    out[4] = WIRE_RESP_HOST_BIN;
    out.writeUInt32BE(argsBuf.length, 5);
    argsBuf.copy(out, 9);
    if (binLen > 0) binBuf.copy(out, 9 + argsBuf.length);
    writeRaw(out);
    return;
  }
  const header = Buffer.allocUnsafe(9 + argsBuf.length);
  header.writeUInt32BE(size, 0);
  header[4] = WIRE_RESP_HOST_BIN;
  header.writeUInt32BE(argsBuf.length, 5);
  argsBuf.copy(header, 9);
  writeRaw(header);
  if (binLen > 0) writeRaw(binBuf);
}

// A JSON string can expand to six bytes per UTF-16 unit when quoted. Preserve
// the existing escaped frame limit for results close to the frame ceiling.
const doneEnvelopeSize = JSON.stringify({kind: "host", args: ["done", ""]}).length;
const rawDoneLimit = Math.floor((maxFrame - doneEnvelopeSize) / 6);

const typedArray = Object.getPrototypeOf(Uint8Array.prototype);
const bufferOf = Function.prototype.call.bind(Object.getOwnPropertyDescriptor(typedArray, "buffer").get);
const offsetOf = Function.prototype.call.bind(Object.getOwnPropertyDescriptor(typedArray, "byteOffset").get);
const lengthOf = Function.prototype.call.bind(Object.getOwnPropertyDescriptor(typedArray, "byteLength").get);

let context, bootstrap;
const featureScripts = Object.create(null);
const scriptCache = new Map();
let scriptCacheBytes = 0;

let hostErr = null;
let lastBinReply = null;
let pendingReqBody = null;
let pendingRespBody = null;
let autoReset = false;

function getHostErr() {
  const err = hostErr;
  hostErr = null;
  return err || "Node host bridge failed";
}
Object.setPrototypeOf(getHostErr, null);

function takeBinReply(dst) {
  const src = lastBinReply;
  lastBinReply = null;
  if (src && src.length > 0) {
    Buffer.from(bufferOf(dst), offsetOf(dst), lengthOf(dst)).set(src);
  }
}
Object.setPrototypeOf(takeBinReply, null);

function takeInputBody(which, dst) {
  const src = which === 0 ? pendingReqBody : pendingRespBody;
  if (which === 0) pendingReqBody = null; else pendingRespBody = null;
  if (src && src.length > 0) {
    Buffer.from(bufferOf(dst), offsetOf(dst), lengthOf(dst)).set(src);
  }
}
Object.setPrototypeOf(takeInputBody, null);

function loadFeature(name) {
  if (typeof name === "string" && Object.hasOwn(featureScripts, name)) {
    return featureScripts[name].runInContext(context);
  }
}
Object.setPrototypeOf(loadFeature, null);

// Only primitives cross back into the script realm, including host errors.
// Returns undefined on error (setting hostErr) and primitive null/bool/string on success.
function host(argc, a0, a1, a2, a3, a4) {
  try {
    if (typeof argc !== "number" || argc < 0 || argc > 5) {
      hostErr = "host callback accepts at most 5 string arguments";
      return undefined;
    }
    const raw = [a0, a1, a2, a3, a4];
    const args = new Array(argc);
    for (let i = 0; i < argc; i++) {
      if (typeof raw[i] !== "string") {
        hostErr = "host callback accepts at most 5 string arguments";
        return undefined;
      }
      args[i] = raw[i].toWellFormed();
    }
    if (argc === 2 && args[0] === "done" && args[1].length <= rawDoneLimit) {
      writeFrame(Buffer.from(args[1]), WIRE_RESP_DONE);
    } else {
      write({kind: "host", args});
    }
    const result = read();
    if (result.op !== "reply") process.exit(1);
    if (result.done) autoReset = true;
    if (result.error) {
      hostErr = String(result.error);
      return undefined;
    }
    return result.value === undefined ? null : result.value;
  } catch (_) {
    hostErr = "Node host bridge failed";
    return undefined;
  }
}
Object.setPrototypeOf(host, null);

// Binary host bridge: returns number length (and populates lastBinReply) when Go
// returns raw bytes, primitive null/bool/string otherwise, or undefined on error.
function hostBin(bin, argc, a0, a1, a2, a3, a4) {
  try {
    if (typeof argc !== "number" || argc < 0 || argc > 5) {
      hostErr = "host callback accepts at most 5 string arguments";
      return undefined;
    }
    const raw = [a0, a1, a2, a3, a4];
    const args = new Array(argc);
    for (let i = 0; i < argc; i++) {
      if (typeof raw[i] !== "string") {
        hostErr = "host callback accepts at most 5 string arguments";
        return undefined;
      }
      args[i] = raw[i].toWellFormed();
    }
    let binBuf = null;
    if (bin !== null && bin !== undefined) {
      binBuf = Buffer.from(bufferOf(bin), offsetOf(bin), lengthOf(bin));
    }
    writeBinHostFrame(JSON.stringify(args), binBuf);
    const result = read();
    if (result.op !== "reply") process.exit(1);
    if (result.done) autoReset = true;
    if (result.error) {
      hostErr = String(result.error);
      return undefined;
    }
    if (result.bytes !== undefined) {
      lastBinReply = result.bytes;
      return result.bytes.length;
    }
    return result.value === undefined ? null : result.value;
  } catch (_) {
    hostErr = "Node host bridge failed";
    return undefined;
  }
}
Object.setPrototypeOf(hostBin, null);

function codec(kind, data) {
  try {
    if (kind === "encode") return Buffer.from(bufferOf(data), offsetOf(data), lengthOf(data)).toString("base64");
    if (kind === "decode" && typeof data === "string") return Buffer.from(data, "base64").toString("latin1");
  } catch (_) {}
  return null;
}
Object.setPrototypeOf(codec, null);

const prelude = new vm.Script(`
(function (call, callBin, getErr, takeBin, fillBody, loadFeature, codec, input, reqLen, respLen) {
  "use strict";
  delete globalThis.__daeCall;
  delete globalThis.__daeCallBin;
  delete globalThis.__daeErr;
  delete globalThis.__daeTakeBin;
  delete globalThis.__daeFillBody;
  delete globalThis.__daeLoadFn;
  delete globalThis.__daeCodec;
  delete globalThis.__daeInputText;
  delete globalThis.__daeReqLen;
  delete globalThis.__daeRespLen;
  const parse = JSON.parse;
  globalThis.__daeHost = (...args) => {
    const n = args.length;
    if (n > 5) throw new TypeError("host callback accepts at most 5 string arguments");
    const value = call(n, args[0], args[1], args[2], args[3], args[4]);
    if (value === undefined) throw new TypeError(getErr());
    return value;
  };
  globalThis.__daeHostBin = (bin, ...args) => {
    const n = args.length;
    if (n > 5) throw new TypeError("host callback accepts at most 5 string arguments");
    const value = callBin(bin, n, args[0], args[1], args[2], args[3], args[4]);
    if (value === undefined) throw new TypeError(getErr());
    if (typeof value === "number") {
      const out = new Uint8Array(value);
      takeBin(out);
      return out;
    }
    return value;
  };
  globalThis.__daeLoad = name => loadFeature(name);
  globalThis.__daeInput = parse(input);
  if (reqLen > 0) {
    const buf = new Uint8Array(reqLen);
    fillBody(0, buf);
    globalThis.__daeRequestBody = buf;
  }
  if (respLen > 0) {
    const buf = new Uint8Array(respLen);
    fillBody(1, buf);
    globalThis.__daeResponseBody = buf;
  }
  if (!Uint8Array.prototype.toBase64) Object.defineProperty(Uint8Array.prototype, "toBase64", {
    configurable: true, writable: true,
    value: function () {
      if (!(this instanceof Uint8Array)) throw new TypeError("Expected Uint8Array");
      const value = codec("encode", this);
      if (value === null) throw new TypeError("Invalid bytes");
      return value;
    }
  });
  if (!Uint8Array.fromBase64) Uint8Array.fromBase64 = text => {
    const raw = codec("decode", String(text));
    if (raw === null) throw new TypeError("Invalid base64");
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return bytes;
  };
  Atomics.wait = () => { throw new TypeError("Blocking Atomics.wait is unavailable"); };
})(__daeCall, __daeCallBin, __daeErr, __daeTakeBin, __daeFillBody, __daeLoadFn, __daeCodec, __daeInputText, __daeReqLen, __daeRespLen);
`, {filename: "dae-node-prelude.js"});

const checkpoint = new vm.Script("");
const dispatchScript = new vm.Script(`
(function () {
  const id = globalThis.__daeDispatchID, data = globalThis.__daeDispatchData;
  delete globalThis.__daeDispatchID;
  delete globalThis.__daeDispatchData;
  __daeDispatch(id, data);
})();
`, {filename: "dae-node-dispatch.js"});

function getOrCompileScript(scriptID, source, srcLen) {
  if (scriptID === 0n) {
    return new vm.Script(source, {filename: "surge.js"});
  }
  const existing = scriptCache.get(scriptID);
  if (existing !== undefined) {
    scriptCache.delete(scriptID);
    scriptCache.set(scriptID, existing);
    return existing.script;
  }
  if (srcLen === 0) throw new Error("Unknown cached script ID");
  const compiled = new vm.Script(source, {filename: "surge.js"});
  while (scriptCacheBytes + srcLen > SCRIPT_CACHE_MAX_BYTES || scriptCache.size >= SCRIPT_CACHE_MAX_ENTRIES) {
    const oldestKey = scriptCache.keys().next().value;
    if (oldestKey === undefined) break;
    const oldest = scriptCache.get(oldestKey);
    scriptCache.delete(oldestKey);
    scriptCacheBytes -= oldest.size;
  }
  scriptCache.set(scriptID, {script: compiled, size: srcLen});
  scriptCacheBytes += srcLen;
  return compiled;
}

function initContext(inputText, reqBody, respBody) {
  pendingReqBody = reqBody;
  pendingRespBody = respBody;
  autoReset = false;
  hasPromises = false;
  context = vm.createContext(vm.constants.DONT_CONTEXTIFY, {microtaskMode: "afterEvaluate"});
  context.__daeCall = host;
  context.__daeCallBin = hostBin;
  context.__daeErr = getHostErr;
  context.__daeTakeBin = takeBinReply;
  context.__daeFillBody = takeInputBody;
  context.__daeLoadFn = loadFeature;
  context.__daeCodec = codec;
  context.__daeInputText = inputText;
  context.__daeReqLen = reqBody ? reqBody.length : 0;
  context.__daeRespLen = respBody ? respBody.length : 0;
  try {
    prelude.runInContext(context);
  } finally {
    pendingReqBody = null;
    pendingRespBody = null;
  }
}

// Track whether any Promise was created or scheduled inside the VM context.
// When no promises exist, skip drainContext() and setImmediate() stalls.
let hasPromises = false;
let ranPromiseJob = false;
promiseHooks.onInit(() => { hasPromises = true; });
promiseHooks.onBefore(() => { ranPromiseJob = true; });
async function drainContext() {
  do {
    await new Promise(resolve => setImmediate(resolve));
    ranPromiseJob = false;
    checkpoint.runInContext(context);
  } while (ranPromiseJob);
}

// Like QuickJS, rejected promises do not complete an invocation; it still needs
// $done. Drain Node's rejection bookkeeping between commands so its pending
// rejection map cannot retain retired script contexts indefinitely.
process.on("unhandledRejection", () => {});
async function serve() {
  for (;;) {
    const command = read();
    let needsYield = false;
    try {
      switch (command.op) {
        case "init":
          bootstrap = new vm.Script(command.text, {filename: "dae-surge-bootstrap.js"});
          if (command.features) {
            for (const [name, src] of Object.entries(command.features)) {
              featureScripts[name] = new vm.Script(src, {filename: "dae-surge-" + name + ".js"});
            }
          }
          break;
        case "context":
          initContext(command.text, null, null);
          break;
        case "bootstrap":
          bootstrap.runInContext(context);
          break;
        case "eval":
          new vm.Script(command.text, {filename: "surge.js"}).runInContext(context);
          break;
        case "run": {
          const compiled = getOrCompileScript(command.scriptID, command.text, command.srcLen);
          initContext(command.input, command.reqBody, command.respBody);
          bootstrap.runInContext(context);
          compiled.runInContext(context);
          break;
        }
        case "dispatch":
          context.__daeDispatchID = command.id;
          context.__daeDispatchData = command.text;
          dispatchScript.runInContext(context);
          break;
        case "reset":
          context = undefined;
          autoReset = false;
          break;
        default:
          throw new Error("Invalid Node worker command");
      }
      if ((command.op === "eval" || command.op === "run" || command.op === "dispatch") && hasPromises) {
        await drainContext();
        needsYield = true;
      }
      if (autoReset) {
        context = undefined;
        autoReset = false;
      }
      writeRaw(okFrame);
    } catch (error) {
      lastBinReply = null;
      pendingReqBody = null;
      pendingRespBody = null;
      write({kind: "error", error: String(error)});
      if (hasPromises) needsYield = true;
    }
    if (needsYield) await new Promise(resolve => setImmediate(resolve));
  }
}
serve().catch(() => process.exit(1));
