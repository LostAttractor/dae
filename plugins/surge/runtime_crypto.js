// Standard Web Crypto API subset backed by Go stdlib crypto/* for QuickJS and Node.js parity.
(function (host, toBase64, decodeBase64, hostBin) {
  "use strict";
  const hostErrRe = /^(QuotaExceededError|TypeMismatchError|NotSupportedError|InvalidAccessError|DataError|OperationError|SyntaxError|TypeError): ([\s\S]*)$/;
  function cryptoError(name, message) {
    const error = new Error(message);
    error.name = name;
    return error;
  }
  function rethrowHostError(error) {
    const text = String(error && error.message != null ? error.message : error);
    const match = hostErrRe.exec(text);
    if (match) {
      if (match[1] === "TypeError") throw new TypeError(match[2]);
      if (match[1] === "SyntaxError") throw new SyntaxError(match[2]);
      throw cryptoError(match[1], match[2]);
    }
    throw error;
  }
  function callHost(...args) {
    try { return host("crypto", ...args); }
    catch (error) { rethrowHostError(error); }
  }
  function callHostBin(bin, ...args) {
    try {
      if (hostBin) return hostBin(bin, "crypto", ...args);
      if (bin !== null) return host("crypto", ...args, toBase64(bin));
      return host("crypto", ...args);
    } catch (error) {
      rethrowHostError(error);
    }
  }
  function toArrayBuffer(out) {
    if (out instanceof Uint8Array) return out.buffer;
    return decodeBase64(out).buffer;
  }
  function bufferSource(value) {
    if (value instanceof Uint8Array) return value;
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    throw new TypeError("Expected an ArrayBuffer or ArrayBufferView");
  }
  function isIntegerTypedArray(value) {
    return value instanceof Int8Array || value instanceof Uint8Array || value instanceof Uint8ClampedArray ||
      value instanceof Int16Array || value instanceof Uint16Array ||
      value instanceof Int32Array || value instanceof Uint32Array ||
      (typeof BigInt64Array === "function" && value instanceof BigInt64Array) ||
      (typeof BigUint64Array === "function" && value instanceof BigUint64Array);
  }
  const canonicalAlgorithms = {
    "sha-1": "SHA-1",
    "sha-256": "SHA-256",
    "sha-384": "SHA-384",
    "sha-512": "SHA-512",
    "hmac": "HMAC",
    "aes-gcm": "AES-GCM",
    "aes-cbc": "AES-CBC"
  };
  const digestAlgorithms = new Set(["SHA-1", "SHA-256", "SHA-384", "SHA-512"]);
  function normalizeAlgorithm(algorithm) {
    let name, params;
    if (typeof algorithm === "string") {
      name = algorithm;
      params = {};
    } else if (algorithm && typeof algorithm === "object" && typeof algorithm.name === "string") {
      name = algorithm.name;
      params = algorithm;
    } else {
      throw new TypeError("Algorithm must be a string or an object with a name property");
    }
    const canonical = canonicalAlgorithms[name.toLowerCase()];
    if (!canonical) throw cryptoError("NotSupportedError", "Unsupported algorithm: " + name);
    return { name: canonical, params };
  }
  const keyToken = {};
  const keyStore = new WeakMap();
  class CryptoKey {
    constructor(token, state) {
      if (token !== keyToken) throw new TypeError("Illegal constructor");
      keyStore.set(this, state);
      Object.defineProperties(this, {
        type: { value: state.type, enumerable: true, writable: false, configurable: false },
        extractable: { value: state.extractable, enumerable: true, writable: false, configurable: false },
        algorithm: { value: state.algorithm, enumerable: true, writable: false, configurable: false },
        usages: { value: state.usages, enumerable: true, writable: false, configurable: false }
      });
    }
  }
  function requireKey(key, expectedAlg, usage) {
    if (!(key instanceof CryptoKey) || !keyStore.has(key)) throw new TypeError("Invalid CryptoKey");
    const state = keyStore.get(key);
    if (state.algorithm.name !== expectedAlg) throw cryptoError("InvalidAccessError", "Key algorithm does not match operation");
    if (!state.usages.includes(usage)) throw cryptoError("InvalidAccessError", "Key does not support " + usage);
    return state;
  }
  function normalizeUsages(rawUsages, allowed) {
    if (!rawUsages || typeof rawUsages[Symbol.iterator] !== "function") throw new TypeError("keyUsages must be an iterable");
    const out = [];
    const seen = new Set();
    for (const usage of rawUsages) {
      const text = String(usage);
      if (!allowed.includes(text)) throw new SyntaxError("Unsupported key usage: " + text);
      if (!seen.has(text)) {
        seen.add(text);
        out.push(text);
      }
    }
    if (out.length === 0) throw new SyntaxError("Usages cannot be empty");
    return Object.freeze(out);
  }
  const subtleToken = {};
  class SubtleCrypto {
    constructor(token) {
      if (token !== subtleToken) throw new TypeError("Illegal constructor");
    }
    async digest(algorithm, data) {
      const alg = normalizeAlgorithm(algorithm);
      if (!digestAlgorithms.has(alg.name)) throw cryptoError("NotSupportedError", "Unsupported digest algorithm: " + alg.name);
      const input = bufferSource(data);
      return toArrayBuffer(callHostBin(input, "digest", alg.name));
    }
    async importKey(format, keyData, algorithm, extractable, keyUsages) {
      if (format !== "raw") throw cryptoError("NotSupportedError", "Only raw key import is supported");
      const raw = bufferSource(keyData);
      const alg = normalizeAlgorithm(algorithm);
      let keyAlg, usages, keyBytes = raw;
      if (alg.name === "HMAC") {
        usages = normalizeUsages(keyUsages, ["sign", "verify"]);
        if (alg.params.hash == null) throw cryptoError("DataError", "HMAC requires a hash algorithm");
        const hash = normalizeAlgorithm(alg.params.hash);
        if (!digestAlgorithms.has(hash.name)) throw cryptoError("NotSupportedError", "Unsupported HMAC hash: " + hash.name);
        if (raw.byteLength === 0) throw cryptoError("DataError", "HMAC key must not be empty");
        let lengthBits = raw.byteLength * 8;
        if (alg.params.length !== undefined) {
          const requested = Number(alg.params.length);
          if (!Number.isInteger(requested) || requested <= 0 || requested > lengthBits || requested <= lengthBits - 8) {
            throw cryptoError("DataError", "Invalid HMAC key length");
          }
          lengthBits = requested;
          const rem = lengthBits & 7;
          if (rem !== 0) {
            // Clear unused trailing low bits per Web Crypto without mutating caller's buffer.
            keyBytes = raw.slice();
            keyBytes[keyBytes.length - 1] &= (0xff << (8 - rem)) & 0xff;
          }
        }
        keyAlg = Object.freeze({ name: "HMAC", hash: Object.freeze({ name: hash.name }), length: lengthBits });
      } else if (alg.name === "AES-GCM" || alg.name === "AES-CBC") {
        usages = normalizeUsages(keyUsages, ["encrypt", "decrypt"]);
        if (raw.byteLength !== 16 && raw.byteLength !== 24 && raw.byteLength !== 32) {
          throw cryptoError("DataError", "AES key must be 128, 192, or 256 bits");
        }
        keyAlg = Object.freeze({ name: alg.name, length: raw.byteLength * 8 });
      } else {
        throw cryptoError("NotSupportedError", "Unsupported importKey algorithm: " + alg.name);
      }
      return new CryptoKey(keyToken, {
        type: "secret",
        extractable: Boolean(extractable),
        algorithm: keyAlg,
        usages,
        rawBase64: toBase64(keyBytes)
      });
    }
    async sign(algorithm, key, data) {
      const alg = normalizeAlgorithm(algorithm);
      if (alg.name !== "HMAC") throw cryptoError("NotSupportedError", "Unsupported sign algorithm: " + alg.name);
      const state = requireKey(key, "HMAC", "sign");
      const input = bufferSource(data);
      return toArrayBuffer(callHostBin(input, "hmac-sign", state.algorithm.hash.name, state.rawBase64));
    }
    async verify(algorithm, key, signature, data) {
      const alg = normalizeAlgorithm(algorithm);
      if (alg.name !== "HMAC") throw cryptoError("NotSupportedError", "Unsupported verify algorithm: " + alg.name);
      const state = requireKey(key, "HMAC", "verify");
      const sig = bufferSource(signature);
      const input = bufferSource(data);
      const spec = state.algorithm.hash.name + ":" + toBase64(sig);
      return Boolean(callHostBin(input, "hmac-verify", spec, state.rawBase64));
    }
    async encrypt(algorithm, key, data) {
      return aesCrypt(true, algorithm, key, data);
    }
    async decrypt(algorithm, key, data) {
      return aesCrypt(false, algorithm, key, data);
    }
  }
  function aesCrypt(encrypt, algorithm, key, data) {
    const alg = normalizeAlgorithm(algorithm);
    const usage = encrypt ? "encrypt" : "decrypt";
    if (alg.name === "AES-GCM") {
      const state = requireKey(key, "AES-GCM", usage);
      if (alg.params.iv == null) throw new TypeError("AES-GCM requires an iv");
      const iv = bufferSource(alg.params.iv);
      if (iv.byteLength === 0) throw cryptoError("OperationError", "AES-GCM iv must not be empty");
      let tagStr = "";
      if (alg.params.tagLength !== undefined) {
        if (alg.params.tagLength === null) throw cryptoError("OperationError", "Invalid AES-GCM tagLength");
        const tagLength = Number(alg.params.tagLength);
        if (!Number.isInteger(tagLength) || tagLength <= 0) throw cryptoError("OperationError", "Invalid AES-GCM tagLength");
        tagStr = String(tagLength);
      }
      const aadB64 = alg.params.additionalData !== undefined ? toBase64(bufferSource(alg.params.additionalData)) : "";
      const spec = toBase64(iv) + ":" + tagStr + ":" + aadB64;
      const input = bufferSource(data);
      return toArrayBuffer(callHostBin(input, encrypt ? "aes-gcm-encrypt" : "aes-gcm-decrypt", spec, state.rawBase64));
    }
    if (alg.name === "AES-CBC") {
      const state = requireKey(key, "AES-CBC", usage);
      if (alg.params.iv == null) throw new TypeError("AES-CBC requires an iv");
      const iv = bufferSource(alg.params.iv);
      if (iv.byteLength !== 16) throw cryptoError("OperationError", "AES-CBC iv must be 16 bytes");
      const input = bufferSource(data);
      return toArrayBuffer(callHostBin(input, encrypt ? "aes-cbc-encrypt" : "aes-cbc-decrypt", toBase64(iv), state.rawBase64));
    }
    throw cryptoError("NotSupportedError", "Unsupported cipher algorithm: " + alg.name);
  }
  const cryptoToken = {};
  class Crypto {
    constructor(token) {
      if (token !== cryptoToken) throw new TypeError("Illegal constructor");
      Object.defineProperty(this, "subtle", {
        value: new SubtleCrypto(subtleToken),
        enumerable: true, writable: false, configurable: false
      });
    }
    getRandomValues(typedArray) {
      if (!ArrayBuffer.isView(typedArray)) throw new TypeError("Expected an integer TypedArray");
      if (!isIntegerTypedArray(typedArray)) throw cryptoError("TypeMismatchError", "getRandomValues requires an integer TypedArray");
      if (typedArray.byteLength > 65536) throw cryptoError("QuotaExceededError", "getRandomValues byte length exceeds 65536");
      if (typedArray.byteLength > 0) {
        const raw = callHostBin(null, "random", String(typedArray.byteLength));
        const bytes = raw instanceof Uint8Array ? raw : decodeBase64(raw);
        new Uint8Array(typedArray.buffer, typedArray.byteOffset, typedArray.byteLength).set(bytes);
      }
      return typedArray;
    }
    randomUUID() {
      return callHost("uuid");
    }
  }
  return { crypto: new Crypto(cryptoToken), Crypto, SubtleCrypto, CryptoKey };
});
