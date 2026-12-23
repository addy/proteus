#include "js/web_api.hpp"

#include "core/utf8.hpp"
#include "js/js_memory.hpp"

#include <cstring>

namespace proteus {

namespace {

JSValue web_to_utf8(JSContext* ctx, JSValueConst /*this_val*/, int /*argc*/, JSValueConst* argv) {
    size_t size = 0;
    const char* text = JS_ToCStringLen(ctx, &size, argv[0]);
    if (!text) return JS_EXCEPTION;
    JSValue bytes = JS_NewUint8ArrayCopy(ctx, reinterpret_cast<const uint8_t*>(text), size);
    JS_FreeCString(ctx, text);
    return bytes;
}

// (bytes, fail_if_invalid)
JSValue web_from_utf8(JSContext* ctx, JSValueConst /*this_val*/, int /*argc*/, JSValueConst* argv) {
    size_t size = 0;
    const uint8_t* bytes = JS_GetUint8Array(ctx, &size, argv[0]);
    if (!bytes) return JS_EXCEPTION;
    const std::string_view text(reinterpret_cast<const char*>(bytes), size);
    if (JS_ToBool(ctx, argv[1])) {
        for (size_t pos = 0; pos < size;) {
            const std::string_view rest = text.substr(pos);
            if (utf8_next(text, pos) == 0xFFFD && !rest.starts_with("\xEF\xBF\xBD")) {
                return JS_ThrowTypeError(ctx, "The bytes aren't valid UTF-8");
            }
        }
    }
    return JS_NewStringLen(ctx, text.data(), text.size());
}

JSValue web_clone(JSContext* ctx, JSValueConst /*this_val*/, int /*argc*/, JSValueConst* argv) {
    size_t size = 0;
    uint8_t* data = JS_WriteObject(ctx, &size, argv[0], JS_WRITE_OBJ_REFERENCE);
    if (!data) return JS_EXCEPTION;
    JSValue copy = JS_ReadObject(ctx, data, size, JS_READ_OBJ_REFERENCE);
    js_free(ctx, data);
    return copy;
}

constexpr const char* kWebApis = R"JS(((toUtf8, fromUtf8, clone) => {
  // For what clone() refuses because an error or an object with a getter is in it
  const cloneParts = (value, copies = new Map()) => {
    if (Object(value) !== value) return clone(value);
    if (copies.has(value)) return copies.get(value);
    const isError = value instanceof Error;
    let copy, keys = [];
    if (isError) {
      const kinds = [EvalError, RangeError, ReferenceError, SyntaxError, TypeError, URIError];
      copy = new (kinds.find((kind) => kind.name === value.name) ?? Error)(value.message);
      keys = ["stack", "cause"].filter((key) => key in value);
    } else if (value instanceof Map) {
      copy = new Map();
    } else if (value instanceof Set) {
      copy = new Set();
    } else if (Array.isArray(value) || Object.prototype.toString.call(value) === "[object Object]") {
      copy = Array.isArray(value) ? new Array(value.length) : {};
      keys = Object.keys(value);
    } else {
      copy = clone(value);
    }
    copies.set(value, copy);
    if (copy instanceof Map) for (const [key, item] of [...value]) copy.set(cloneParts(key, copies), cloneParts(item, copies));
    if (copy instanceof Set) for (const item of [...value]) copy.add(cloneParts(item, copies));
    for (const key of keys) {
      Object.defineProperty(copy, key, { value: cloneParts(value[key], copies), writable: true, enumerable: !isError, configurable: true });
    }
    return copy;
  };
  globalThis.structuredClone = (value) => {
    try {
      return clone(value);
    } catch {
      try {
        return cloneParts(value);
      } catch (e) {
        throw new DOMException("structuredClone can't copy this value: " + e.message, "DataCloneError");
      }
    }
  };

  globalThis.TextEncoder = class TextEncoder {
    get encoding() { return "utf-8"; }
    encode(text = "") { return toUtf8(String(text).toWellFormed()); }
  };
  globalThis.TextDecoder = class TextDecoder {
    #rest = new Uint8Array(); // the start of a character that goes on in the next part of a stream
    #isGoingOn = false;
    constructor(label = "utf-8", { fatal = false, ignoreBOM = false } = {}) {
      if (!/^\s*utf-?8\s*$/i.test(label)) throw new RangeError("TextDecoder only knows UTF-8, not " + label);
      this.fatal = Boolean(fatal);
      this.ignoreBOM = Boolean(ignoreBOM);
    }
    get encoding() { return "utf-8"; }
    decode(data = new Uint8Array(), { stream = false } = {}) {
      let bytes = ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : new Uint8Array(data);
      if (this.#rest.length > 0) {
        const all = new Uint8Array(this.#rest.length + bytes.length);
        all.set(this.#rest);
        all.set(bytes, this.#rest.length);
        bytes = all;
      }
      let end = bytes.length;
      if (stream && end > 0) {
        const start = bytes.subarray(-3).findLastIndex((byte) => (byte & 0xc0) !== 0x80) + Math.max(0, end - 3);
        const first = bytes[start] ?? 0;
        const size = first < 0xc2 || first > 0xf4 ? 1 : first < 0xe0 ? 2 : first < 0xf0 ? 3 : 4;
        if (start + size > end) end = start;
      }
      const mark = !this.ignoreBOM && !this.#isGoingOn && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
      this.#rest = bytes.slice(end);
      this.#isGoingOn = Boolean(stream) && (this.#isGoingOn || end > 0);
      return fromUtf8(bytes.subarray(mark ? 3 : 0, end), this.fatal);
    }
  };

  // URL and URLSearchParams as https://url.spec.whatwg.org describes them. One thing is simpler: the name of a host is only
  // put in lower case. Letters outside ASCII stay in it, and so does another way to write an IP address.
  const ports = new Map([["http:", "80"], ["https:", "443"], ["ws:", "80"], ["wss:", "443"], ["ftp:", "21"], ["file:", ""]]);
  // What each part of a URL can't contain as it is
  const inUser = /[^!$%&'()*+,\-.0-9A-Z_a-z~]/gu;
  const inPath = /[^!$%&'()*+,\-./0-9:;=@A-Z[\\\]_a-z|~]/gu;
  const inQuery = /[^!$%&'()*+,\-./0-9:;=?@A-Z[\\\]^_`a-z{|}~]/gu;
  const inFragment = /[^!#$%&'()*+,\-./0-9:;=?@A-Z[\\\]^_a-z{|}~]/gu;
  const inForm = /[^*\-.0-9A-Z_a-z]/gu;
  const inOther = /[^ -~]/gu;

  const encode = (text, unsafe) =>
    text.replace(unsafe, (c) => Array.from(toUtf8(c), (b) => "%" + b.toString(16).toUpperCase().padStart(2, "0")).join(""));
  const decode = (text) =>
    text.replace(/(?:%[0-9a-f]{2})+/gi, (run) => fromUtf8(Uint8Array.from(run.slice(1).split("%"), (hex) => parseInt(hex, 16))));

  const readForm = (text) =>
    text.split("&").filter(Boolean).map((part) => {
      const end = (part + "=").indexOf("=");
      return [part.slice(0, end), part.slice(end + 1)].map((s) => decode(s.replaceAll("+", " ")));
    });
  const writeForm = (list) => list.map((pair) => pair.map((s) => encode(s, inForm).replaceAll("%20", "+")).join("=")).join("&");

  const clean = (value) => String(value).replace(/[\t\n\r]/g, "");
  const isDrive = (part) => /^[a-z]:$/i.test(part);

  const setHost = (url, text) => {
    const special = ports.has(url.protocol);
    let host = text;
    if (/^\[[0-9a-f:.]+\]$/i.test(host)) host = host.toLowerCase();
    else {
      if (special) host = decode(host).toLowerCase();
      if (/[\0\t\n\r #/:<>?@[\\\]^|]/.test(host) || (special && /[\0-\x1f%\x7f]/.test(host))) return false;
      if (!special) host = encode(host, inOther);
    }
    if (url.protocol === "file:" && host === "localhost") host = "";
    if (!host && special && url.protocol !== "file:") return false;
    url.hostname = host;
    return true;
  };
  const setPort = (url, text) => {
    if (!/^\d*$/.test(text) || Number(text) > 65535) return false;
    url.port = text && String(Number(text));
    if (url.port === ports.get(url.protocol)) url.port = "";
    return true;
  };
  const setAuthority = (url, text) => {
    const at = text.lastIndexOf("@");
    if (at >= 0) {
      const user = text.slice(0, at), end = (user + ":").indexOf(":");
      url.username = encode(user.slice(0, end), inUser);
      url.password = encode(user.slice(end + 1), inUser);
    }
    if (url.protocol === "file:") return at < 0 && setHost(url, text);
    const [, host, colon, port = ""] = /^(\[.*\]|[^:]*)(:(.*))?$/s.exec(text.slice(at + 1));
    if (!host && (at >= 0 || colon)) return false;
    return setHost(url, host) && setPort(url, port);
  };
  // Adds what follows a slash.
  const addPath = (url, text) => {
    const parts = text.split("/");
    parts.forEach((part, i) => {
      const dots = part.replace(/%2e/gi, ".");
      if (dots === "..") {
        if (!(url.protocol === "file:" && url.path.length === 1 && isDrive(url.path[0]))) url.path.pop();
      } else if (dots !== ".") {
        if (url.protocol === "file:" && !url.path.length && /^[a-z][:|]$/i.test(part)) part = part[0] + ":";
        return url.path.push(encode(part, inPath));
      }
      if (i === parts.length - 1) url.path.push("");
    });
  };

  // Returns null if the text isn't a URL. A path that isn't a list can't be taken apart, as in "mailto:a@b.c".
  const parse = (input, base) => {
    let rest = clean(String(input).replace(/^[\0-\x20]+|[\0-\x20]+$/g, ""));
    const cut = (mark) => {
      const at = rest.indexOf(mark);
      if (at < 0) return null;
      const tail = rest.slice(at + 1);
      rest = rest.slice(0, at);
      return tail;
    };
    const url = { protocol: "", username: "", password: "", hostname: null, port: "", path: [], fragment: cut("#"), query: cut("?") };
    if (url.fragment !== null) url.fragment = encode(url.fragment, inFragment);
    const protocol = /^[a-z][a-z0-9+.-]*:/i.exec(rest)?.[0];
    if (!protocol && !base) return null;
    url.protocol = protocol?.toLowerCase() ?? base.protocol;
    rest = rest.slice(protocol?.length ?? 0);
    const special = ports.has(url.protocol), file = url.protocol === "file:";
    if (url.query !== null) url.query = encode(url.query, inQuery).replaceAll("'", special ? "%27" : "'");
    if (special) rest = rest.replaceAll("\\", "/");

    const relative = base?.protocol === url.protocol && (!protocol || (special && !rest.startsWith("//")));
    if (relative && !Array.isArray(base.path)) {
      if (protocol || rest || url.query !== null || url.fragment === null) return null;
      return { ...base, fragment: url.fragment };
    }
    if (rest.startsWith("//") || (special && !file && !relative)) {
      rest = rest.slice(special && !file ? /^\/*/.exec(rest)[0].length : 2);
      const slash = (rest + "/").indexOf("/");
      if (file && /^[a-z][:|]$/i.test(rest.slice(0, slash))) {
        url.hostname = "";
        rest = "/" + rest;
      } else {
        if (!setAuthority(url, rest.slice(0, slash))) return null;
        rest = rest.slice(slash);
      }
      if (rest || special) addPath(url, rest.slice(1));
      return url;
    }
    if (relative) {
      for (const part of ["username", "password", "hostname", "port"]) url[part] = base[part];
      if (rest.startsWith("/")) {
        if (file && isDrive(base.path[0]) && !/^\/[a-z][:|](\/|$)/i.test(rest)) url.path = [base.path[0]];
        addPath(url, rest.slice(1));
      } else if (rest) {
        if (!(file && /^[a-z][:|](\/|$)/i.test(rest))) url.path = base.path.length === 1 && file && isDrive(base.path[0]) ? [...base.path] : base.path.slice(0, -1);
        addPath(url, rest);
      } else {
        url.path = [...base.path];
        url.query ??= base.query;
      }
      return url;
    }
    if (file) url.hostname = "";
    if (file || rest.startsWith("/")) addPath(url, rest.replace(/^\//, ""));
    else url.path = encode(rest, inOther).replace(/ $/, "%20");
    return url;
  };

  let connect;
  globalThis.URLSearchParams = class URLSearchParams {
    #list = [];
    #changed = () => {};
    static {
      connect = (params, text, changed) => {
        params.#list = readForm(text);
        params.#changed = changed;
      };
    }
    constructor(init = "") {
      if (typeof init !== "object" || init === null) this.#list = readForm(String(init).replace(/^\?/, ""));
      else {
        this.#list = Array.from(init[Symbol.iterator] ? init : Object.entries(init), (pair) => {
          const [name, value, more] = Array.from(pair, String);
          if (value === undefined || more !== undefined) throw new TypeError("URLSearchParams needs a name and a value in each pair");
          return [name, value];
        });
      }
    }
    get size() { return this.#list.length; }
    append(name, value) { this.#list.push([String(name), String(value)]); this.#changed(); }
    delete(name, value) {
      this.#list = this.#list.filter((pair) => pair[0] !== String(name) || (value !== undefined && pair[1] !== String(value)));
      this.#changed();
    }
    get(name) { return this.getAll(name)[0] ?? null; }
    getAll(name) { return this.#list.filter((pair) => pair[0] === String(name)).map((pair) => pair[1]); }
    has(name, value) { return this.getAll(name).some((v) => value === undefined || v === String(value)); }
    set(name, value) {
      const first = this.#list.find((pair) => pair[0] === String(name));
      if (!first) return this.append(name, value);
      first[1] = String(value);
      this.#list = this.#list.filter((pair) => pair === first || pair[0] !== first[0]);
      this.#changed();
    }
    sort() { this.#list.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)); this.#changed(); }
    forEach(fn, self) { for (const [name, value] of this) fn.call(self, value, name, this); }
    *entries() { for (let i = 0; i < this.#list.length; i++) yield [...this.#list[i]]; }
    *keys() { for (const [name] of this) yield name; }
    *values() { for (const [, value] of this) yield value; }
    [Symbol.iterator]() { return this.entries(); }
    toString() { return writeForm(this.#list); }
  };

  globalThis.URL = class URL {
    #url;
    #params = new URLSearchParams();
    constructor(input, base) {
      this.#url = parse(input, base === undefined ? undefined : new URL(base).#url);
      if (!this.#url) throw new TypeError("Invalid URL: " + input);
      this.#readParams();
    }
    static canParse(input, base) { return URL.parse(input, base) !== null; }
    static parse(input, base) {
      try {
        return new URL(input, base);
      } catch {
        return null;
      }
    }
    #readParams() {
      connect(this.#params, this.#url.query ?? "", () => { this.#url.query = String(this.#params) || null; });
    }
    // Whether the URL has a server
    get #remote() { return !!this.#url.hostname && this.#url.protocol !== "file:"; }

    get href() {
      const { protocol, username, password, hostname, path, query, fragment } = this.#url;
      const user = username || password ? username + (password && ":" + password) + "@" : "";
      const host = hostname !== null ? "//" + user + this.host : path.length > 1 && path[0] === "" ? "/." : "";
      return protocol + host + this.pathname + (query !== null ? "?" + query : "") + (fragment !== null ? "#" + fragment : "");
    }
    set href(value) {
      const url = parse(value);
      if (!url) throw new TypeError("Invalid URL: " + value);
      this.#url = url;
      this.#readParams();
    }
    get origin() {
      const { protocol, path } = this.#url;
      if (protocol === "blob:") return /^https?:/.test(path) ? URL.parse(path)?.origin ?? "null" : "null";
      return ports.has(protocol) && protocol !== "file:" ? protocol + "//" + this.host : "null";
    }
    get protocol() { return this.#url.protocol; }
    set protocol(value) {
      const protocol = /^[a-z][a-z0-9+.-]*(?=:|$)/i.exec(clean(value))?.[0].toLowerCase() + ":";
      const url = this.#url;
      if (protocol === "undefined:" || ports.has(protocol) !== ports.has(url.protocol)) return;
      if (protocol === "file:" ? url.username || url.password || url.port : url.protocol === "file:" && !url.hostname) return;
      url.protocol = protocol;
      setPort(url, url.port);
    }
    get username() { return this.#url.username; }
    set username(value) { if (this.#remote) this.#url.username = encode(String(value), inUser); }
    get password() { return this.#url.password; }
    set password(value) { if (this.#remote) this.#url.password = encode(String(value), inUser); }
    get host() { return this.hostname + (this.#url.port && ":" + this.#url.port); }
    set host(value) {
      const [, host, port] = /^(\[[^\]]*\]|[^:/?#\\]*)(?::(\d+))?/.exec(clean(value));
      if (Array.isArray(this.#url.path) && setHost(this.#url, host) && port) setPort(this.#url, port);
    }
    get hostname() { return this.#url.hostname ?? ""; }
    set hostname(value) {
      const text = clean(value), host = /^(\[[^\]]*\]|[^:/?#\\]*)/.exec(text)[0];
      if (Array.isArray(this.#url.path) && text[host.length] !== ":") setHost(this.#url, host);
    }
    get port() { return this.#url.port; }
    set port(value) {
      const digits = /^\d*/.exec(clean(value))[0];
      if (this.#remote && (digits || value === "")) setPort(this.#url, digits);
    }
    get pathname() {
      const { path } = this.#url;
      return Array.isArray(path) ? path.map((part) => "/" + part).join("") : path;
    }
    set pathname(value) {
      if (!Array.isArray(this.#url.path)) return;
      const text = clean(value);
      this.#url.path = [];
      addPath(this.#url, (ports.has(this.#url.protocol) ? text.replaceAll("\\", "/") : text).replace(/^\//, ""));
    }
    get search() { return this.#url.query ? "?" + this.#url.query : ""; }
    set search(value) {
      const text = clean(value);  // "?" is an empty query, and "" is none
      this.#url.query = text ? encode(text.replace(/^\?/, ""), inQuery).replaceAll("'", ports.has(this.#url.protocol) ? "%27" : "'") : null;
      this.#readParams();
    }
    get searchParams() { return this.#params; }
    get hash() { return this.#url.fragment ? "#" + this.#url.fragment : ""; }
    set hash(value) {
      const text = clean(value);
      this.#url.fragment = text ? encode(text.replace(/^#/, ""), inFragment) : null;
    }
    toString() { return this.href; }
    toJSON() { return this.href; }
  };
}))JS";

// Compiling them takes longer than everything else at the start of a script, so that waits until a script uses one.
constexpr const char* kLoadWhenUsed = R"JS(((load) => {
  for (const name of ["structuredClone", "TextEncoder", "TextDecoder", "URL", "URLSearchParams"]) {
    const set = (value) => Object.defineProperty(globalThis, name, { value, writable: true, configurable: true });
    Object.defineProperty(globalThis, name, { get: () => (load(), globalThis[name]), set, configurable: true });
  }
}))JS";

// `code` is a function.
JSValue web_call(JSContext* ctx, const char* code, int argc, JSValue* argv) {
    JSValue fn = JS_Eval(ctx, code, std::strlen(code), "<web_api>", JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(fn)) return fn;
    JSValue result = JS_Call(ctx, fn, JS_UNDEFINED, argc, argv);
    JS_FreeValue(ctx, fn);
    return result;
}

JSValue web_load(JSContext* ctx, JSValueConst /*this_val*/, int /*argc*/, JSValueConst* /*argv*/) {
    const CompilerMemory memory(ctx);
    JSValue helpers[] = {JS_NewCFunction(ctx, web_to_utf8, "__to_utf8", 1), JS_NewCFunction(ctx, web_from_utf8, "__from_utf8", 2),
                         JS_NewCFunction(ctx, web_clone, "__clone", 1)};
    JSValue done = web_call(ctx, kWebApis, 3, helpers);
    for (JSValue helper : helpers) JS_FreeValue(ctx, helper);
    return done;
}

}  // namespace

bool add_web_apis(JSContext* ctx) {
    JSValue load = JS_NewCFunction(ctx, web_load, "load", 0);
    JSValue done = web_call(ctx, kLoadWhenUsed, 1, &load);
    JS_FreeValue(ctx, load);
    JS_FreeValue(ctx, done);
    return !JS_IsException(done);
}

}  // namespace proteus
