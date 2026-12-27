/**
 * @typedef {{ keys?: (string | RegExp)[], patterns?: { name: string, regex: RegExp }[], emails?: boolean, ips?: boolean, cards?: boolean, replacement?: string | ((name: string) => string), maxDepth?: number }} Options
 */

/** Names whose value is always hidden, compared without case, dashes or underscores. */
const KEYS = ["password", "passwd", "pwd", "passphrase", "secret", "clientsecret", "token", "accesstoken", "refreshtoken", "idtoken", "sessiontoken", "authtoken", "csrftoken", "apikey", "xapikey", "privatekey", "secretkey", "accesskey", "authorization", "proxyauthorization", "cookie", "setcookie", "credentials", "cardnumber", "cvv", "cvc", "pin", "ssn", "otp"];
const plain = (/** @type {string} */ k) => k.toLowerCase().replace(/[-_.\s]/g, "");

/** Text that is a secret wherever it appears. */
const PATTERNS = [
  { name: "private key", regex: /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]{0,30}PRIVATE KEY-----|$)/g },
  { name: "jwt", regex: /(?<![\w-])eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*/g },
  { name: "aws key", regex: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { name: "github token", regex: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,})\b/g },
  { name: "npm token", regex: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { name: "ai key", regex: /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}/g },
  { name: "stripe key", regex: /\b(?:[sr]k_(?:live|test)|whsec)_[A-Za-z0-9]{16,}/g },
  { name: "slack token", regex: /\bxox[abeoprs]-[A-Za-z0-9-]{10,}/g },
  { name: "google key", regex: /\bAIza[\w-]{35}/g },
];
// Every repeat below has an end or a fixed start, so that a long line can't keep the program busy.
const EMAIL = /(?<![\w.+-])[\w.+-]+@(?:[\w-]{1,63}\.){1,8}[a-z]{2,24}/gi, IP = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/g, CARD = /(?<![\d.-])(?:\d[ -]?){12,18}\d(?![\d-])/g;
/** @param {string} s The check digit that every card number has. */
const luhn = (s) => { let sum = 0; [...s.replace(/\D/g, "")].reverse().forEach((c, i) => { let n = Number(c); if (i % 2 && (n *= 2) > 9) n -= 9; sum += n; }); return sum % 10 === 0; };

/**
 * Makes a function that returns a clean copy of any value. The original is never changed.
 * @param {Options} [options]
 */
export function createSanitizer({ keys = [], patterns = [], emails = true, ips = false, cards = true, replacement = "[hidden]", maxDepth = 12 } = {}) {
  const names = new Set([...KEYS, ...keys.filter((k) => typeof k === "string").map((k) => plain(/** @type {string} */ (k)))]);
  const tests = /** @type {RegExp[]} */ (keys.filter((k) => k instanceof RegExp)).map((r) => new RegExp(r.source, r.flags.replace(/[gy]/g, "")));
  const all = [...PATTERNS, ...patterns.map((p) => ({ name: p.name, regex: new RegExp(p.regex.source, p.regex.flags.includes("g") ? p.regex.flags : `${p.regex.flags}g`) }))];
  const put = (/** @type {string} */ name) => (typeof replacement === "function" ? replacement(name) : replacement);
  const secretKey = (/** @type {string} */ k) => names.has(plain(k)) || /(password|passwd|secret|token|apikey|privatekey)$/.test(plain(k)) || tests.some((t) => t.test(k));

  /** Hides the value in name=value and "name": "value". After other names it goes on at once, because their value can hold a pair too, as in "Error: token=abc". @param {string} s */
  function pairs(s) {
    const name = /(["']?)([\w.-]{2,64})\1\s*[=:]\s*/g, value = /"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s&,;"'}\])]+/y, line = /[^\r\n"']+/y;
    let out = "", from = 0;
    for (let m = name.exec(s); m; m = name.exec(s)) {
      if (!secretKey(m[2])) continue;
      // these headers have values with spaces, up to the end of the line
      const v = /^(proxyauthorization|authorization|cookie|setcookie)$/.test(plain(m[2])) && !/["']/.test(s[name.lastIndex] ?? "") ? line : value; v.lastIndex = name.lastIndex;
      const found = v.exec(s)?.[0]; if (!found || /^(true|false|null|undefined)$/i.test(found)) continue;
      const quote = /^["']/.test(found) ? found[0] : ""; out += s.slice(from, name.lastIndex) + quote + put(m[2]) + quote; from = name.lastIndex += found.length;
    }
    return out + s.slice(from);
  }
  /** @param {string} s */
  function text(s) {
    for (const p of all) s = s.replace(p.regex, () => put(p.name));
    s = s.replace(/\b(Bearer|Basic)\s+[\w.~+/=-]{8,}/gi, (_, w) => `${w} ${put("authorization")}`).replace(/\b([a-z][a-z0-9+.-]{0,30}:\/\/[^\s:/@]*):[^\s@/]+@/gi, (_, u) => `${u}:${put("password")}@`);
    s = pairs(s);
    if (cards) s = s.replace(CARD, (m) => (luhn(m) ? put("card") : m));
    if (emails) s = s.replace(EMAIL, () => put("email"));
    return ips ? s.replace(IP, () => put("ip")) : s;
  }
  /** @param {any} v @param {number} depth @param {WeakMap<object, any>} seen @returns {any} */
  function walk(v, depth, seen) {
    if (typeof v === "string") return text(v);
    if (v === null || typeof v !== "object") return v;
    if (seen.has(v)) return seen.get(v);
    if (v instanceof Date || v instanceof RegExp) return v;
    if (ArrayBuffer.isView(v) || v instanceof ArrayBuffer) return `[${v.byteLength} bytes]`;
    if (v instanceof URL) return text(v.href);
    if (depth >= maxDepth) return "[too deep]";
    const next = (/** @type {any} */ x) => walk(x, depth + 1, seen);
    if (Array.isArray(v)) {
    /** @type {any[]} */ const o = []; seen.set(v, o); for (const x of v) o.push(next(x)); return o; }
    if (v instanceof Set) { const o = new Set(); seen.set(v, o); for (const x of v) o.add(next(x)); return o; }
    if (v instanceof Map) { const o = new Map(); seen.set(v, o); for (const [k, x] of v) o.set(next(k), typeof k === "string" && secretKey(k) && x != null ? put(k) : next(x)); return o; }
    /** @type {any} */ const o = v instanceof Error ? Object.create(Object.getPrototypeOf(v)) : {};
    seen.set(v, o);
    if (v instanceof Error) for (const k of ["name", "message", "stack", "cause"]) if (k in v) Object.defineProperty(o, k, { value: next(/** @type {any} */ (v)[k]), configurable: true, writable: true, enumerable: false });
    for (const k of Object.keys(v)) { let x; try { x = v[k]; } catch { x = "[unreadable]"; } Object.defineProperty(o, k, { value: secretKey(k) && x != null && x !== "" ? put(k) : next(x), configurable: true, writable: true, enumerable: true }); }
    return o;
  }
  return /** @type {<T>(value: T) => T} */ ((value) => walk(value, 0, new WeakMap()));
}

export const sanitize = createSanitizer();

/** Options for pino: pino({ ...pinoOptions() }). @param {Options} [options] */
export function pinoOptions(options) {
  const clean = createSanitizer(options);
  return { hooks: {
    /** @this {any} @param {any[]} args @param {Function} method */
    logMethod(args, method) { return method.apply(this, args.map(clean)); } } };
}
/** A winston format: format.combine(winstonFormat(), format.json()). @param {Options} [options] */
export function winstonFormat(options) {
  const clean = createSanitizer(options);
  return { transform(/** @type {any} */ info) { const o = clean(info); for (const s of Object.getOwnPropertySymbols(info)) o[s] = typeof info[s] === "string" ? clean(info[s]) : info[s]; o.level = info.level; return o; } };
}
/** Cleans everything that goes through console. Returns a function that undoes it. @param {Options & { target?: Console }} [options] */
export function patchConsole({ target = console, ...options } = {}) {
  const clean = createSanitizer(options), names = /** @type {const} */ (["log", "info", "warn", "error", "debug", "trace"]), old = names.map((n) => target[n]);
  names.forEach((n, i) => { target[n] = (...args) => old[i].apply(target, args.map(clean)); });
  return () => names.forEach((n, i) => { target[n] = old[i]; });
}
