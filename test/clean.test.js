import assert from "node:assert/strict"; import { spawnSync } from "node:child_process"; import { test } from "node:test";
import { createSanitizer, patchConsole, pinoOptions, sanitize, winstonFormat } from "../src/index.js";
const H = "[hidden]", jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcDEF123";
test("fields", () => {
  const input = { user: "ana", password: "p", nested: [{ access_token: "t", "X-Api-Key": "k", userPassword: "x" }], tokens: 12, empty: { secret: null }, max_tokens: 5 }, copy = structuredClone(input);
  assert.deepEqual(sanitize(input), { user: "ana", password: H, nested: [{ access_token: H, "X-Api-Key": H, userPassword: H }], tokens: 12, empty: { secret: null }, max_tokens: 5 }); assert.deepEqual(input, copy);
  assert.deepEqual(createSanitizer({ keys: ["iban", /^x-internal/g] })({ IBAN: 1, "x-internal-a": 2, "x-internal-b": 3 }), { IBAN: H, "x-internal-a": H, "x-internal-b": H });
});
test("text", () => {
  for (const [a, b] of [[`Auth: Bearer ${jwt}`, null], [`key AKIA${"A".repeat(16)} used`, `key ${H} used`], ["postgres://app:s3cr3t@db/x", `postgres://app:${H}@db/x`], ["GET /a?token=abc&page=2", `GET /a?token=${H}&page=2`], ['{"password": "a b\\"c", "n": 1}', `{"password": "${H}", "n": 1}`], ["card 4242 4242 4242 4242 ok", `card ${H} ok`], ["order 1234567890123456", "order 1234567890123456"], ["mail ana.b@x.co.uk!", `mail ${H}!`], ["took 1735235252000 ms at 10.0.0.1", "took 1735235252000 ms at 10.0.0.1"], ["password: hunter2, user: ana", `password: ${H}, user: ana`], ["Error: token=abc123", `Error: token=${H}`], ["a: b: c=d password=x y=z", `a: b: c=d password=${H} y=z`], ["url: /a?x=1&api_key=k%20&y=2", `url: /a?x=1&api_key=${H}&y=2`], ["Authorization: Custom a b=c", `Authorization: ${H}`], ["{ msg: 'password=\"p q\"', n: 1 }", `{ msg: 'password="${H}"', n: 1 }`], ["secret=true token: null", "secret=true token: null"], ["Cookie: a=1; b=2\nHost: x", `Cookie: ${H}\nHost: x`], ["sk-ant-" + "a".repeat(30), H]]) if (b) assert.equal(sanitize(a), b); else assert.doesNotMatch(sanitize(a), /eyJ/);
  assert.equal(createSanitizer({ ips: true })("from 10.0.0.1:80 v1.2.3.4.5"), `from ${H}:80 v1.2.3.4.5`); assert.equal(createSanitizer({ replacement: (n) => `<${n}>` })("a@b.co"), "<email>");
  assert.equal(sanitize("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY----- x"), `${H} x`);
});
test("errors, cycles and other types", () => {
  const e = new TypeError("bad token=abc"); /** @type {any} */ (e).config = { headers: { Authorization: "x" } }; const c = /** @type {any} */ (sanitize(e)); assert.ok(c instanceof TypeError); assert.equal(c.message, `bad token=${H}`); assert.doesNotMatch(c.stack, /abc/); assert.equal(c.config.headers.Authorization, H);
  const o = /** @type {any} */ ({ a: 1 }); o.me = o; assert.equal(sanitize(o).me.a, 1); const d = new Date(); assert.equal(sanitize(d), d); assert.equal(sanitize(Buffer.from("abc")), "[3 bytes]"); assert.deepEqual(sanitize(new Map([["password", "x"]])), new Map([["password", H]]));
  assert.equal(/** @type {any} */ (sanitize(JSON.parse('{"__proto__":{"admin":1}}'))).admin, undefined);
});
test("loggers", () => {
  const got = []; pinoOptions().hooks.logMethod.call(null, [{ token: "x" }, "a@b.co"], (...a) => got.push(a)); assert.deepEqual(got[0], [{ token: H }, H]);
  const M = Symbol.for("message"), i = /** @type {any} */ (winstonFormat().transform({ level: "info", message: "a@b.co", [M]: "a@b.co" })); assert.deepEqual([i.level, i.message, i[M]], ["info", H, H]);
  const out = [], target = /** @type {any} */ ({ log: (...a) => out.push(a), info() {}, warn() {}, error() {}, debug() {}, trace() {} }), undo = patchConsole({ target }); target.log("pwd=x"); undo(); target.log("pwd=x"); assert.deepEqual(out, [[`pwd=${H}`], ["pwd=x"]]);
});
test("command line", () => { const r = spawnSync("node", [new URL("../src/cli.js", import.meta.url).pathname], { encoding: "utf8", input: 'start\n{"token":"x","n":1}\n-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\nend\n' }); assert.equal(r.stdout, `start\n{"token":"${H}","n":1}\n${H}\nend\n`); });
test("long lines stay fast", () => { const t = performance.now(); for (const x of ["a.", "eyJaaaaaaaa-", "-----BEGIN ", "a@", "a@b.", "://a:", "Bearer ", "a='b=\"", "A ", "sk-", "1.", "token=", "token=\"", "ab: ", "ab  ", "token  ", "\\\""]) sanitize(x.repeat(20000)); sanitize("a.".repeat(100000)); sanitize("1 ".repeat(100000)); sanitize("x=".repeat(50000)); sanitize('"a":"'.repeat(20000)); assert.ok(performance.now() - t < 3000, String(performance.now() - t)); });
