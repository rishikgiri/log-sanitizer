#!/usr/bin/env node
import { createInterface } from "node:readline";
import { parseArgs } from "node:util";
import { createSanitizer } from "./index.js";

const HELP = `node app.js | log-sanitizer    removes secrets from each line that passes through

  --key <name>       hide this field too (can be repeated)
  --ips              hide IP addresses
  --keep-emails      leave email addresses alone`;
try {
  const { values: o } = parseArgs({ options: { key: { type: "string", multiple: true }, ips: { type: "boolean" }, "keep-emails": { type: "boolean" }, help: { type: "boolean", short: "h" } } });
  if (o.help) { console.log(HELP); process.exit(0); }
  const clean = createSanitizer({ keys: o.key, ips: o.ips, emails: !o["keep-emails"] });
  let inKey = false; // a private key runs over many lines
  process.stdout.on("error", (/** @type {any} */ e) => process.exit(e.code === "EPIPE" ? 0 : 1));
  for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    if (inKey) { if (/-----END [A-Z ]*PRIVATE KEY-----/.test(line)) inKey = false; continue; }
    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(line) && !/-----END [A-Z ]*PRIVATE KEY-----/.test(line)) inKey = true;
    let out;
    if (/^\s*[{[]/.test(line)) try { out = JSON.stringify(clean(JSON.parse(line))); } catch { /* not JSON: clean it as text */ }
    process.stdout.write(`${out ?? clean(line)}\n`);
  }
} catch (e) { console.error(`log-sanitizer: ${/** @type {Error} */ (e).message}`); process.exitCode = 2; }
