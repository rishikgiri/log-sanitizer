# @rkgiri/log-sanitizer

[![npm version](https://img.shields.io/npm/v/@rkgiri/log-sanitizer?color=CB3837)](https://www.npmjs.com/package/@rkgiri/log-sanitizer)
[![Node.js](https://img.shields.io/node/v/@rkgiri/log-sanitizer)](https://nodejs.org)
[![License: MIT](https://img.shields.io/npm/l/@rkgiri/log-sanitizer)](https://github.com/rishikgiri/log-sanitizer/blob/main/LICENSE)

Keep passwords, keys, tokens, card numbers and email addresses out of your logs. It hides fields by their name and secrets by their form, in objects, errors and plain text.

```js
import { sanitize } from "@rkgiri/log-sanitizer";

console.log(sanitize({ user: "ana", password: "hunter2", card: "4242 4242 4242 4242", order: 1001 }));
console.log(sanitize("Login failed for ana@example.com, token=abc123"));
```

```text
{ user: 'ana', password: '[hidden]', card: '[hidden]', order: 1001 }
Login failed for [hidden], token=[hidden]
```

It returns a clean copy and never changes your own objects. No other packages needed.

**On this page:** [Install](#install) · [Use it with your logger](#use-it-with-your-logger) · [Clean the output of any program](#clean-the-output-of-any-program) · [What it hides](#what-it-hides) · [Options](#options) · [Functions](#functions) · [Good to know](#good-to-know) · [Related packages](#related-packages)

## Install

```sh
npm install @rkgiri/log-sanitizer
```

Needs Node.js 22.12 or newer. Has TypeScript types and works with `import` and `require`.

## Use it with your logger

**pino**

```js
import pino from "pino";
import { pinoOptions } from "@rkgiri/log-sanitizer";

const log = pino({ base: null, timestamp: false, ...pinoOptions() }); // your own options, then these
log.info({ apiKey: "k-123", order: 1001 }, "Paid by ana@example.com");
```

```text
{"level":30,"apiKey":"[hidden]","order":1001,"msg":"Paid by [hidden]"}
```

**winston**

```js
import winston from "winston";
import { winstonFormat } from "@rkgiri/log-sanitizer";

const log = winston.createLogger({
  format: winston.format.combine(winstonFormat(), winston.format.json()),
  transports: [new winston.transports.Console()],
});
log.info("Signed in", { user: "ana", password: "hunter2" });
```

```text
{"level":"info","message":"Signed in","password":"[hidden]","user":"ana"}
```

**console**

```js
import { patchConsole } from "@rkgiri/log-sanitizer";

const undo = patchConsole(); // cleans everything that goes through console
console.log("Authorization: Bearer abcdef123456");
undo();
```

```text
Authorization: [hidden]
```

## Clean the output of any program

```sh
node app.js | npx log-sanitizer --ips
```

```text
GET /login?password=[hidden] from [hidden]
```

| Option | What it does |
|---|---|
| `--key <name>` | Hides this field too. Can be repeated |
| `--ips` | Hides IP addresses |
| `--keep-emails` | Leaves email addresses alone |

It reads line by line. Lines with JSON stay valid JSON.

## What it hides

| | Examples |
|---|---|
| **Fields by name** | `password`, `secret`, `token`, `apiKey`, `authorization`, `cookie`, `cvv`, `pin`, `ssn`, `otp`, and names that end with `password`, `secret`, `token` or `apiKey` |
| **Pairs in text** | `password=…`, `"token": "…"`, `Authorization: …` |
| **Known keys** | AWS, GitHub, npm, Stripe, Slack, Google, and AI keys that start with `sk-` |
| **Other secrets** | JWTs, private keys, passwords in addresses such as `postgres://user:…@host` |
| **Card numbers** | Only with a valid check digit, so most order numbers stay |
| **Email addresses** | Unless you set `emails: false` |
| **IP addresses** | IPv4, only with `ips: true` |

Upper and lower case, dashes and underscores in names don't matter: `API_KEY`, `api-key` and `apiKey` are the same.

## Options

```js
import { createSanitizer } from "@rkgiri/log-sanitizer";

const clean = createSanitizer({
  keys: ["iban", /^x-internal/],
  patterns: [{ name: "customer", regex: /CUST-\d{6}/ }],
  ips: true,
  replacement: (name) => `[${name}]`,
});

console.log(clean({ iban: "DE00 1234", note: "CUST-123456 from 10.0.0.1" }));
```

```text
{ iban: '[iban]', note: '[customer] from [ip]' }
```

| Option | What it does | Default |
|---|---|---|
| `keys` | More field names, as text or regular expression | none |
| `patterns` | More secrets to find in text, each with `name` and `regex` | none |
| `emails`, `cards` | Hide email addresses and card numbers | `true` |
| `ips` | Hide IP addresses | `false` |
| `replacement` | A text, or a function that gets the name of what was found | `[hidden]` |
| `maxDepth` | How deep to look into objects | 12 |

`pinoOptions`, `winstonFormat` and `patchConsole` take the same options.

## Functions

| Function | What it does |
|---|---|
| `sanitize(value)` | Cleans any value with the default options |
| `createSanitizer(options)` | Gives you a function with your own options |
| `pinoOptions(options?)` | Options for `pino` |
| `winstonFormat(options?)` | A format for `winston` |
| `patchConsole(options?)` | Cleans `console`. Returns a function that undoes it |

## Good to know

- No pattern finds every secret. Add the names of your own fields, and still avoid logging private data.
- With pino, fields that child loggers add with `bindings` aren't cleaned.
- Logs that you already wrote aren't changed. If a real secret is in there, replace the secret.

## Related packages

| Package | Use it to |
|---|---|
| [@rkgiri/audit-log-kit](https://www.npmjs.com/package/@rkgiri/audit-log-kit) | Keep an audit trail that shows if someone changed it |
| [@rkgiri/env-doctor](https://www.npmjs.com/package/@rkgiri/env-doctor) | Find missing and wrong environment variables before your app starts |
| [@rkgiri/agent-observer](https://www.npmjs.com/package/@rkgiri/agent-observer) | See what your AI agent did: tools, steps, errors, time and tokens |
| [@rkgiri/node-healthcheck](https://www.npmjs.com/package/@rkgiri/node-healthcheck) | Answer liveness and readiness checks for Kubernetes and load balancers |
| [@rkgiri/webhook-guard](https://www.npmjs.com/package/@rkgiri/webhook-guard) | Check the signature of webhooks before your code acts on them |

[See all packages](https://www.npmjs.com/~rkgiri)

## Help

Found a bug or have an idea? [Open an issue](https://github.com/rishikgiri/log-sanitizer/issues). More about this package is on [its page](https://rishikeshkumar.com/node-packages/log-sanitizer/).

## License

MIT, by [Rishikesh Giri](https://rishikeshkumar.com)
