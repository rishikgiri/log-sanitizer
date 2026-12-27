# @rkgiri/log-sanitizer

Removes passwords, keys, tokens, card numbers and email addresses from your logs.

```sh
npm install @rkgiri/log-sanitizer
```

Needs Node.js 22.12 or newer. Has TypeScript types and works with `import` and `require`.

## What it does

- Hides fields by name, at any depth, and secrets by their form in any text
- Works with pino, winston, `console`, or as a filter in the command line
- Knows keys of AWS, GitHub, npm, Stripe, Slack, Google and AI providers, JWTs and private keys
- Checks card numbers with their check digit, so order numbers stay
- Never changes your original objects

## Use it

```js
import { createSanitizer, sanitize } from "@rkgiri/log-sanitizer";

console.log(sanitize({ user: "ana", password: "hunter2" }));
// { user: 'ana', password: '[hidden]' }

const clean = createSanitizer({ keys: ["iban", /^x-internal/], ips: true });
console.log(clean("Login from 10.0.0.1"));
```

With pino or winston:

```js
pino({ ...pinoOptions() });
winston.format.combine(winstonFormat(), winston.format.json());
```

## In the terminal

```sh
node app.js | npx @rkgiri/log-sanitizer --ips
```

Add `--help` to see all options.

## Good to know

- No pattern finds every secret. Add the names of your own fields, and still avoid logging private data.
- With pino, fields that child loggers add with `bindings` aren't cleaned.

## License

MIT, by [Rishikesh Giri](https://rishikeshkumar.com)
