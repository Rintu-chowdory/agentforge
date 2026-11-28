# vercheck

Paste an email address, a domain or a link; vercheck measures it and shows every signal it
read. Live at https://agentforge-theta-three.vercel.app

## Why it was rebuilt

The first version was a landing page with no verification behind it: the verdict came from
hashing the input (`hash % 7 === 0 ? 'failed' : ...`), and the counters, history and confidence
rate were hardcoded. A green "Verified" badge meant nothing.

Now each report is produced by an actual lookup, and anything that cannot be measured is
reported as **not tested** rather than passed.

## What a check reads

| Target | Signals |
| --- | --- |
| Email | syntax and length limits · MX records, including the RFC 7505 null MX · A-record fallback · throwaway provider list · role mailbox detection |
| Domain | A and AAAA records over DNS-over-HTTPS · existence (NXDOMAIN is distinguished from empty records) · private-address detection |
| URL | everything above · real HTTP request with status and timing · redirect chain (max five hops) · TLS certificate issuer, protocol and days to expiry · HSTS, CSP, nosniff, frame protection |

Details worth knowing:

- DNS is resolved over **DNS-over-HTTPS** (Cloudflare, then Google as fallback), so it works
  from a serverless function without a resolver library.
- The certificate is read with a real `tls.connect`, which is why `/api/verify` runs on the
  Node runtime instead of the edge.
- A request that times out is reported as *untested*, not *failed*: a slow network is not
  evidence about the target.
- A **null MX** (`0 .`) is a failure, not a pass. A domain that publishes it is saying in DNS
  that it accepts no mail, so every address at that domain is undeliverable.
- Network failures are reported by cause, not as "fetch failed": `fetch` hides the reason on
  `error.cause.code`, so the report names an expired certificate, a refused port or a name
  that does not resolve.
- The certificate is read from the port the link actually uses, so `https://host:8443` is
  not described with whatever sits on `:443`.
- A redirect loop is a warning, not a pass, and an IP address or local host is refused with a
  reason that says so instead of being called malformed.
- The endpoint refuses local, private and IP-literal hosts, and caps redirects, timeouts and
  body downloads so it cannot be used as a port scanner.
- 12 checks per minute per IP, best effort per instance.

## What it explicitly cannot tell you

- Whether a specific mailbox exists. That needs SMTP probing or sending real mail.
- Whether a site is trustworthy, only whether it is technically sound.
- Reputation or blocklist data, which is not queried.

## Stack

Next.js 16 (App Router) · React 19 · TypeScript (build fails on type errors) · Vitest ·
hand-written CSS custom properties with automatic dark mode via `prefers-color-scheme`
(Tailwind is loaded only for its base reset) · no database, no account, history in
`localStorage`.

```bash
pnpm install
pnpm dev        # http://localhost:3000
pnpm test       # 44 unit tests over the pure judgement layer
pnpm typecheck  # tsc --noEmit
pnpm build      # tests, then the production build (type errors fail the build)
```

No environment variables are required.

## Layout

```
app/page.tsx            marketing sections, server-rendered
app/api/verify/route.ts POST endpoint, Node runtime, per-IP throttle
components/Verifier.tsx client tool, report rendering, localStorage history
lib/types.ts            shared shapes, importable from client and server
lib/verify.ts           DNS / HTTP / TLS measurements, then pure judgement functions
lib/verify.test.ts      unit tests for parsing, MX handling, judgement and scoring
```

Measuring and judging are separate: `probeHttp`, `probeTls` and `dns` do I/O, while
`httpSignal`, `certificateSignal`, `mailExchangerSignal`, `dnsSignal`, `headerSignal` and
`summarise` are pure functions from a measurement to a verdict. The tests exercise that
second group, so the interesting logic is checked without touching the network.
