import { connect as tlsConnect } from 'node:tls'
import type { Signal, TargetKind, Verdict, VerifyResult } from './types'

export type { Signal, SignalStatus, TargetKind, Verdict, VerifyResult } from './types'

/**
 * Real verification.
 *
 * Everything here is measured, not guessed: DNS records are read over DNS-over-HTTPS,
 * the target is actually fetched, the certificate is actually inspected, and the security
 * headers are read off the response. A signal that cannot be measured is reported as
 * `skip` with the reason, never as a pass.
 *
 * The measuring and the judging are kept apart on purpose: `probeHttp`, `probeTls` and
 * `dns` do I/O, while `httpSignal`, `certificateSignal`, `mailExchangerSignal` and friends
 * turn a measurement into a verdict. The second group is pure, which is what the tests in
 * `verify.test.ts` exercise without touching the network.
 *
 * Server-only: this module uses node:tls and must never be imported by a client component.
 * Types live in `./types` so the browser can share them safely.
 */

const DISPOSABLE = new Set([
  '10minutemail.com', '10minutemail.net', 'temp-mail.org', 'tempmail.com', 'tempmail.net',
  'tempmailo.com', 'throwawaymail.com', 'guerrillamail.com', 'guerrillamail.net',
  'sharklasers.com', 'grr.la', 'spam4.me', 'mailinator.com', 'mailinator.net', 'yopmail.com',
  'yopmail.fr', 'getnada.com', 'nada.email', 'discard.email', 'dispostable.com',
  'trashmail.com', 'trashmail.de', 'mintemail.com', 'mailnesia.com', 'maildrop.cc',
  'mohmal.com', 'mytemp.email', 'burnermail.io', 'tempr.email', 'emailondeck.com',
  'fakeinbox.com', 'spamgourmet.com', 'mailsac.com', 'inboxkitten.com', 'moakt.com',
  'tempmailaddress.com', '1secmail.com', '1secmail.net', '1secmail.org', 'instantemailaddress.com',
  'mailcatch.com', 'mail-temp.com', 'harakirimail.com', 'jetable.org', 'tempinbox.com',
  'luxusmail.org', 'vomoto.com', 'eyepaste.com', 'getairmail.com', 'mailbox52.com',
])

const FREEMAIL = new Set([
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com',
  'yahoo.com', 'yahoo.de', 'gmx.de', 'gmx.net', 'gmx.at', 'web.de', 't-online.de',
  'freenet.de', 'posteo.de', 'mailbox.org', 'icloud.com', 'me.com', 'proton.me',
  'protonmail.com', 'aol.com', 'zoho.com', 'yandex.com', 'mail.ru', 'seznam.cz',
])

const ROLE_ACCOUNTS = new Set([
  'admin', 'administrator', 'abuse', 'billing', 'contact', 'hello', 'help', 'info',
  'kontakt', 'mail', 'noreply', 'no-reply', 'office', 'postmaster', 'press', 'privacy',
  'sales', 'security', 'support', 'team', 'webmaster', 'jobs', 'careers',
])

const EMAIL_RE = /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i
const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/
const LOCAL_NAMES = new Set(['localhost', 'localhost.localdomain', 'broadcasthost', 'local'])

export type DnsAnswer = { name: string; type: number; data: string; TTL: number }
export type DnsReply = { Status: number; Answer?: DnsAnswer[] }

const DNS_TYPES = { MX: 15, A: 1, AAAA: 28, TXT: 16 } as const

async function dns(name: string, type: keyof typeof DNS_TYPES): Promise<DnsReply | null> {
  const providers = [
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
    `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`,
  ]
  for (const url of providers) {
    try {
      const res = await fetch(url, {
        headers: { accept: 'application/dns-json' },
        cache: 'no-store',
        signal: AbortSignal.timeout(6000),
      })
      if (res.ok) return (await res.json()) as DnsReply
    } catch {
      // try the next resolver
    }
  }
  return null
}

export function isPrivateAddress(address: string): boolean {
  if (address.includes(':')) {
    const lower = address.toLowerCase()
    return (
      lower === '::1' ||
      lower === '::' ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe80') ||
      lower.startsWith('::ffff:127.') ||
      lower.startsWith('::ffff:10.')
    )
  }
  const parts = address.split('.').map(Number)
  if (parts.length !== 4 || parts.some((part) => Number.isNaN(part))) return false
  const [a, b] = parts
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  )
}

/* ---------------------------------- mail ---------------------------------- */

export type MxRecord = { priority: number; host: string }

/**
 * MX answers arrive as "<priority> <exchange>", with a trailing root dot. An exchange of
 * "." is the RFC 7505 null MX: the domain is saying, in DNS, that it accepts no mail at
 * all. Stripping the dot leaves an empty host, which is how `isNullMx` spots it.
 */
export function parseMxAnswers(answers: DnsAnswer[]): MxRecord[] {
  return answers
    .filter((answer) => answer.type === DNS_TYPES.MX)
    .map((answer) => {
      const [priority, ...exchange] = answer.data.trim().split(/\s+/)
      const host = exchange.join(' ').replace(/\.$/, '').trim()
      return { priority: Number.parseInt(priority, 10) || 0, host }
    })
    .sort((a, b) => a.priority - b.priority)
}

export function isNullMx(records: MxRecord[]): boolean {
  return records.length > 0 && records.every((record) => record.host === '')
}

export function mailExchangerSignal(mx: DnsReply | null, a: DnsReply | null): Signal {
  if (!mx) {
    return { key: 'mx', label: 'Mail exchanger', status: 'skip', detail: 'DNS lookup did not answer.' }
  }

  const records = parseMxAnswers(mx.Answer ?? [])

  if (records.length === 0) {
    const hasAddress = (a?.Answer ?? []).some((answer) => answer.type === DNS_TYPES.A)
    return {
      key: 'mx',
      label: 'Mail exchanger',
      status: hasAddress ? 'warn' : 'fail',
      detail: hasAddress
        ? 'No MX record. Mail falls back to the A record, so delivery is unreliable.'
        : 'No MX record and no A record: this domain cannot receive mail.',
    }
  }

  // The important case: a domain that publishes "0 ." has explicitly refused email. It
  // used to read as "1 MX record: ." and count as a pass.
  if (isNullMx(records)) {
    return {
      key: 'mx',
      label: 'Mail exchanger',
      status: 'fail',
      detail:
        'This domain publishes a null MX record ("0 .", RFC 7505), which states that it accepts no email at all. Every address at this domain is undeliverable.',
    }
  }

  const hosts = records.map((record) => record.host)
  const shown = hosts.slice(0, 3).join(', ')
  const more = hosts.length > 3 ? ` and ${hosts.length - 3} more` : ''
  return {
    key: 'mx',
    label: 'Mail exchanger',
    status: 'pass',
    detail: `${records.length} MX record${records.length === 1 ? '' : 's'}: ${shown}${more}`,
  }
}

/* --------------------------------- network -------------------------------- */

type TlsInfo = {
  ok: boolean
  protocol?: string
  issuer?: string
  validTo?: string
  daysLeft?: number
  error?: string
}

function probeTls(host: string, port: number): Promise<TlsInfo> {
  return new Promise((resolve) => {
    let settled = false
    const done = (info: TlsInfo) => {
      if (settled) return
      settled = true
      resolve(info)
    }

    const socket = tlsConnect({ host, port, servername: host, timeout: 7000 }, () => {
      const certificate = socket.getPeerCertificate()
      const validTo = certificate?.valid_to ? new Date(certificate.valid_to) : null
      done({
        ok: Boolean(certificate && certificate.subject),
        protocol: socket.getProtocol() ?? undefined,
        issuer: certificate?.issuer?.O ?? certificate?.issuer?.CN ?? undefined,
        validTo: validTo ? validTo.toISOString() : undefined,
        daysLeft: validTo ? Math.round((validTo.getTime() - Date.now()) / 86400000) : undefined,
      })
      socket.end()
    })

    // Map the errno the same way as fetch, so a refused port reads as a refusal rather
    // than an empty "TLS handshake failed: .".
    socket.on('error', (error: Error) => done({ ok: false, error: describeFetchError(error) }))
    socket.on('timeout', () => {
      socket.destroy()
      done({ ok: false, error: 'TLS handshake timed out' })
    })
  })
}

const CAUSE_TEXT: Record<string, string> = {
  ENOTFOUND: 'the host name does not resolve',
  EAI_AGAIN: 'the DNS lookup timed out',
  ECONNREFUSED: 'the connection was refused, so nothing is listening on that port',
  ECONNRESET: 'the connection was reset by the server',
  ETIMEDOUT: 'the connection timed out',
  UND_ERR_CONNECT_TIMEOUT: 'the connection timed out',
  UND_ERR_SOCKET: 'the socket closed before a response arrived',
  CERT_HAS_EXPIRED: 'the TLS certificate has expired',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'the certificate is self-signed',
  SELF_SIGNED_CERT_IN_CHAIN: 'the certificate chain contains a self-signed certificate',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'the certificate chain cannot be verified',
  ERR_TLS_CERT_ALTNAME_INVALID: 'the certificate is not valid for this host name',
  EHOSTUNREACH: 'the host is unreachable',
  ENETUNREACH: 'the network is unreachable',
}

/**
 * `fetch` failures hide the interesting part: the outer error is always "fetch failed" and
 * the reason lives on `cause.code`. Without this, an expired certificate and a dead host
 * both read as "fetch failed".
 */
export function describeFetchError(error: unknown): string {
  const seen = new Set<unknown>()
  let current: unknown = error

  while (current && typeof current === 'object' && !seen.has(current)) {
    seen.add(current)
    const node = current as { code?: unknown; message?: unknown; cause?: unknown }
    const code = typeof node.code === 'string' ? node.code : undefined
    if (code && CAUSE_TEXT[code]) return CAUSE_TEXT[code]
    if (code && typeof node.message === 'string' && node.message) return `${node.message} (${code})`
    current = node.cause
  }

  if (error instanceof Error) {
    if (error.name === 'TimeoutError' || error.name === 'AbortError') return 'the request timed out'
    return error.message || 'the request failed'
  }
  return 'the request failed'
}

export type HttpInfo = {
  ok: boolean
  status: number | null
  finalUrl: string | null
  chain: string[]
  server: string | null
  contentType: string | null
  elapsedMs: number
  headers: Record<string, string>
  /** a redirect loop was detected: the chain returns to a URL it already visited */
  loop?: boolean
  error?: string
}

async function probeHttp(url: string): Promise<HttpInfo> {
  const started = Date.now()
  const chain: string[] = []
  let current = url

  for (let hop = 0; hop < 5; hop += 1) {
    let res: Response
    try {
      res = await fetch(current, {
        redirect: 'manual',
        cache: 'no-store',
        signal: AbortSignal.timeout(9000),
        headers: {
          'user-agent': 'vercheck/2.1 (+verification report; contact via site)',
          accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
        },
      })
    } catch (error) {
      return {
        ok: false,
        status: null,
        finalUrl: current,
        chain,
        server: null,
        contentType: null,
        elapsedMs: Date.now() - started,
        headers: {},
        error: describeFetchError(error),
      }
    }

    chain.push(current)
    const location = res.headers.get('location')
    const isRedirect = res.status >= 300 && res.status < 400 && location

    if (!isRedirect) {
      const headers: Record<string, string> = {}
      res.headers.forEach((value, key) => {
        headers[key.toLowerCase()] = value
      })
      // Do not download the body; we only need the response metadata.
      try {
        await res.body?.cancel()
      } catch {
        // ignore
      }
      return {
        ok: true,
        status: res.status,
        finalUrl: res.url || current,
        chain,
        server: headers['server'] ?? null,
        contentType: headers['content-type'] ?? null,
        elapsedMs: Date.now() - started,
        headers,
      }
    }

    const next = new URL(location, current).toString()
    if (chain.includes(next)) {
      return {
        ok: true,
        status: res.status,
        finalUrl: current,
        chain,
        server: null,
        contentType: null,
        elapsedMs: Date.now() - started,
        headers: {},
        loop: true,
        error: 'redirect loop',
      }
    }
    current = next
  }

  return {
    ok: false,
    status: null,
    finalUrl: current,
    chain,
    server: null,
    contentType: null,
    elapsedMs: Date.now() - started,
    headers: {},
    error: 'too many redirects',
  }
}

/* -------------------------------- judgements ------------------------------ */

export function httpSignal(http: HttpInfo): Signal {
  // A loop used to fall through to the "< 400" branch and read as a pass.
  if (http.loop) {
    return {
      key: 'http',
      label: 'HTTP response',
      status: 'warn',
      detail: `Redirect loop: the chain returns to ${http.chain[0]}. The page never settles on a destination.`,
    }
  }

  const timedOut = Boolean(http.error && /abort|timeout|timed out/i.test(http.error))

  if (!http.ok && timedOut) {
    return {
      key: 'http',
      label: 'HTTP response',
      status: 'warn',
      detail: 'The request did not finish in time. That can be a slow site or a slow network, so it stays untested rather than failed.',
    }
  }

  if (!http.ok) {
    return {
      key: 'http',
      label: 'HTTP response',
      status: 'fail',
      detail: http.error ? `Request failed: ${http.error}.` : 'The site did not answer.',
    }
  }

  if (http.status !== null && http.status < 400) {
    return {
      key: 'http',
      label: 'HTTP response',
      status: 'pass',
      detail: `${http.status} in ${http.elapsedMs} ms${http.server ? ` from ${http.server}` : ''}.`,
    }
  }

  if (http.status !== null && http.status < 500) {
    return {
      key: 'http',
      label: 'HTTP response',
      status: 'warn',
      detail: `${http.status} means the host answered but refused this request.`,
    }
  }

  return {
    key: 'http',
    label: 'HTTP response',
    status: 'fail',
    detail: `${http.status ?? 'No status'} means the service behind it is failing.`,
  }
}

export function redirectSignal(http: HttpInfo): Signal | null {
  if (http.chain.length <= 1) return null
  const hops = http.chain.length - 1
  return {
    key: 'redirects',
    label: 'Redirects',
    status: hops > 3 ? 'warn' : 'pass',
    detail: `${hops} redirect${hops === 1 ? '' : 's'} · ended at ${http.finalUrl}`,
  }
}

export function certificateSignal(tls: TlsInfo, secure: boolean, port: number): Signal {
  const where = port === 443 ? '' : ` on port ${port}`

  if (!secure) {
    return {
      key: 'tls',
      label: 'Certificate',
      status: 'warn',
      detail: tls.ok && tls.daysLeft !== undefined
        ? `This URL is plain HTTP, so traffic is not encrypted. The certificate${where} is valid for ${tls.daysLeft} more days, but this link does not use it.`
        : 'This URL is plain HTTP, so traffic is not encrypted in transit.',
    }
  }

  if (!tls.ok) {
    const reason = tls.error?.trim() || 'no reason given'
    return { key: 'tls', label: 'Certificate', status: 'fail', detail: `TLS handshake failed: ${reason}.` }
  }

  if (tls.daysLeft !== undefined && tls.daysLeft < 0) {
    return { key: 'tls', label: 'Certificate', status: 'fail', detail: `Certificate expired ${Math.abs(tls.daysLeft)} days ago.` }
  }

  if (tls.daysLeft !== undefined && tls.daysLeft < 14) {
    return { key: 'tls', label: 'Certificate', status: 'warn', detail: `Valid, but expires in ${tls.daysLeft} days${where}.` }
  }

  return {
    key: 'tls',
    label: 'Certificate',
    status: 'pass',
    detail: `${tls.protocol ?? 'TLS'} from ${tls.issuer ?? 'an unknown issuer'}${where}, valid for ${tls.daysLeft ?? '?'} more days.`,
  }
}

export function headerSignal(http: HttpInfo): Signal {
  if (!http.ok || http.status === null) {
    return { key: 'headers', label: 'Security headers', status: 'skip', detail: 'Skipped: no successful response to read.' }
  }

  const headers = http.headers
  const present = [
    headers['strict-transport-security'] ? 'HSTS' : null,
    headers['content-security-policy'] ? 'CSP' : null,
    headers['x-content-type-options'] ? 'nosniff' : null,
    headers['x-frame-options'] || headers['content-security-policy']?.includes('frame-ancestors') ? 'frame' : null,
  ].filter(Boolean) as string[]

  return {
    key: 'headers',
    label: 'Security headers',
    status: present.length >= 3 ? 'pass' : present.length >= 1 ? 'warn' : 'fail',
    detail: present.length
      ? `${present.length} of 4 hardening headers set: ${present.join(', ')}`
      : 'None of HSTS, CSP, nosniff or frame protection are set.',
  }
}

export function dnsSignal(a: DnsReply | null, aaaa: DnsReply | null): { signal: Signal; addresses: string[] } {
  const addresses = [
    ...(a?.Answer ?? []).filter((answer) => answer.type === DNS_TYPES.A).map((answer) => answer.data),
    ...(aaaa?.Answer ?? []).filter((answer) => answer.type === DNS_TYPES.AAAA).map((answer) => answer.data),
  ]

  if (!a && !aaaa) {
    return {
      signal: { key: 'dns', label: 'DNS records', status: 'skip', detail: 'DNS lookup did not answer.' },
      addresses,
    }
  }

  if (addresses.length === 0) {
    return {
      signal: {
        key: 'dns',
        label: 'DNS records',
        status: 'fail',
        detail: a?.Status === 3 ? 'The domain does not exist (NXDOMAIN).' : 'The domain has no A or AAAA record.',
      },
      addresses,
    }
  }

  const privateHit = addresses.find(isPrivateAddress)
  return {
    signal: {
      key: 'dns',
      label: 'DNS records',
      status: privateHit ? 'warn' : 'pass',
      detail: privateHit
        ? `Resolves to a private address (${privateHit}), so it is not reachable from the public internet.`
        : `${addresses.length} address${addresses.length === 1 ? '' : 'es'} published: ${addresses.slice(0, 4).join(', ')}`,
    },
    addresses,
  }
}

/* --------------------------------- parsing -------------------------------- */

export type ParsedTarget =
  | {
      ok: true
      kind: TargetKind
      host: string
      url: string | null
      email: string | null
      /** port to use for the TLS probe */
      port: number
      secure: boolean
    }
  | { ok: false; reason: string }

function looksLikeIp(value: string): boolean {
  const bare = value.replace(/^\[|\]$/g, '')
  if (IPV4_RE.test(bare)) return true
  return bare.includes(':') && /^[0-9a-f:.]+$/i.test(bare)
}

export function parseTarget(raw: string): ParsedTarget {
  const value = raw.trim()
  if (!value) return { ok: false, reason: 'Enter an email address, a domain or a link.' }

  if (value.includes('@') && !value.includes('://')) {
    const email = value.toLowerCase()
    const domain = email.split('@').pop() ?? ''
    if (!domain) return { ok: false, reason: 'That looks like an email address with no domain after the @.' }
    return { ok: true, kind: 'email', host: domain, url: null, email, port: 443, secure: true }
  }

  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(value)
  let url: URL
  try {
    url = new URL(hasScheme ? value : `https://${value}`)
  } catch {
    return { ok: false, reason: 'That is not a link, a domain or an email address.' }
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return {
      ok: false,
      reason: `Only http and https links can be checked, not ${url.protocol.replace(':', '')} links.`,
    }
  }

  const hostname = url.hostname.replace(/^\[|\]$/g, '')
  const lower = hostname.toLowerCase()

  // Say why, instead of telling someone their valid IP address is malformed.
  if (looksLikeIp(hostname)) {
    return {
      ok: false,
      reason: `IP addresses are not checked. ${hostname} would point the checker at a machine rather than a published name, so use the domain instead.`,
    }
  }

  if (LOCAL_NAMES.has(lower) || lower.endsWith('.local') || lower.endsWith('.internal') || !lower.includes('.')) {
    return {
      ok: false,
      reason: `"${hostname}" is a local or internal name. There is nothing public to measure.`,
    }
  }

  if (!HOST_RE.test(lower)) {
    return { ok: false, reason: `"${hostname}" is not a valid public hostname.` }
  }

  const secure = url.protocol === 'https:'
  const bare = !hasScheme
  const looksLikeUrl = bare ? value.includes('/') || value.includes('?') || url.port !== '' : true

  return {
    ok: true,
    kind: looksLikeUrl ? 'url' : 'domain',
    host: lower,
    url: url.toString(),
    email: null,
    port: Number(url.port || (secure ? 443 : 80)),
    secure,
  }
}

/* --------------------------------- scoring -------------------------------- */

export function summarise(
  kind: TargetKind,
  signals: Signal[],
  host: string | null,
): { verdict: Verdict; confidence: number | null; headline: string; summary: string } {
  const scored = signals.filter((signal) => signal.status !== 'skip')
  const passed = scored.filter((signal) => signal.status === 'pass').length
  const warned = scored.filter((signal) => signal.status === 'warn').length
  const failed = scored.filter((signal) => signal.status === 'fail').length

  const confidence = scored.length ? Math.round((passed / scored.length) * 100) : null
  const verdict: Verdict = failed > 0 ? 'failed' : warned > 0 ? 'review' : 'verified'

  const noun = kind === 'email' ? 'address' : kind === 'domain' ? 'domain' : 'link'
  const subject = kind === 'email' ? 'This address' : host ? host : `This ${noun}`

  const headline =
    verdict === 'verified'
      ? `${subject} looks sound`
      : verdict === 'review'
        ? `${subject} needs a closer look`
        : `${subject} did not pass`

  const summary =
    verdict === 'verified'
      ? `All ${scored.length} measurable signals passed.`
      : verdict === 'review'
        ? `${passed} of ${scored.length} signals passed and ${warned} ${warned === 1 ? 'needs' : 'need'} attention.`
        : `${failed} of ${scored.length} signals failed; treat this ${noun} as unsafe until you know more.`

  return { verdict, confidence, headline, summary }
}

/* --------------------------------- entry ---------------------------------- */

export async function verifyTarget(raw: string): Promise<VerifyResult> {
  const started = Date.now()
  const parsed = parseTarget(raw)

  if (!parsed.ok) {
    return {
      target: raw.trim().slice(0, 200),
      kind: 'domain',
      verdict: 'failed',
      confidence: null,
      headline: 'That is not something this can check',
      summary: parsed.reason,
      signals: [
        {
          key: 'syntax',
          label: 'Input',
          status: 'fail',
          detail: parsed.reason,
        },
      ],
      meta: { checkedAt: new Date().toISOString(), durationMs: Date.now() - started, host: null, finalUrl: null },
    }
  }

  const signals: Signal[] = []

  if (parsed.kind === 'email') {
    const email = parsed.email!
    const domain = parsed.host
    const local = email.split('@')[0]

    const valid = EMAIL_RE.test(email) && email.length <= 254 && local.length <= 64
    signals.push({
      key: 'syntax',
      label: 'Address syntax',
      status: valid ? 'pass' : 'fail',
      detail: valid ? `${email.length} characters, valid local part and domain.` : 'The address does not match a valid email format.',
    })

    const mx = await dns(domain, 'MX')
    const a = await dns(domain, 'A')
    signals.push(mailExchangerSignal(mx, a))

    signals.push({
      key: 'disposable',
      label: 'Disposable provider',
      status: DISPOSABLE.has(domain) ? 'fail' : 'pass',
      detail: DISPOSABLE.has(domain)
        ? `${domain} is a throwaway mailbox provider.`
        : `${domain} is not on the throwaway provider list.`,
    })

    signals.push({
      key: 'role',
      label: 'Mailbox type',
      status: ROLE_ACCOUNTS.has(local) ? 'warn' : 'pass',
      detail: ROLE_ACCOUNTS.has(local)
        ? `"${local}@" is a role address, which usually reaches a queue rather than a person.`
        : FREEMAIL.has(domain)
          ? `Personal address on a free mail provider (${domain}).`
          : 'Looks like a named mailbox.',
    })

    signals.push({
      key: 'mailbox',
      label: 'Mailbox existence',
      status: 'skip',
      detail: 'Not tested. Confirming a mailbox exists requires sending mail or SMTP probing, which this tool does not do.',
    })
  } else {
    const url = parsed.url!
    const host = parsed.host

    signals.push({
      key: 'format',
      label: 'Hostname',
      status: 'pass',
      detail: `${host} is a syntactically valid public hostname.`,
    })

    const a = await dns(host, 'A')
    const aaaa = await dns(host, 'AAAA')
    const { signal: dnsRecord, addresses } = dnsSignal(a, aaaa)
    signals.push(dnsRecord)

    const reachable = addresses.length > 0 && !addresses.some(isPrivateAddress)

    if (!reachable) {
      signals.push({
        key: 'http',
        label: 'HTTP response',
        status: 'skip',
        detail: 'Skipped because the host does not resolve to a public address.',
      })
      signals.push({ key: 'tls', label: 'Certificate', status: 'skip', detail: 'Skipped: no public address to connect to.' })
    } else {
      const http = await probeHttp(url)
      signals.push(httpSignal(http))

      const redirects = redirectSignal(http)
      if (redirects) signals.push(redirects)

      // Probe the port the link actually uses: an https link on :8443 was previously
      // reported with whatever certificate happened to sit on :443.
      const tls = await probeTls(host, parsed.port)
      signals.push(certificateSignal(tls, parsed.secure, parsed.port))

      signals.push(headerSignal(http))
    }
  }

  const summary = summarise(parsed.kind, signals, parsed.host)

  return {
    target: raw.trim().slice(0, 200),
    kind: parsed.kind,
    ...summary,
    signals,
    meta: {
      checkedAt: new Date().toISOString(),
      durationMs: Date.now() - started,
      host: parsed.host,
      finalUrl: parsed.url,
    },
  }
}
