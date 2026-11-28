import { describe, expect, it } from 'vitest'
import {
  certificateSignal,
  describeFetchError,
  dnsSignal,
  headerSignal,
  httpSignal,
  isNullMx,
  isPrivateAddress,
  mailExchangerSignal,
  parseMxAnswers,
  parseTarget,
  redirectSignal,
  summarise,
  type DnsReply,
  type HttpInfo,
} from './verify'
import type { Signal } from './types'

const mxReply = (...data: string[]): DnsReply => ({
  Status: 0,
  Answer: data.map((entry, index) => ({ name: 'example.com', type: 15, data: entry, TTL: 300, id: index }) as never),
})

const aReply = (...data: string[]): DnsReply => ({
  Status: 0,
  Answer: data.map((entry) => ({ name: 'example.com', type: 1, data: entry, TTL: 300 })),
})

const http = (patch: Partial<HttpInfo> = {}): HttpInfo => ({
  ok: true,
  status: 200,
  finalUrl: 'https://example.com/',
  chain: ['https://example.com/'],
  server: 'nginx',
  contentType: 'text/html',
  elapsedMs: 120,
  headers: {},
  ...patch,
})

describe('parseTarget', () => {
  it('reads an email address and its domain', () => {
    const parsed = parseTarget('Hello@Example.COM')
    expect(parsed).toMatchObject({ ok: true, kind: 'email', host: 'example.com', email: 'hello@example.com' })
  })

  it('treats a bare host as a domain', () => {
    expect(parseTarget('example.com')).toMatchObject({ ok: true, kind: 'domain', host: 'example.com' })
  })

  it('treats a host with a path as a URL', () => {
    expect(parseTarget('example.com/pricing')).toMatchObject({ ok: true, kind: 'url', host: 'example.com' })
  })

  it('keeps the port of the link it will actually connect to', () => {
    expect(parseTarget('https://example.com:8443/app')).toMatchObject({ ok: true, port: 8443, secure: true })
    expect(parseTarget('http://example.com')).toMatchObject({ ok: true, port: 80, secure: false })
  })

  it('refuses IP addresses with a reason about IPs, not about syntax', () => {
    for (const value of ['1.1.1.1', 'https://192.168.1.1/admin', '[2606:4700::1111]']) {
      const parsed = parseTarget(value)
      expect(parsed.ok).toBe(false)
      if (!parsed.ok) expect(parsed.reason).toMatch(/IP addresses are not checked/)
    }
  })

  it('refuses local and internal names', () => {
    for (const value of ['localhost', 'http://localhost:3000', 'printer.local', 'build.internal']) {
      const parsed = parseTarget(value)
      expect(parsed.ok).toBe(false)
      if (!parsed.ok) expect(parsed.reason).toMatch(/local or internal/)
    }
  })

  it('refuses schemes it cannot measure', () => {
    const parsed = parseTarget('ftp://example.com')
    expect(parsed.ok).toBe(false)
    if (!parsed.ok) expect(parsed.reason).toMatch(/http and https/)
  })

  it('rejects empty input', () => {
    expect(parseTarget('   ').ok).toBe(false)
  })
})

describe('MX records', () => {
  it('parses priority and exchange, dropping the root dot', () => {
    expect(parseMxAnswers(mxReply('10 mail.example.com.', '20 backup.example.com.').Answer!)).toEqual([
      { priority: 10, host: 'mail.example.com' },
      { priority: 20, host: 'backup.example.com' },
    ])
  })

  it('sorts by priority so the primary exchanger comes first', () => {
    const records = parseMxAnswers(mxReply('30 c.example.', '10 a.example.').Answer!)
    expect(records.map((record) => record.host)).toEqual(['a.example', 'c.example'])
  })

  it('recognises the RFC 7505 null MX', () => {
    const records = parseMxAnswers(mxReply('0 .').Answer!)
    expect(records).toEqual([{ priority: 0, host: '' }])
    expect(isNullMx(records)).toBe(true)
  })

  it('does not call a mixed set null', () => {
    expect(isNullMx(parseMxAnswers(mxReply('0 .', '10 mail.example.com.').Answer!))).toBe(false)
  })

  it('fails a null MX instead of passing it with a stray dot', () => {
    const signal = mailExchangerSignal(mxReply('0 .'), aReply('93.184.216.34'))
    expect(signal.status).toBe('fail')
    expect(signal.detail).toMatch(/null MX/)
    expect(signal.detail).not.toMatch(/: \.$/)
  })

  it('passes real exchangers and names them', () => {
    const signal = mailExchangerSignal(mxReply('10 mail.example.com.', '20 backup.example.com.'), null)
    expect(signal).toMatchObject({ status: 'pass' })
    expect(signal.detail).toContain('mail.example.com')
  })

  it('warns when mail would fall back to the A record', () => {
    expect(mailExchangerSignal(mxReply(), aReply('93.184.216.34')).status).toBe('warn')
    expect(mailExchangerSignal(mxReply(), aReply()).status).toBe('fail')
  })

  it('reports a resolver that never answered as untested', () => {
    expect(mailExchangerSignal(null, null).status).toBe('skip')
  })
})

describe('addresses', () => {
  it('spots private and reserved IPv4 ranges', () => {
    for (const address of ['10.0.0.1', '172.16.5.4', '172.31.255.255', '192.168.1.1', '127.0.0.1', '169.254.169.254', '0.0.0.0', '224.0.0.1']) {
      expect(isPrivateAddress(address), address).toBe(true)
    }
  })

  it('spots private IPv6 ranges', () => {
    for (const address of ['::1', 'fc00::1', 'fd12:3456::1', 'fe80::1', '::ffff:127.0.0.1']) {
      expect(isPrivateAddress(address), address).toBe(true)
    }
  })

  it('leaves public addresses alone', () => {
    for (const address of ['140.82.114.4', '8.8.8.8', '2606:4700:10::6814:179a', '172.32.0.1']) {
      expect(isPrivateAddress(address), address).toBe(false)
    }
  })
})

describe('HTTP judgement', () => {
  it('passes a 2xx and quotes the status and time', () => {
    const signal = httpSignal(http({ status: 204, elapsedMs: 42 }))
    expect(signal).toMatchObject({ status: 'pass' })
    expect(signal.detail).toBe('204 in 42 ms from nginx.')
  })

  it('warns on 4xx, fails on 5xx', () => {
    expect(httpSignal(http({ status: 404 })).status).toBe('warn')
    expect(httpSignal(http({ status: 503 })).status).toBe('fail')
  })

  it('keeps a timeout untested rather than failed', () => {
    const signal = httpSignal(http({ ok: false, status: null, error: 'the connection timed out' }))
    expect(signal.status).toBe('warn')
    expect(signal.detail).toMatch(/did not finish in time/)
  })

  it('does not report a redirect loop as a pass', () => {
    const signal = httpSignal(http({ status: 302, loop: true, error: 'redirect loop', chain: ['https://a.test/', 'https://b.test/'] }))
    expect(signal.status).toBe('warn')
    expect(signal.detail).toMatch(/Redirect loop/)
  })

  it('fails a real connection error and names the cause', () => {
    const signal = httpSignal(http({ ok: false, status: null, error: 'the connection was refused, so nothing is listening on that port' }))
    expect(signal.status).toBe('fail')
    expect(signal.detail).toContain('connection was refused')
  })

  it('only mentions redirects when there were some', () => {
    expect(redirectSignal(http())).toBeNull()
    expect(redirectSignal(http({ chain: ['https://a.test/', 'https://b.test/'] }))?.status).toBe('pass')
    const long = http({ chain: ['a', 'b', 'c', 'd', 'e'] })
    expect(redirectSignal(long)?.status).toBe('warn')
  })
})

describe('certificate judgement', () => {
  it('fails an expired certificate', () => {
    const signal = certificateSignal({ ok: true, daysLeft: -3, protocol: 'TLSv1.3' }, true, 443)
    expect(signal.status).toBe('fail')
    expect(signal.detail).toMatch(/expired 3 days ago/)
  })

  it('warns when expiry is close', () => {
    expect(certificateSignal({ ok: true, daysLeft: 6 }, true, 443).status).toBe('warn')
  })

  it('passes a healthy certificate and says which port it came from', () => {
    const signal = certificateSignal({ ok: true, daysLeft: 90, protocol: 'TLSv1.3', issuer: 'Sectigo' }, true, 8443)
    expect(signal).toMatchObject({ status: 'pass' })
    expect(signal.detail).toContain('port 8443')
  })

  it('warns on plain HTTP even when a certificate exists', () => {
    const signal = certificateSignal({ ok: true, daysLeft: 90 }, false, 443)
    expect(signal.status).toBe('warn')
    expect(signal.detail).toMatch(/plain HTTP/)
  })
})

describe('headers judgement', () => {
  it('passes three or more hardening headers', () => {
    const signal = headerSignal(http({ headers: { 'strict-transport-security': 'max-age=1', 'content-security-policy': "default-src 'self'", 'x-content-type-options': 'nosniff' } }))
    expect(signal.status).toBe('pass')
    expect(signal.detail).toContain('HSTS')
  })

  it('warns on one or two, fails on none', () => {
    expect(headerSignal(http({ headers: { 'x-frame-options': 'DENY' } })).status).toBe('warn')
    expect(headerSignal(http({ headers: {} })).status).toBe('fail')
  })

  it('counts CSP frame-ancestors as frame protection', () => {
    const signal = headerSignal(http({ headers: { 'content-security-policy': "frame-ancestors 'none'" } }))
    expect(signal.detail).toContain('frame')
  })

  it('skips when there was no response', () => {
    expect(headerSignal(http({ ok: false, status: null })).status).toBe('skip')
  })
})

describe('DNS judgement', () => {
  it('distinguishes NXDOMAIN from an empty answer', () => {
    expect(dnsSignal({ Status: 3, Answer: [] }, null).signal.detail).toMatch(/does not exist/)
    expect(dnsSignal({ Status: 0, Answer: [] }, null).signal.detail).toMatch(/no A or AAAA/)
  })

  it('warns when the name resolves into a private network', () => {
    const { signal, addresses } = dnsSignal(aReply('10.1.2.3'), null)
    expect(signal.status).toBe('warn')
    expect(addresses).toEqual(['10.1.2.3'])
  })

  it('passes public addresses', () => {
    expect(dnsSignal(aReply('93.184.216.34'), null).signal.status).toBe('pass')
  })
})

describe('fetch error causes', () => {
  it('digs the real reason out of a fetch failure', () => {
    const error = new TypeError('fetch failed')
    ;(error as { cause?: unknown }).cause = Object.assign(new Error('certificate has expired'), { code: 'CERT_HAS_EXPIRED' })
    expect(describeFetchError(error)).toBe('the TLS certificate has expired')
  })

  it('walks nested causes', () => {
    const outer = new TypeError('fetch failed')
    ;(outer as { cause?: unknown }).cause = Object.assign(new Error('socket'), {
      cause: { code: 'ENOTFOUND', message: 'getaddrinfo ENOTFOUND nope.test' },
    })
    expect(describeFetchError(outer)).toBe('the host name does not resolve')
  })

  it('falls back to the message, then to a generic line', () => {
    expect(describeFetchError(new Error('boom'))).toBe('boom')
    expect(describeFetchError('nonsense')).toBe('the request failed')
  })
})

describe('scoring', () => {
  const signal = (status: Signal['status']): Signal => ({ key: status, label: status, status, detail: '' })

  it('verifies only when every measured signal passes', () => {
    expect(summarise('domain', [signal('pass'), signal('pass'), signal('skip')], 'example.com')).toMatchObject({
      verdict: 'verified',
      confidence: 100,
    })
  })

  it('sends a warning to review, not to verified', () => {
    expect(summarise('domain', [signal('pass'), signal('warn')], 'example.com')).toMatchObject({
      verdict: 'review',
      confidence: 50,
    })
  })

  it('fails on any failure even if most signals passed', () => {
    const result = summarise('email', [signal('pass'), signal('pass'), signal('fail'), signal('skip')], 'example.com')
    expect(result.verdict).toBe('failed')
    expect(result.summary).toMatch(/1 of 3 signals failed/)
  })

  it('excludes untested signals from the confidence figure', () => {
    expect(summarise('email', [signal('pass'), signal('skip'), signal('skip')], 'example.com').confidence).toBe(100)
  })

  it('has no confidence when nothing could be measured', () => {
    const result = summarise('domain', [signal('skip')], 'example.com')
    expect(result.confidence).toBeNull()
    expect(result.verdict).toBe('verified')
  })
})
