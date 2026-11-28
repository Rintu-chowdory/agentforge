/**
 * Shapes shared by the verifier on the server and the report UI in the browser.
 *
 * Kept in its own module with no imports, so a client component can pull types from the
 * same place as `lib/verify.ts` without dragging `node:tls` into the browser bundle.
 */

export type SignalStatus = 'pass' | 'warn' | 'fail' | 'skip'
export type Verdict = 'verified' | 'review' | 'failed'
export type TargetKind = 'email' | 'url' | 'domain'

export type Signal = {
  key: string
  label: string
  status: SignalStatus
  detail: string
}

export type VerifyResult = {
  target: string
  kind: TargetKind
  verdict: Verdict
  confidence: number | null
  headline: string
  summary: string
  signals: Signal[]
  meta: {
    checkedAt: string
    durationMs: number
    host: string | null
    finalUrl: string | null
  }
}
