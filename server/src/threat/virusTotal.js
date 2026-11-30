import https from 'node:https'
import { parse } from 'tldts'
import { createSafeLookup } from '../domain/rdapClient.js'

// VirusTotal API v3 lookups of EXISTING reports (read-only):
//   GET https://www.virustotal.com/api/v3/domains/{domain}   (registrable domain)
//   GET https://www.virustotal.com/api/v3/urls/{id}          (id = unpadded base64url of the URL)
// Authentication: "x-apikey" header. Source: https://docs.virustotal.com/reference/domain-info and /url-info
//
// Never done here: scan/re-scan endpoints, POST requests, following redirects or any URL taken from a response,
// contacting the submitted website, or sending indicators to another provider. The destination host is a constant.
// VirusTotal itself states that indicators queried through its API may be scanned and added to its dataset;
// that is why every response carries a disclosure and why URLs with credentials or query strings are not sent by default.

export const VT_HOST = 'www.virustotal.com'
export const PROVIDER = { name: 'VirusTotal', apiVersion: 'v3', website: 'https://www.virustotal.com' }
export const THREAT_STATUSES = ['report_found', 'no_report', 'not_configured', 'disabled', 'unsupported', 'rate_limited', 'quota_exceeded', 'auth_failed', 'timeout', 'unavailable', 'error']
export const REPORT_STATUSES = ['found', 'not_found', 'unsupported', 'skipped', 'rate_limited', 'quota_exceeded', 'auth_failed', 'timeout', 'unavailable', 'malformed_response', 'error']

const KEY_RE = /^[A-Za-z0-9]{16,128}$/ // also rules out header injection
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
const URL_ID_RE = /^[A-Za-z0-9_-]{1,3000}$/
const KNOWN_STATS = ['malicious', 'suspicious', 'harmless', 'undetected', 'timeout']
const FAILURES = ['rate_limited', 'quota_exceeded', 'auth_failed', 'timeout', 'unavailable', 'malformed_response', 'error']
const MAX_URL_LENGTH = 2048
const HOUR = 3_600_000

// ---------- transport ----------

export class VtTransportError extends Error {
  constructor(kind) { super(kind); this.name = 'VtTransportError'; this.kind = kind } // kind: timeout | network_error | response_too_large | unexpected_redirect
}

// GET-only HTTPS client for the fixed VirusTotal host. The API key goes in a header and in no error message.
export function createVtTransport({ request = https.request, lookup = createSafeLookup(), maxBytes = 1024 * 1024 } = {}) {
  return function get({ path, apiKey, timeoutMs = 4000 }) {
    return new Promise((resolve, reject) => {
      let settled = false
      let req
      const finish = (fn, value) => { if (settled) return; settled = true; clearTimeout(timer); fn(value) }
      const timer = setTimeout(() => { try { req?.destroy() } catch { /* ignore */ } finish(reject, new VtTransportError('timeout')) }, timeoutMs)
      try {
        req = request({
          protocol: 'https:', hostname: VT_HOST, port: 443, path, method: 'GET', lookup,
          headers: { 'x-apikey': apiKey, accept: 'application/json', 'user-agent': 'WebTrustAI/0.1 (academic project)' },
        }, (res) => {
          const status = res.statusCode
          if (status >= 300 && status < 400) { res.resume(); return finish(reject, new VtTransportError('unexpected_redirect')) }
          const chunks = []
          let size = 0
          res.on('data', (c) => {
            size += c.length
            if (size > maxBytes) { try { req.destroy() } catch { /* ignore */ } return finish(reject, new VtTransportError('response_too_large')) }
            chunks.push(c)
          })
          res.on('end', () => {
            let json = null
            try { json = JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch { /* json stays null */ }
            const retry = Number.parseInt(res.headers?.['retry-after'], 10)
            finish(resolve, { status, json, retryAfterSeconds: Number.isFinite(retry) ? retry : undefined })
          })
          res.on('error', () => finish(reject, new VtTransportError('network_error')))
        })
      } catch {
        return finish(reject, new VtTransportError('network_error'))
      }
      req.on('error', () => finish(reject, new VtTransportError('network_error')))
      req.end()
    })
  }
}

// ---------- provider data (source-provided fields only) ----------

function parseStats(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const known = {}
  const other = {}
  for (const [k, v] of Object.entries(raw).slice(0, 30)) {
    if (!Number.isInteger(v) || v < 0 || v > 1_000_000) continue
    if (KNOWN_STATS.includes(k)) known[k] = v
    else if (/^[a-z][a-z-]{0,29}$/.test(k)) other[k] = v
  }
  if (!KNOWN_STATS.some((k) => k in known)) return null
  const stats = Object.fromEntries(KNOWN_STATS.map((k) => [k, known[k] ?? null]))
  const total = Object.values(known).reduce((a, b) => a + b, 0) + Object.values(other).reduce((a, b) => a + b, 0)
  return { stats: { ...stats, other }, total }
}

// Only "reported" or "none_reported" when the provider's own counts say so; otherwise "unknown".
function detectionState(stats) {
  if (!stats) return 'unknown'
  if ((stats.malicious ?? 0) + (stats.suspicious ?? 0) > 0) return 'reported'
  return stats.malicious !== null && stats.suspicious !== null ? 'none_reported' : 'unknown'
}

function epochToIso(value, nowMs) {
  if (!Number.isInteger(value) || value < 1_000_000_000 || value * 1000 > nowMs + 86_400_000) return null
  return new Date(value * 1000).toISOString()
}

function parseReport(kind, json, queried, nowMs) {
  const data = json?.data
  if (!data || typeof data !== 'object' || data.type !== kind) return null
  if (kind === 'domain' && (typeof data.id !== 'string' || data.id.toLowerCase() !== queried)) return null
  const a = data.attributes
  if (!a || typeof a !== 'object' || Array.isArray(a)) return null
  const parsed = parseStats(a.last_analysis_stats)
  return {
    providerId: kind === 'url' && typeof data.id === 'string' && /^[a-f0-9]{64}$/.test(data.id) ? data.id : kind === 'domain' ? data.id.toLowerCase() : null,
    stats: parsed?.stats ?? null,
    totalResults: parsed?.total ?? null,
    detections: detectionState(parsed?.stats),
    reputation: Number.isInteger(a.reputation) && Math.abs(a.reputation) <= 1_000_000 ? a.reputation : null,
    lastAnalysisDate: epochToIso(a.last_analysis_date, nowMs),
    firstSubmissionDate: kind === 'url' ? epochToIso(a.first_submission_date, nowMs) : null,
  }
}

// ---------- wording ----------

const subject = (kind, queried) => (kind === 'domain' ? `the domain ${queried}` : 'this exact URL')
const CAVEAT = 'These are results reported by VirusTotal’s security vendors, not independent verification.'
function explainReport(kind, status, o) {
  const what = subject(kind, o.queried)
  switch (status) {
    case 'found': {
      const when = o.lastAnalysisDate ? ` Last analyzed ${o.lastAnalysisDate.slice(0, 10)}.` : ''
      if (o.detections === 'reported')
        return `VirusTotal has an existing report for ${what}. ${o.stats.malicious ?? 0} malicious and ${o.stats.suspicious ?? 0} suspicious results out of ${o.totalResults} were reported.${when} ${CAVEAT} A detection is evidence, not proof, and individual detections can be wrong.`
      if (o.detections === 'none_reported')
        return `VirusTotal has an existing report for ${what} with no malicious or suspicious results out of ${o.totalResults}.${when} ${CAVEAT} Zero detections does not prove a site is safe.`
      return `VirusTotal has an existing report for ${what} but it did not include usable analysis counts, so nothing can be said about detections.${when}`
    }
    case 'not_found':
      return `VirusTotal has no existing report for ${what}. That is neither good nor bad news: it only means no stored analysis was available to retrieve. This tool did not request a scan.`
    case 'unsupported':
      return {
        ip_host: 'VirusTotal domain reports are looked up for domain names, not IP numbers.',
        shared_hosting_suffix: 'This site sits under a shared hosting domain, and a report for that platform would not describe this particular site, so none was requested.',
        invalid_domain: 'A registrable domain could not be determined, so no domain report was requested.',
      }[o.reason] ?? 'This lookup does not apply to this address.'
    case 'skipped':
      return {
        contains_credentials: 'The address contains a user name or password, so it was not sent to VirusTotal.',
        contains_query_string: 'The address contains a query string (the part after "?"), which can hold tokens or personal data, so it was not sent to VirusTotal.',
        url_too_long: 'The address is too long to look up.',
      }[o.reason] ?? 'This lookup was skipped.'
    case 'rate_limited': return 'The lookup was not made because request limits were reached. Try again later.'
    case 'quota_exceeded': return 'The provider’s request quota has been used up, so the lookup was not made. Try again later.'
    case 'auth_failed': return 'The provider did not accept this server’s credentials, so the lookup could not be made.'
    case 'timeout': return 'The provider did not answer in time, so no report is available right now.'
    case 'malformed_response': return 'The provider’s answer could not be understood, so no report is shown.'
    default: return 'The lookup could not be completed, so no report is available right now.'
  }
}

function report(kind, status, o = {}) {
  return {
    status, // see REPORT_STATUSES
    reason: o.reason ?? null,
    queried: o.queried ?? null, // exactly what was (or would have been) sent to the provider
    providerId: o.providerId ?? null,
    detections: status === 'found' ? o.detections ?? 'unknown' : null, // reported | none_reported | unknown
    stats: o.stats ?? null, // provider counts: malicious, suspicious, harmless, undetected, timeout, other{}
    totalResults: o.totalResults ?? null, // sum of all counted categories in `stats`
    reputation: o.reputation ?? null, // VirusTotal community score, as supplied
    lastAnalysisDate: o.lastAnalysisDate ?? null,
    firstSubmissionDate: o.firstSubmissionDate ?? null,
    retrievedAt: o.retrievedAt ?? null, // when this server fetched it from the provider
    fromCache: Boolean(o.fromCache),
    explanation: explainReport(kind, status, o),
  }
}

const DISCLOSURE_NOTE = 'Looking up a domain or URL on VirusTotal tells VirusTotal about it. VirusTotal states that indicators queried through its API may be scanned and added to its public dataset. This tool only reads existing reports and never submits or requests a scan.'
const TOP_EXPLANATION = {
  report_found: 'VirusTotal returned an existing report. Counts come from VirusTotal and its security vendors: a positive count is evidence they reported, not proof, and zero detections does not prove a site is safe.',
  no_report: 'VirusTotal has no existing report to retrieve for what was looked up. That says nothing about whether the site is safe or unsafe.',
  not_configured: 'Threat intelligence is not configured on this server, so VirusTotal was not queried.',
  disabled: 'Threat intelligence is turned off on this server, so VirusTotal was not queried.',
  unsupported: 'No VirusTotal lookup applies to this address, so VirusTotal was not queried.',
  rate_limited: 'The VirusTotal lookup was not completed because request limits were reached. Try again later.',
  quota_exceeded: 'The VirusTotal request quota has been used up, so the lookup was not completed. Try again later.',
  auth_failed: 'VirusTotal did not accept this server’s credentials, so the lookup was not completed.',
  timeout: 'VirusTotal did not answer in time, so no threat-intelligence result is available right now.',
  unavailable: 'The VirusTotal lookup could not be completed, so no threat-intelligence result is available right now.',
  error: 'The threat-intelligence check could not be completed because of an internal problem.',
}

function top(status, o = {}) {
  return {
    status, // see THREAT_STATUSES
    reason: o.reason ?? null,
    provider: PROVIDER,
    domainReport: o.domainReport ?? null, // evidence about the registrable domain only
    urlReport: o.urlReport ?? null, // evidence about the exact URL only; a different object from the domain report
    disclosure: { sharedWithProvider: o.sent ?? [], scanRequested: false, note: DISCLOSURE_NOTE },
    checkedAt: o.checkedAt.toISOString(),
    explanation: TOP_EXPLANATION[status],
  }
}

export function internalThreatErrorResult(now = new Date()) {
  return top('error', { reason: 'internal_error', checkedAt: now })
}

// ---------- service ----------

export function createThreatIntel({
  apiKey = '', enabled = true, transport = createVtTransport(), now = () => new Date(),
  timeoutMs = 4000, cacheTtlMs = 6 * HOUR, notFoundTtlMs = 15 * 60_000, maxCacheEntries = 500,
  maxPerMinute = 4, maxPerDay = 500, allowUrlQuery = false,
} = {}) {
  const key = typeof apiKey === 'string' ? apiKey.trim() : ''
  const cache = new Map() // key -> { expires, report }
  const inflight = new Map()
  const recent = []
  let day = { date: '', count: 0 }
  let blocked = { until: 0, status: null }

  // Client-side budget so a busy server stays inside the provider's published limits (4/min, 500/day by default).
  function acquire(t) {
    const date = new Date(t).toISOString().slice(0, 10)
    if (day.date !== date) day = { date, count: 0 }
    while (recent.length && recent[0] <= t - 60_000) recent.shift()
    if (recent.length >= maxPerMinute || day.count >= maxPerDay) return false
    recent.push(t)
    day.count += 1
    return true
  }

  function remember(cacheKey, rep, ttl, t) {
    if (cache.size >= maxCacheEntries) cache.delete(cache.keys().next().value) // oldest first
    cache.set(cacheKey, { expires: t + ttl, report: rep })
  }

  // One provider lookup. Never throws.
  async function fetchReport(kind, queried, cacheKey, path, ctx) {
    const t = now().getTime()
    const hit = cache.get(cacheKey)
    if (hit && hit.expires > t) return { ...hit.report, fromCache: true }
    if (blocked.until > t) return report(kind, blocked.status, { reason: 'provider_backoff', queried })
    if (inflight.has(cacheKey)) return inflight.get(cacheKey)
    const run = (async () => {
      if (!acquire(t)) return report(kind, 'rate_limited', { reason: 'local_rate_limit', queried })
      ctx.sent.push(queried) // counted as disclosed even if the request then fails
      let res
      try {
        res = await transport({ path, apiKey: key, timeoutMs })
      } catch (err) {
        if (err instanceof VtTransportError) {
          return report(kind, err.kind === 'timeout' ? 'timeout' : 'unavailable', { reason: err.kind, queried })
        }
        console.error('Unexpected threat-intelligence transport error:', err?.name) // name only: messages could contain secrets
        return report(kind, 'error', { reason: 'internal_error', queried })
      }
      return interpret(kind, res, queried, cacheKey, t)
    })()
    inflight.set(cacheKey, run)
    try { return await run } finally { inflight.delete(cacheKey) }
  }

  function interpret(kind, res, queried, cacheKey, t) {
    const { status, json, retryAfterSeconds } = res ?? {}
    const code = json?.error?.code
    if (status >= 200 && status < 300) {
      const parsed = parseReport(kind, json, queried, t)
      if (!parsed) return report(kind, 'malformed_response', { reason: 'unexpected_shape', queried })
      const rep = report(kind, 'found', { ...parsed, queried, retrievedAt: new Date(t).toISOString() })
      remember(cacheKey, rep, cacheTtlMs, t)
      return rep
    }
    if (status === 404) {
      const rep = report(kind, 'not_found', { queried, retrievedAt: new Date(t).toISOString() })
      remember(cacheKey, rep, notFoundTtlMs, t)
      return rep
    }
    if (status === 401 || status === 403) {
      blocked = { until: t + 5 * 60_000, status: 'auth_failed' } // do not keep hammering with a rejected key
      return report(kind, 'auth_failed', { reason: status === 403 ? 'forbidden' : 'wrong_credentials', queried })
    }
    if (status === 429) {
      const quota = code === 'QuotaExceededError'
      const wait = Math.min(Math.max(retryAfterSeconds ?? (quota ? 600 : 60), 1), 3600)
      blocked = { until: t + wait * 1000, status: quota ? 'quota_exceeded' : 'rate_limited' }
      return report(kind, blocked.status, { reason: quota ? 'quota_exceeded' : 'too_many_requests', queried })
    }
    if (status === 400) return report(kind, 'error', { reason: 'bad_request', queried })
    if (status >= 500) return report(kind, 'unavailable', { reason: 'provider_error', queried })
    return report(kind, 'error', { reason: 'unexpected_response', queried })
  }

  function domainLookup(hostname, ipVersion, ctx) {
    if (ipVersion) return report('domain', 'unsupported', { reason: 'ip_host' })
    const host = String(hostname).toLowerCase()
    const p = parse(host)
    if (!p.domain || !p.publicSuffix || !p.isIcann || !DOMAIN_RE.test(p.domain)) return report('domain', 'unsupported', { reason: 'invalid_domain' })
    if (parse(host, { allowPrivateDomains: true }).isPrivate) return report('domain', 'unsupported', { reason: 'shared_hosting_suffix' })
    return fetchReport('domain', p.domain, `d:${p.domain}`, `/api/v3/domains/${encodeURIComponent(p.domain)}`, ctx)
  }

  function urlLookup(url, ctx) {
    if (url.username || url.password) return report('url', 'skipped', { reason: 'contains_credentials' })
    if (url.search && !allowUrlQuery) return report('url', 'skipped', { reason: 'contains_query_string' })
    const sendable = new URL(url.href)
    sendable.hash = '' // a fragment never reaches a server anyway
    const href = sendable.href
    if (href.length > MAX_URL_LENGTH) return report('url', 'skipped', { reason: 'url_too_long' })
    const id = Buffer.from(href, 'utf8').toString('base64url') // unpadded base64url, as the API documents
    if (!URL_ID_RE.test(id)) return report('url', 'skipped', { reason: 'url_too_long' })
    return fetchReport('url', href, `u:${id}`, `/api/v3/urls/${id}`, ctx)
  }

  async function lookup({ url, hostname, ipVersion }) {
    const checkedAt = now()
    if (!enabled) return top('disabled', { checkedAt })
    if (!KEY_RE.test(key)) return top('not_configured', { checkedAt, reason: key ? 'invalid_key_format' : 'missing_api_key' })
    const ctx = { sent: [] }
    try {
      const [domainReport, urlReport] = await Promise.all([domainLookup(hostname, ipVersion, ctx), urlLookup(url, ctx)])
      const reps = [domainReport, urlReport]
      const failures = reps.filter((r) => FAILURES.includes(r.status))
      let status
      let reason = null
      if (reps.some((r) => r.status === 'found')) {
        status = 'report_found'
        if (failures.length) reason = 'partial_lookup_failure'
      } else if (!failures.length && reps.some((r) => r.status === 'not_found')) {
        status = 'no_report'
      } else if (failures.length) {
        status = ['auth_failed', 'quota_exceeded', 'rate_limited', 'timeout'].find((s) => failures.some((f) => f.status === s)) ?? (failures.some((f) => f.status === 'error') && failures.every((f) => f.status === 'error') ? 'error' : 'unavailable')
        reason = failures[0].reason
      } else {
        status = 'unsupported'
        reason = reps.find((r) => r.reason)?.reason ?? null
      }
      return top(status, { checkedAt, reason, domainReport, urlReport, sent: ctx.sent })
    } catch {
      return top('error', { checkedAt, reason: 'internal_error', sent: ctx.sent })
    }
  }

  return { lookup }
}
