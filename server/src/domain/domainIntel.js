import { isIP } from 'node:net'
import { parse } from 'tldts'
import { RdapError, createHttpGetJson } from './rdapClient.js'

export const IANA_BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json'
export const RECENT_DAYS = 30 // "recently registered" threshold used only for wording, never for a verdict

const DAY_MS = 86_400_000
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
const DATE_RE = /^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?)?$/i

// ---- dates ----

// Parses an RDAP event date as UTC. Returns null for anything unusable
// (bad format, before 1985 when domains began, or more than a day in the future).
export function parseCreationDate(value, now = new Date()) {
  if (typeof value !== 'string') return null
  let s = value.trim()
  if (!DATE_RE.test(s)) return null
  s = s.replace(' ', 'T')
  if (/T\d/.test(s) && !/(Z|[+-]\d{2}:?\d{2})$/i.test(s)) s += 'Z' // no zone given: treat as UTC, not local time
  const t = Date.parse(s) // date-only ISO strings are UTC by spec
  if (Number.isNaN(t)) return null
  const d = new Date(t)
  if (d.getUTCFullYear() < 1985 || t > now.getTime() + DAY_MS) return null
  return d
}

// Whole UTC calendar days between the creation date and today (UTC).
export function calculateAgeDays(created, now = new Date()) {
  const a = Date.UTC(created.getUTCFullYear(), created.getUTCMonth(), created.getUTCDate())
  const b = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate())
  return Math.max(0, Math.round((b - a) / DAY_MS))
}

// ---- RDAP bootstrap (IANA) ----

// Only https registry endpoints on public hostnames are ever trusted.
function trustedBase(value) {
  try {
    const u = new URL(value)
    if (u.protocol !== 'https:' || u.username || u.password || u.port || u.search || u.hash) return null
    if (isIP(u.hostname.replace(/^\[|\]$/g, '')) || !u.hostname.includes('.')) return null
    return u.href.endsWith('/') ? u.href : `${u.href}/`
  } catch {
    return null
  }
}

function buildBootstrapMap(json) {
  if (!json || !Array.isArray(json.services)) throw new RdapError('malformed_response')
  const map = new Map()
  for (const svc of json.services) {
    if (!Array.isArray(svc) || !Array.isArray(svc[0]) || !Array.isArray(svc[1])) continue
    const base = svc[1].map(trustedBase).find(Boolean)
    if (!base) continue
    for (const tld of svc[0]) if (typeof tld === 'string') map.set(tld.toLowerCase(), base)
  }
  if (map.size === 0) throw new RdapError('malformed_response')
  return map
}

// ---- RDAP response ----

function extractCreation(json, domain, now) {
  if (!json || typeof json !== 'object' || Array.isArray(json) || json.objectClassName !== 'domain')
    throw new RdapError('malformed_response')
  if (typeof json.ldhName === 'string' && json.ldhName.toLowerCase().replace(/\.$/, '') !== domain)
    throw new RdapError('malformed_response') // answer is about a different domain
  if (json.events !== undefined && !Array.isArray(json.events)) throw new RdapError('malformed_response')

  const registrations = (json.events ?? []).filter(
    (e) => e && typeof e === 'object' && typeof e.eventAction === 'string' && e.eventAction.toLowerCase() === 'registration',
  )
  if (!registrations.length) return { date: null, reason: 'no_creation_date' }
  const dates = registrations.map((e) => parseCreationDate(e.eventDate, now)).filter(Boolean)
  if (!dates.length) return { date: null, reason: 'invalid_creation_date' }
  return { date: new Date(Math.min(...dates.map((d) => d.getTime()))), reason: null }
}

// ---- result wording ----

const UNKNOWN_AGE = 'This does not say anything about the website itself.'
const explanations = {
  no_creation_date: 'The registry answered but did not provide a usable registration date, so the domain’s age is unknown. Some registries do not publish dates.',
  invalid_creation_date: 'The registry answered but the registration date it gave could not be used, so the domain’s age is unknown.',
  not_found: 'The registry has no record for this exact domain name. That can mean it is not registered or that the registry’s data is incomplete. It does not by itself show whether the site is safe.',
  rate_limited: `The registry asked us to slow down, so registration details are unavailable right now. Try again later. ${UNKNOWN_AGE}`,
  ip_host: 'Registration data exists for domain names, not for sites addressed by an IP number.',
  shared_hosting_suffix: 'This site sits under a shared hosting domain. Registration data for that platform would not describe who runs this particular site, so it is not shown.',
  no_rdap_server: 'The registry for this domain ending does not publish registration data in a form this tool can query.',
  invalid_domain: 'A registrable domain could not be determined from this address, so no registration lookup was made.',
  timeout: `The registry took too long to answer, so registration details are unavailable right now. ${UNKNOWN_AGE}`,
  network_error: `The registration lookup could not be completed, so details are unavailable right now. ${UNKNOWN_AGE}`,
  default_unavailable: `The registration lookup could not be completed, so details are unavailable right now. ${UNKNOWN_AGE}`,
}

function describeAvailable(date, ageDays, recentlyRegistered) {
  const when = date.toISOString().slice(0, 10)
  const base = `The registry reports this domain was first registered on ${when} (${ageDays} ${ageDays === 1 ? 'day' : 'days'} ago). That shows how long the name has existed. It does not show who runs the site, whether the site is safe, or whether the domain has changed hands since.`
  return recentlyRegistered
    ? `${base} Very new domains are worth extra care, but many legitimate sites are new too, so age alone proves nothing.`
    : base
}

// ---- service ----

export function createDomainIntel({
  getJson = createHttpGetJson(),
  now = () => new Date(),
  bootstrapUrl = IANA_BOOTSTRAP_URL,
  timeoutMs = 4000,
  cacheTtlMs = 60 * 60 * 1000,
  bootstrapTtlMs = 24 * 60 * 60 * 1000,
  maxCacheEntries = 500,
} = {}) {
  let bootstrap = null // { map, expires }
  let bootstrapRetryAt = 0
  let inflight = null
  const cache = new Map() // domain -> { expires, status, date, reason, registry }
  const backoff = new Map() // registry host -> time (ms) until which we do not call it

  async function getBootstrap() {
    const t = now().getTime()
    if (bootstrap && bootstrap.expires > t) return bootstrap.map
    if (bootstrapRetryAt > t) {
      if (bootstrap) return bootstrap.map // stale list is better than none
      throw new RdapError('bootstrap_unavailable')
    }
    inflight ??= (async () => {
      try {
        const map = buildBootstrapMap(await getJson(bootstrapUrl, { timeoutMs }))
        bootstrap = { map, expires: t + bootstrapTtlMs }
        return map
      } catch {
        bootstrapRetryAt = t + 60_000
        if (bootstrap) return bootstrap.map
        throw new RdapError('bootstrap_unavailable')
      } finally {
        inflight = null
      }
    })()
    return inflight
  }

  function result(domain, status, { date = null, reason = null, registry = null } = {}) {
    const current = now()
    const ageDays = date ? calculateAgeDays(date, current) : null
    const recentlyRegistered = date ? ageDays < RECENT_DAYS : null
    const explanation = status === 'available'
      ? describeAvailable(date, ageDays, recentlyRegistered)
      : explanations[reason] ?? explanations.default_unavailable
    return {
      status, // available | no_creation_date | not_found | unsupported | rate_limited | unavailable
      reason, // machine-readable cause when status is not "available"
      registrableDomain: domain,
      creationDate: date ? date.toISOString() : null,
      ageDays, // whole UTC calendar days; null when unknown, never estimated
      recentlyRegistered, // null when unknown
      registry, // hostname of the registry's RDAP server that answered
      checkedAt: current.toISOString(),
      explanation,
    }
  }

  async function lookup(hostname) {
    let domain = null
    try {
      const host = String(hostname).toLowerCase()
      const parsed = parse(host)
      if (parsed.isIp) return result(null, 'unsupported', { reason: 'ip_host' })
      if (!parsed.domain || !parsed.publicSuffix || !parsed.isIcann || !DOMAIN_RE.test(parsed.domain))
        return result(null, 'unsupported', { reason: 'invalid_domain' })
      domain = parsed.domain
      const withPrivate = parse(host, { allowPrivateDomains: true })
      if (withPrivate.isPrivate) return result(withPrivate.domain, 'unsupported', { reason: 'shared_hosting_suffix' })

      const cached = cache.get(domain)
      if (cached && cached.expires > now().getTime())
        return result(domain, cached.status, { date: cached.date, reason: cached.reason, registry: cached.registry })

      let map
      try { map = await getBootstrap() } catch { return result(domain, 'unavailable', { reason: 'bootstrap_unavailable' }) }
      const base = map.get(domain.split('.').pop())
      if (!base) return result(domain, 'unsupported', { reason: 'no_rdap_server' })

      const registry = new URL(base).hostname
      if ((backoff.get(registry) ?? 0) > now().getTime()) return result(domain, 'rate_limited', { reason: 'rate_limited', registry })

      const target = new URL(`domain/${encodeURIComponent(domain)}`, base)
      if (target.hostname !== registry || !target.href.startsWith(base)) return result(domain, 'unavailable', { reason: 'invalid_target' })

      let status, date = null, reason = null
      try {
        const extracted = extractCreation(await getJson(target.href, { timeoutMs }), domain, now())
        date = extracted.date
        reason = extracted.reason
        status = date ? 'available' : 'no_creation_date'
      } catch (err) {
        if (!(err instanceof RdapError)) throw err
        if (err.kind === 'not_found') { status = 'not_found'; reason = 'not_found' }
        else if (err.kind === 'rate_limited') {
          const wait = Math.min(Math.max(err.retryAfterSeconds ?? 60, 1), 300)
          backoff.set(registry, now().getTime() + wait * 1000)
          return result(domain, 'rate_limited', { reason: 'rate_limited', registry })
        } else return result(domain, 'unavailable', { reason: err.kind, registry })
      }

      if (cache.size >= maxCacheEntries) cache.delete(cache.keys().next().value)
      cache.set(domain, { expires: now().getTime() + cacheTtlMs, status, date, reason, registry })
      return result(domain, status, { date, reason, registry })
    } catch (err) {
      console.error('Unexpected domain lookup error:', err?.name) // details stay server-side
      return result(domain, 'unavailable', { reason: 'internal_error' })
    }
  }

  return { lookup }
}
