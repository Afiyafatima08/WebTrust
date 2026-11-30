import tls from 'node:tls'
import dns from 'node:dns'
import { parse } from 'tldts'
import { isNonPublicAddress } from '../validation/url.js'

// TLS certificate inspection.
//
// Safety model (this is the only code that opens a connection to the submitted host):
//  * Port is fixed at 443. The URL's scheme and port are never used as a connection target.
//  * The hostname is resolved here and EVERY resolved address must be public; if any is not,
//    nothing is contacted. We then connect to a validated IP address (not the name), so a second DNS
//    answer cannot redirect us (no DNS rebinding / check-then-use gap). The original hostname is passed as
//    SNI/servername, and Node verifies the certificate chain and hostname against it.
//  * Verification is always enforced (rejectUnauthorized: true). We never disable it to read a certificate.
//  * No HTTP is spoken: the socket is closed right after the handshake. No page is requested, no redirects exist.
//  * Hard limits: per-attempt timeout, overall deadline, at most 3 addresses, bounded concurrency.

export const TLS_PORT = 443
const MAX_ADDRESSES = 3
const DAY_MS = 86_400_000
const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

// Every status the module can return.
export const TLS_STATUSES = [
  'valid', 'expired', 'not_yet_valid', 'hostname_mismatch', 'untrusted_chain', 'invalid_certificate',
  'unsupported', 'blocked_destination', 'dns_failure', 'connection_failed', 'timeout', 'skipped', 'error',
]

// ---------- certificate parsing ----------

const clean = (v) => {
  if (Array.isArray(v)) v = v[0]
  return typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 200) || null : null
}

// "Jan  1 00:00:00 2020 GMT" -> Date (UTC); anything else -> null.
export function parseCertDate(value) {
  const m = typeof value === 'string' && value.trim().match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\s+GMT$/)
  if (!m) return null
  const mon = MONTHS.indexOf(m[1])
  const [day, h, mi, s, y] = [m[2], m[3], m[4], m[5], m[6]].map(Number)
  if (mon < 0 || h > 23 || mi > 59 || s > 59) return null
  const d = new Date(Date.UTC(y, mon, day, h, mi, s))
  return d.getUTCFullYear() === y && d.getUTCMonth() === mon && d.getUTCDate() === day ? d : null
}

const utcDay = (d) => Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate())

// Validity state from the actual certificate dates. daysUntilExpiration is a UTC calendar-day difference
// (negative once past), so expirationStatus, which compares exact instants, is the definitive state.
export function describeValidity(validFrom, validTo, now) {
  const days = validTo ? Math.round((utcDay(validTo) - utcDay(now)) / DAY_MS) : null
  if (validTo && now.getTime() > validTo.getTime()) return { state: 'expired', days }
  if (validFrom && now.getTime() < validFrom.getTime()) return { state: 'not_yet_valid', days }
  return { state: validFrom && validTo ? 'valid' : 'unknown', days }
}

function nameParts(o) {
  if (!o || typeof o !== 'object') return null
  const parts = { commonName: clean(o.CN), organization: clean(o.O), country: clean(o.C) }
  return Object.values(parts).some(Boolean) ? parts : null
}

// Reads only the fields we report; every one may be missing.
function extractCertificate(cert) {
  if (!cert || typeof cert !== 'object') return null
  const validFrom = parseCertDate(cert.valid_from)
  const validTo = parseCertDate(cert.valid_to)
  const issuer = nameParts(cert.issuer)
  const names = typeof cert.subjectaltname === 'string'
    ? cert.subjectaltname.split(',').map((s) => s.trim()).filter((s) => s.startsWith('DNS:')).map((s) => clean(s.slice(4))).filter(Boolean).slice(0, 10)
    : []
  if (!validFrom && !validTo && !issuer && !names.length && !nameParts(cert.subject)) return null
  return { issuer, validFrom, validTo, names }
}

// ---------- results ----------

const LIMIT = 'A certificate does not show that a site is legitimate, safe or who operates it. Only port 443 was checked and no web page was requested.'
const EXPLAIN = {
  expired: 'The certificate this host presented has expired, so browsers would warn visitors. Its details are not shown because verification rejected it.',
  not_yet_valid: 'The certificate this host presented is not valid yet, so browsers would warn visitors. Its details are not shown because verification rejected it.',
  hostname_mismatch: 'The certificate comes from a trusted authority but was issued for other names and does not cover this host, so browsers would warn visitors.',
  untrusted_chain: 'The certificate could not be traced to a trusted certificate authority (for example it is self-signed or issued by an unknown authority), so browsers would warn visitors.',
  invalid_certificate: {
    certificate_unreadable: 'A secure connection was made but the certificate details could not be read.',
    verification_not_confirmed: 'A certificate was received but it did not pass the standard verification checks.',
    default: 'The certificate failed standard verification, so browsers would warn visitors.',
  },
  unsupported: {
    ip_host: 'Certificate checks are made for domain names, not for sites addressed by an IP number.',
    shared_hosting_suffix: 'This site sits under a shared hosting domain. The certificate belongs to that platform and would not describe this particular site, so it was not checked.',
    default: 'A certificate check does not apply to this address, so nothing was checked.',
  },
  blocked_destination: 'The host name resolves to a non-public network address, so no connection was made.',
  dns_failure: {
    not_found: 'The host name could not be found, so no certificate could be checked.',
    no_addresses: 'The host name has no usable addresses, so no certificate could be checked.',
    dns_timeout: 'Looking up the host name took too long, so no certificate could be checked.',
    default: 'The host name could not be looked up, so no certificate could be checked.',
  },
  connection_failed: {
    connection_refused: 'The server refused a secure connection on port 443, so no certificate could be checked.',
    connection_reset: 'The server closed the connection before a certificate was received.',
    host_unreachable: 'The server could not be reached on port 443, so no certificate could be checked.',
    tls_handshake_failed: 'The server did not complete a secure (TLS) handshake on port 443. It may not offer HTTPS or may use outdated settings.',
    default: 'A secure connection could not be made, so no certificate could be checked.',
  },
  timeout: 'The server did not respond in time, so no certificate could be checked.',
  skipped: { disabled: 'The certificate check is turned off on this server.', busy: 'The certificate check was skipped because the server is busy. Try again later.', default: 'The certificate check was skipped.' },
  error: 'The certificate check could not be completed because of an internal problem.',
}
const pick = (entry, reason) => (typeof entry === 'string' ? entry : entry[reason] ?? entry.default)

function describeValid(certificate) {
  const ends = certificate.validTo ? certificate.validTo.slice(0, 10) : null // already an ISO string
  const when = ends
    ? `It is valid until ${ends} (${certificate.daysUntilExpiration} ${Math.abs(certificate.daysUntilExpiration) === 1 ? 'day' : 'days'} from today, counted in UTC calendar days).`
    : 'Its validity dates were not available, so how long it remains valid is unknown.'
  return `The server presented a certificate that passed standard checks: it chains to a trusted authority and covers this host name, so the connection is encrypted. ${when} ${LIMIT}`
}

function build(status, ctx, o = {}) {
  const { host, checkedAt } = ctx
  const certificate = o.certificate
    ? {
        issuer: o.certificate.issuer,
        validFrom: o.certificate.validFrom ? o.certificate.validFrom.toISOString() : null,
        validTo: o.certificate.validTo ? o.certificate.validTo.toISOString() : null,
        daysUntilExpiration: o.certificate.daysUntilExpiration ?? null,
        expirationStatus: o.certificate.expirationStatus ?? 'unknown',
        names: o.certificate.names ?? [],
      }
    : null
  const reason = o.reason ?? null
  const base = EXPLAIN[status]
  const explanation = status === 'valid' ? describeValid(certificate)
    : `${base === undefined ? '' : pick(base, reason)}${['expired', 'not_yet_valid', 'hostname_mismatch', 'untrusted_chain', 'invalid_certificate'].includes(status) ? ` ${LIMIT}` : ''}`
  return {
    status, // see TLS_STATUSES
    reason, // machine-readable detail for non-valid statuses
    hostname: o.hostname === undefined ? host : o.hostname, // the validated host name checked, never an IP
    port: TLS_PORT,
    connectionAttempted: Boolean(o.attempted), // a connection to the host was opened (or tried)
    connectionEstablished: o.established ?? null, // a TLS server answered and presented a certificate (null: not attempted)
    chainVerified: o.chainVerified ?? null, // standard chain verification passed (null: unknown or not attempted)
    hostnameMatches: o.hostnameMatches ?? null,
    protocol: o.protocol ?? null,
    certificate, // null unless verified details are available
    checkedAt: checkedAt.toISOString(),
    explanation: explanation.trim(),
  }
}

export function internalErrorResult(host = null, now = new Date()) {
  return build('error', { host, checkedAt: now }, { reason: 'internal_error' })
}

// ---------- error classification ----------

const CODE_STATUS = {
  CERT_HAS_EXPIRED: 'expired',
  CERT_NOT_YET_VALID: 'not_yet_valid',
  ERR_TLS_CERT_ALTNAME_INVALID: 'hostname_mismatch',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'untrusted_chain',
  SELF_SIGNED_CERT_IN_CHAIN: 'untrusted_chain',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'untrusted_chain',
  UNABLE_TO_GET_ISSUER_CERT: 'untrusted_chain',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'untrusted_chain',
  CERT_UNTRUSTED: 'untrusted_chain',
}
const CERT_ERROR_RE = /^(CERT_|X509_|UNABLE_TO_|DEPTH_ZERO|SELF_SIGNED|ERR_TLS_CERT|EE_KEY|CA_KEY|CA_MD|INVALID_|PATH_LENGTH|HOSTNAME_MISMATCH|IP_ADDRESS_MISMATCH|ERR_SSL_CERT)/
const certStatus = (code) => CODE_STATUS[code] ?? (CERT_ERROR_RE.test(code ?? '') ? 'invalid_certificate' : null)

function failureReason(code) {
  if (code === 'ECONNREFUSED') return 'connection_refused'
  if (code === 'ECONNRESET' || code === 'EPIPE') return 'connection_reset'
  if (['EHOSTUNREACH', 'ENETUNREACH', 'EADDRNOTAVAIL', 'ENETDOWN'].includes(code)) return 'host_unreachable'
  if (code === 'EPROTO' || /^ERR_SSL/.test(code ?? '') || /^ERR_TLS/.test(code ?? '')) return 'tls_handshake_failed'
  return 'connection_error'
}

const withTimeout = (promise, ms) => new Promise((resolve, reject) => {
  const t = setTimeout(() => reject(Object.assign(new Error('timeout'), { code: 'dns_timeout' })), ms)
  Promise.resolve(promise).then((v) => { clearTimeout(t); resolve(v) }, (e) => { clearTimeout(t); reject(e) })
})

const defaultResolve = (host) => dns.promises.lookup(host, { all: true, verbatim: true })

// ---------- service ----------

export function createTlsIntel({
  resolve = defaultResolve,
  connect = tls.connect, // tls.connect-compatible; tests inject a wrapper that points at a local server
  now = () => new Date(),
  enabled = true,
  dnsTimeoutMs = 2000,
  connectTimeoutMs = 3000,
  overallTimeoutMs = 6000,
  maxConcurrent = 10,
} = {}) {
  let active = 0

  // One connection attempt to one validated address. Resolves (never rejects) with a plain outcome object.
  function attempt(address, host, sockets) {
    return new Promise((done) => {
      let finished = false
      let socket
      const finish = (outcome) => {
        if (finished) return
        finished = true
        clearTimeout(timer)
        if (socket) { sockets.delete(socket); try { socket.destroy() } catch { /* already closed */ } }
        done(outcome)
      }
      const timer = setTimeout(() => finish({ type: 'timeout' }), connectTimeoutMs)
      try {
        socket = connect({ host: address, port: TLS_PORT, servername: host, rejectUnauthorized: true })
      } catch {
        return finish({ type: 'error', code: 'EINVAL' })
      }
      sockets.add(socket)
      socket.once('secureConnect', () => {
        let cert = null
        try { cert = socket.getPeerCertificate(false) } catch { /* leave null */ }
        finish({ type: 'secure', cert, protocol: socket.getProtocol?.() ?? null, authorized: socket.authorized })
      })
      socket.once('error', (err) => finish({ type: 'error', code: err?.code, cert: err?.cert }))
    })
  }

  async function inspect(hostname) {
    const checkedAt = now()
    const host = String(hostname ?? '').toLowerCase()
    const ctx = { host, checkedAt }
    const result = (status, o) => build(status, ctx, o)

    if (!enabled) return result('skipped', { reason: 'disabled' })

    const parsed = parse(host)
    if (parsed.isIp) return result('unsupported', { reason: 'ip_host', hostname: null })
    if (!HOST_RE.test(host) || !parsed.domain || !parsed.publicSuffix) return result('unsupported', { reason: 'invalid_domain', hostname: null })
    if (parse(host, { allowPrivateDomains: true }).isPrivate) return result('unsupported', { reason: 'shared_hosting_suffix' })

    if (active >= maxConcurrent) return result('skipped', { reason: 'busy' })
    active += 1

    const sockets = new Set()
    const state = { attempted: false }
    let deadlineTimer
    const deadline = new Promise((resolveDeadline) => {
      deadlineTimer = setTimeout(() => {
        for (const s of sockets) { try { s.destroy() } catch { /* ignore */ } }
        resolveDeadline(result('timeout', { reason: 'overall_deadline', attempted: state.attempted }))
      }, overallTimeoutMs)
    })

    async function work() {
      let addresses
      try {
        addresses = await withTimeout(resolve(host), dnsTimeoutMs)
      } catch (err) {
        const reason = err?.code === 'dns_timeout' ? 'dns_timeout' : ['ENOTFOUND', 'ENODATA'].includes(err?.code) ? 'not_found' : 'dns_error'
        return result('dns_failure', { reason })
      }
      const list = [...new Map((Array.isArray(addresses) ? addresses : [])
        .filter((a) => a && typeof a.address === 'string').map((a) => [a.address, a])).values()]
      if (!list.length) return result('dns_failure', { reason: 'no_addresses' })
      // One unsafe address is enough to refuse the whole host: we never "pick the safe one".
      if (list.some((a) => isNonPublicAddress(a.address))) return result('blocked_destination', { reason: 'non_public_address' })

      let last = null
      for (const a of list.slice(0, MAX_ADDRESSES)) {
        state.attempted = true
        const out = await attempt(a.address, host, sockets)
        if (out.type === 'secure') return fromSecure(out)
        if (out.type === 'error' && certStatus(out.code)) return fromCertError(out)
        last = out
      }
      if (last.type === 'timeout') return result('timeout', { reason: 'connect_timeout', attempted: true, established: false })
      return result('connection_failed', { reason: failureReason(last.code), attempted: true, established: false })
    }

    function fromSecure(out) {
      const base = { attempted: true, established: true, protocol: out.protocol }
      if (out.authorized !== true) return result('invalid_certificate', { ...base, reason: 'verification_not_confirmed', chainVerified: false })
      const info = extractCertificate(out.cert)
      const verified = { ...base, chainVerified: true, hostnameMatches: true }
      if (!info) return result('invalid_certificate', { ...verified, reason: 'certificate_unreadable' })
      const v = describeValidity(info.validFrom, info.validTo, now())
      const certificate = { ...info, daysUntilExpiration: v.days, expirationStatus: v.state }
      if (v.state === 'expired') return result('expired', { ...verified, reason: 'dates_indicate_expired', certificate })
      if (v.state === 'not_yet_valid') return result('not_yet_valid', { ...verified, reason: 'dates_indicate_not_yet_valid', certificate })
      return result('valid', { ...verified, certificate })
    }

    function fromCertError(out) {
      const status = certStatus(out.code)
      const base = { attempted: true, established: true, reason: out.code?.toLowerCase().slice(0, 60) }
      if (status === 'hostname_mismatch') {
        // Node checks the chain first, so reaching the name check means the chain was trusted.
        const info = extractCertificate(out.cert)
        const certificate = info ? { ...info, ...(() => { const v = describeValidity(info.validFrom, info.validTo, now()); return { daysUntilExpiration: v.days, expirationStatus: v.state } })() } : null
        return result(status, { ...base, reason: 'hostname_mismatch', chainVerified: true, hostnameMatches: false, certificate })
      }
      const reason = status === 'untrusted_chain' ? 'untrusted_chain' : status === 'invalid_certificate' ? 'verification_failed' : status
      return result(status, { ...base, reason, chainVerified: false })
    }

    try {
      return await Promise.race([work(), deadline])
    } catch {
      return result('error', { reason: 'internal_error', attempted: state.attempted })
    } finally {
      clearTimeout(deadlineTimer)
      active -= 1
    }
  }

  return { inspect }
}
