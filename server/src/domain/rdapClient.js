import https from 'node:https'
import dns from 'node:dns'
import { isNonPublicAddress } from '../validation/url.js'

// kind: timeout | network_error | rate_limited | not_found | server_error |
//       unexpected_redirect | response_too_large | malformed_response | bootstrap_unavailable
export class RdapError extends Error {
  constructor(kind, { retryAfterSeconds } = {}) {
    super(kind)
    this.name = 'RdapError'
    this.kind = kind
    this.retryAfterSeconds = retryAfterSeconds
  }
}

// DNS lookup that refuses to connect to private or reserved addresses, so even a
// misconfigured or hijacked registry hostname cannot reach internal services.
export function createSafeLookup(resolve = dns.lookup) {
  return (hostname, options, callback) => {
    resolve(hostname, { all: true, verbatim: true }, (err, addresses) => {
      if (err) return callback(err)
      if (!addresses?.length || addresses.some((a) => isNonPublicAddress(a.address)))
        return callback(new Error('blocked_address'))
      if (options?.all) return callback(null, addresses)
      callback(null, addresses[0].address, addresses[0].family)
    })
  }
}

// Minimal HTTPS GET for JSON. https only, no redirects, hard deadline,
// response size cap, and a safe DNS lookup.
export function createHttpGetJson({ request = https.request, lookup = createSafeLookup(), maxBytes = 1024 * 1024 } = {}) {
  return function getJson(url, { timeoutMs = 4000 } = {}) {
    return new Promise((resolve, reject) => {
      let u
      try { u = new URL(url) } catch { return reject(new RdapError('network_error')) }
      if (u.protocol !== 'https:') return reject(new RdapError('network_error'))

      let settled = false
      let req
      const finish = (fn, value) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        fn(value)
      }
      const timer = setTimeout(() => { req?.destroy(); finish(reject, new RdapError('timeout')) }, timeoutMs)

      req = request(u, {
        method: 'GET',
        lookup,
        headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': 'WebTrustAI/0.1 (academic project)' },
      }, (res) => {
        const status = res.statusCode
        if (status >= 300 && status < 400) { res.resume(); return finish(reject, new RdapError('unexpected_redirect')) }
        if (status === 429) {
          res.resume()
          const retry = Number.parseInt(res.headers?.['retry-after'], 10)
          return finish(reject, new RdapError('rate_limited', { retryAfterSeconds: Number.isFinite(retry) ? retry : undefined }))
        }
        if (status === 404) { res.resume(); return finish(reject, new RdapError('not_found')) }
        if (status < 200 || status >= 300) { res.resume(); return finish(reject, new RdapError('server_error')) }

        const chunks = []
        let size = 0
        res.on('data', (chunk) => {
          size += chunk.length
          if (size > maxBytes) { req.destroy(); return finish(reject, new RdapError('response_too_large')) }
          chunks.push(chunk)
        })
        res.on('end', () => {
          try { finish(resolve, JSON.parse(Buffer.concat(chunks).toString('utf8'))) }
          catch { finish(reject, new RdapError('malformed_response')) }
        })
        res.on('error', () => finish(reject, new RdapError('network_error')))
      })
      req.on('error', () => finish(reject, new RdapError('network_error')))
      req.end()
    })
  }
}
