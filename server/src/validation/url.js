import { isIP } from 'node:net'
import { ApiError } from '../errors.js'

export const MAX_URL_LENGTH = 2048

const UNSUPPORTED_SCHEME = /^(javascript|data|file|ftp|mailto|blob|vbscript|about|tel|sms):/i
const NON_PUBLIC_NAMES = /(^localhost$|\.localhost$|\.local$|\.internal$|\.localdomain$|\.home\.arpa$|\.lan$)/i

const bad = (code, message) => new ApiError(422, code, message)

// ---- IP range checks (so later stages never look up internal addresses) ----
const V4_BLOCKED = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3], // multicast, reserved, broadcast
]
const v4ToInt = (ip) => ip.split('.').reduce((acc, o) => ((acc << 8) | Number(o)) >>> 0, 0)
function isBlockedV4(ip) {
  const n = v4ToInt(ip)
  return V4_BLOCKED.some(([base, bits]) => {
    const mask = (~0 << (32 - bits)) >>> 0
    return ((n & mask) >>> 0) === ((v4ToInt(base) & mask) >>> 0)
  })
}
function v6Groups(ip) {
  const [head, tail] = ip.split('::')
  const h = head ? head.split(':') : []
  const t = tail ? tail.split(':') : []
  const missing = ip.includes('::') ? 8 - h.length - t.length : 0
  return [...h, ...Array(missing).fill('0'), ...t].map((g) => parseInt(g, 16))
}
const embeddedV4 = (hi, lo) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`
function isBlockedV6(ip) {
  const g = v6Groups(ip)
  if (g.slice(0, 6).every((x) => x === 0)) return true // ::, ::1 and ::a.b.c.d
  if ((g[0] & 0xfe00) === 0xfc00) return true // unique local fc00::/7
  if ((g[0] & 0xffc0) === 0xfe80) return true // link-local fe80::/10
  if ((g[0] & 0xff00) === 0xff00) return true // multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true // documentation
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return isBlockedV4(embeddedV4(g[6], g[7])) // IPv4-mapped
  if (g[0] === 0x64 && g[1] === 0xff9b) return isBlockedV4(embeddedV4(g[6], g[7])) // NAT64
  if (g[0] === 0x2002) return isBlockedV4(embeddedV4(g[1], g[2])) // 6to4
  return false
}

// True for any IP that must never be contacted (private, loopback, link-local, reserved).
export function isNonPublicAddress(ip) {
  const version = isIP(ip)
  if (version === 4) return isBlockedV4(ip)
  if (version === 6) return isBlockedV6(ip.toLowerCase())
  return true // not an IP at all: refuse
}

/**
 * Validates untrusted input and returns the parsed URL. Never fetches anything.
 * Throws ApiError (422) with a user-safe message on any problem.
 */
export function validateUrl(input) {
  const raw = input.trim()
  if (!raw) throw bad('invalid_url', 'Enter a website address to analyze.')
  if (raw.length > MAX_URL_LENGTH) throw bad('url_too_long', `The address is too long (limit is ${MAX_URL_LENGTH} characters).`)
  if (/[\s\u0000-\u001f\u007f]/.test(raw)) throw bad('invalid_url', 'The address contains spaces or hidden characters.')
  if (UNSUPPORTED_SCHEME.test(raw)) throw bad('unsupported_protocol', 'Only http:// and https:// addresses can be analyzed.')

  const scheme = raw.match(/^([a-z][a-z0-9+.-]*):\/\//i)
  if (!scheme) throw bad('invalid_url', 'Start the address with http:// or https://.')
  if (!['http', 'https'].includes(scheme[1].toLowerCase()))
    throw bad('unsupported_protocol', 'Only http:// and https:// addresses can be analyzed.')

  let url
  try { url = new URL(raw) } catch { throw bad('invalid_url', "That doesn't look like a valid website address.") }

  const hostname = url.hostname.startsWith('[') ? url.hostname.slice(1, -1) : url.hostname
  if (!hostname) throw bad('invalid_url', "That doesn't look like a valid website address.")

  const ipVersion = isIP(hostname)
  const nonPublic = bad('non_public_host', 'That address points to a private or local network, so it can’t be analyzed.')
  if (ipVersion === 4 && isBlockedV4(hostname)) throw nonPublic
  if (ipVersion === 6 && isBlockedV6(hostname)) throw nonPublic
  if (!ipVersion) {
    if (NON_PUBLIC_NAMES.test(hostname)) throw nonPublic
    if (!hostname.includes('.') || hostname.endsWith('.') || hostname.length > 253)
      throw bad('invalid_url', "That doesn't look like a public website address.")
  }

  // Host exactly as typed (before the URL parser normalizes numeric forms such as 0x7f.1).
  const rawHost = raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0].replace(/^.*@/, '').replace(/:\d*$/, '')
  return { raw, url, hostname, ipVersion, rawHost }
}
