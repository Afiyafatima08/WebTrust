import { ApiError, sendError } from './errors.js'

export function securityHeaders(req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff')
  res.setHeader('Cache-Control', 'no-store')
  res.setHeader('Referrer-Policy', 'no-referrer')
  next()
}

// Responds 503 if a request is still unanswered after `ms`.
export function requestTimeout(ms) {
  return (req, res, next) => {
    const timer = setTimeout(() => {
      sendError(res, 503, 'timeout', 'The request took too long. Please try again.')
    }, ms)
    res.on('close', () => clearTimeout(timer))
    next()
  }
}

// Small in-memory fixed-window limiter (per IP). Fine for one server process;
// use a shared store if the API is ever scaled out.
export function rateLimiter({ max, windowMs }) {
  const hits = new Map()
  return (req, res, next) => {
    const now = Date.now()
    if (hits.size > 10_000) for (const [k, v] of hits) if (v.resetAt <= now) hits.delete(k)
    const key = req.ip || 'unknown'
    let entry = hits.get(key)
    if (!entry || entry.resetAt <= now) entry = { count: 0, resetAt: now + windowMs }
    entry.count += 1
    hits.set(key, entry)
    if (entry.count > max) {
      res.setHeader('Retry-After', Math.ceil((entry.resetAt - now) / 1000))
      return sendError(res, 429, 'rate_limited', 'Too many requests. Please wait a moment and try again.')
    }
    next()
  }
}

export function notFound(req, res) {
  sendError(res, 404, 'not_found', 'That endpoint does not exist.')
}

// eslint-disable-next-line no-unused-vars
export function errorHandler(err, req, res, next) {
  if (res.headersSent) return
  if (err instanceof ApiError) return sendError(res, err.status, err.code, err.message)
  if (err.type === 'entity.parse.failed') return sendError(res, 400, 'invalid_json', 'The request body must be valid JSON.')
  if (err.type === 'entity.too.large') return sendError(res, 413, 'payload_too_large', 'The request is too large.')
  if (err.type === 'encoding.unsupported' || err.type === 'charset.unsupported')
    return sendError(res, 415, 'unsupported_media_type', 'Unsupported encoding. Use UTF-8 JSON.')
  console.error(err) // details stay in the server log, never in the response
  sendError(res, 500, 'internal_error', 'Something went wrong on our side. Please try again.')
}
