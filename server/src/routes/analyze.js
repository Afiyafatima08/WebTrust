import express from 'express'
import { ApiError, sendError } from '../errors.js'
import { analyzeUrl } from '../analysis/analyze.js'
import { config } from '../config.js'

const router = express.Router()

const requireJson = (req, res, next) =>
  req.is('application/json') ? next() : sendError(res, 415, 'unsupported_media_type', 'Send the request as JSON (Content-Type: application/json).')

router.post('/', requireJson, express.json({ limit: config.bodyLimit, strict: true }), async (req, res, next) => {
  const body = req.body
  if (!body || typeof body !== 'object' || Array.isArray(body) || !('url' in body))
    return next(new ApiError(400, 'invalid_request', 'The request body must be a JSON object with a "url" field.'))
  if (typeof body.url !== 'string')
    return next(new ApiError(400, 'invalid_request', 'The "url" field must be a string.'))
  try {
    res.json({ ok: true, data: await analyzeUrl(body.url, { domainIntel: req.app.locals.domainIntel, tlsIntel: req.app.locals.tlsIntel, threatIntel: req.app.locals.threatIntel }) })
  } catch (err) {
    next(err)
  }
})

router.all('/', (req, res) => {
  res.setHeader('Allow', 'POST')
  sendError(res, 405, 'method_not_allowed', 'Use POST for this endpoint.')
})

export default router
