import express from 'express'
import { ApiError, sendError } from '../errors.js'

const router = express.Router()

router.post('/', express.json({ limit: '16kb', strict: true }), async (req, res, next) => {
  const analysis = req.body?.analysis
  if (!analysis || typeof analysis !== 'object' || Array.isArray(analysis)
    || !Array.isArray(analysis.indicators)
    || !Array.isArray(analysis.observations) || !analysis.coverage || typeof analysis.coverage !== 'object') {
    return next(new ApiError(400, 'invalid_request', 'Send the completed analysis data as an "analysis" field.'))
  }
  try {
    res.json({ ok: true, data: await req.app.locals.geminiExplainer.explain(analysis) })
  } catch (error) {
    next(error)
  }
})

router.all('/', (req, res) => {
  res.setHeader('Allow', 'POST')
  sendError(res, 405, 'method_not_allowed', 'Use POST for this endpoint.')
})

export default router
