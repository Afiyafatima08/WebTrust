import express from 'express'
import analyzeRouter from './routes/analyze.js'
import { config, threatOptionsFromEnv } from './config.js'
import { createDomainIntel } from './domain/domainIntel.js'
import { createTlsIntel } from './tls/tlsIntel.js'
import { createThreatIntel } from './threat/virusTotal.js'
import { errorHandler, notFound, rateLimiter, requestTimeout, securityHeaders } from './middleware.js'

export function createApp(options = {}) {
  const { rateLimit = config.rateLimit, requestTimeoutMs = config.requestTimeoutMs, domainIntel = createDomainIntel(), tlsIntel = createTlsIntel({ enabled: config.tlsCheckEnabled }), threatIntel = createThreatIntel(threatOptionsFromEnv()) } = options
  const app = express()
  app.locals.domainIntel = domainIntel // injectable so tests never touch real registries
  app.locals.tlsIntel = tlsIntel // injectable so tests never open real connections
  app.locals.threatIntel = threatIntel // injectable so tests never call VirusTotal or use a real key
  app.disable('x-powered-by')
  app.use(securityHeaders)
  app.use(requestTimeout(requestTimeoutMs))
  app.use('/api', rateLimiter(rateLimit))
  app.get('/api/health', (req, res) => res.json({ ok: true }))
  app.use('/api/analyze', analyzeRouter)
  app.use(notFound)
  app.use(errorHandler)
  return app
}
