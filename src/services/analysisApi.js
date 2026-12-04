// The only place the frontend talks to the backend. In development Vite proxies
// /api to the Express server; in production /api must be routed to it.

export class AnalysisError extends Error {
  // kind: 'rejected' (the address can't be analyzed, message is user-safe)
  //       'busy' (rate limited) | 'unavailable' (network, timeout, server or bad response)
  constructor(kind, message, code) {
    super(message)
    this.name = 'AnalysisError'
    this.kind = kind
    this.code = code
  }
}

const UNAVAILABLE = 'We could not reach the analysis service. Check your connection and try again.'

export async function analyzeUrl(url, { signal, timeoutMs = 15000 } = {}) {
  const controller = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => { timedOut = true; controller.abort() }, timeoutMs)
  const onAbort = () => controller.abort()
  signal?.addEventListener('abort', onAbort)

  try {
    let res
    try {
      res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
        signal: controller.signal,
      })
    } catch (err) {
      if (signal?.aborted) throw err // caller cancelled: let it through as an AbortError
      throw new AnalysisError('unavailable', timedOut ? 'The analysis took too long.' : UNAVAILABLE, timedOut ? 'timeout' : 'network')
    }

    let json = null
    try { json = await res.json() } catch { /* not JSON (e.g. proxy error page) */ }

    if (res.ok && json?.ok && json.data) return json.data
    const apiError = json?.error
    if (res.status === 429) throw new AnalysisError('busy', apiError?.message, apiError?.code)
    if (res.status >= 400 && res.status < 500 && apiError?.message)
      throw new AnalysisError('rejected', apiError.message, apiError.code)
    throw new AnalysisError('unavailable', UNAVAILABLE, apiError?.code || `http_${res.status}`)
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', onAbort)
  }
}

function explanationInput(data) {
  const short = (value, limit = 500) => String(value ?? '').slice(0, limit)
  return {
    observations: (data.observations ?? []).filter((o) => o.id !== 'path').slice(0, 20).map((o) => ({ label: short(o.label, 80), value: short(o.value, 300) })),
    indicators: (data.indicators ?? []).slice(0, 15).map((i) => ({
      severity: short(i.severity, 20), title: short(i.title, 150), whatWasFound: short(i.whatWasFound),
      whyItMatters: short(i.whyItMatters), whatToDo: short(i.whatToDo),
    })),
    domainIntelligence: data.domainIntelligence && {
      status: short(data.domainIntelligence.status, 40), registrableDomain: short(data.domainIntelligence.registrableDomain, 253),
      creationDate: short(data.domainIntelligence.creationDate, 40), explanation: short(data.domainIntelligence.explanation),
    },
    tlsIntelligence: data.tlsIntelligence && {
      status: short(data.tlsIntelligence.status, 40), certificate: {
        validFrom: short(data.tlsIntelligence.certificate?.validFrom, 40), validTo: short(data.tlsIntelligence.certificate?.validTo, 40),
      }, explanation: short(data.tlsIntelligence.explanation),
    },
    threatIntelligence: data.threatIntelligence && {
      status: short(data.threatIntelligence.status, 40), explanation: short(data.threatIntelligence.explanation),
    },
    coverage: {
      performed: (data.coverage?.performed ?? []).slice(0, 20).map((c) => ({ label: short(c.label, 100), outcome: short(c.outcome, 60) })),
      notPerformed: (data.coverage?.notPerformed ?? []).slice(0, 20).map((c) => ({ label: short(c.label, 100), status: short(c.status, 60), reason: short(c.reason, 200) })),
    },
  }
}

export async function explainAnalysis(data, { signal, timeoutMs = 20000 } = {}) {
  const controller = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => { timedOut = true; controller.abort() }, timeoutMs)
  const onAbort = () => controller.abort()
  signal?.addEventListener('abort', onAbort)
  try {
    let res
    try {
      res = await fetch('/api/explain', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ analysis: explanationInput(data) }), signal: controller.signal,
      })
    } catch (err) {
      if (signal?.aborted) throw err
      throw new AnalysisError('unavailable', timedOut ? 'The explanation took too long.' : 'We could not reach the explanation service.', timedOut ? 'timeout' : 'network')
    }
    let json = null
    try { json = await res.json() } catch { /* use the safe fallback below */ }
    if (res.ok && json?.ok && json.data) return json.data
    const apiError = json?.error
    if (res.status === 429) throw new AnalysisError('busy', apiError?.message || 'The AI service is busy. Try again shortly.', apiError?.code)
    if (apiError?.message) throw new AnalysisError('unavailable', apiError.message, apiError.code)
    throw new AnalysisError('unavailable', 'The explanation service could not complete the request.', `http_${res.status}`)
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', onAbort)
  }
}
