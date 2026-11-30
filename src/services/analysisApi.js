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
