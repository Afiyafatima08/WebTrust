import { useEffect, useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import Navbar from '../components/Navbar.jsx'
import LoadingState from '../components/LoadingState.jsx'
import ErrorState from '../components/ErrorState.jsx'
import UrlAnatomy from '../components/UrlAnatomy.jsx'
import AnalysisResults from '../components/AnalysisResults.jsx'
import { analyzeUrl } from '../services/analysisApi.js'
import Footer from '../sections/Footer.jsx'
import { normalizeUrl, splitUrl } from '../utils/url.js'

// status: 'loading' | 'success' | 'rejected' | 'busy' | 'failed'
// The loading list shows only the checks that actually run.
const REAL_STAGES = ['Checking URL structure', 'Checking domain registration']

export default function AnalyzePage() {
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const rawUrl = params.get('url') || ''
  // Dev-only testing aid: /analyze?url=...&preview=loading | error
  const preview = import.meta.env.DEV ? params.get('preview') : null

  const parsed = useMemo(() => normalizeUrl(rawUrl), [rawUrl])
  const href = parsed.url?.href
  const parts = useMemo(() => (parsed.url ? splitUrl(parsed.url) : null), [parsed])

  const [status, setStatus] = useState('loading')
  const [stage, setStage] = useState(0)
  const [attempt, setAttempt] = useState(0)
  const [result, setResult] = useState(null)
  const [apiError, setApiError] = useState(null)

  useEffect(() => {
    if (!href) return undefined
    setStage(0)
    setResult(null)
    setApiError(null)
    if (preview === 'error') { setStatus('failed'); return undefined }
    setStatus('loading')
    if (preview === 'loading') {
      const id = setInterval(() => setStage((s) => (s + 1) % 4), 1600)
      return () => clearInterval(id)
    }
    const controller = new AbortController()
    analyzeUrl(href, { signal: controller.signal })
      .then((data) => { setResult(data); setStatus('success') })
      .catch((err) => {
        if (err.name === 'AbortError') return
        setApiError(err)
        setStatus(err.kind === 'rejected' ? 'rejected' : err.kind === 'busy' ? 'busy' : 'failed')
      })
    return () => controller.abort()
  }, [href, preview, attempt])

  const goHome = () => navigate('/', { state: { focus: true } })
  const retry = () => setAttempt((a) => a + 1)

  let content
  if (!parsed.url) {
    content = (
      <ErrorState
        title="We can't analyze that address"
        text={rawUrl ? "That doesn't look like a website address. Check it and try again." : 'No website address was provided. Enter one to get started.'}
        primary={{ label: 'Try another address', onClick: goHome }}
      />
    )
  } else if (status === 'loading') {
    content = <LoadingState stage={stage} stages={preview === 'loading' ? undefined : REAL_STAGES} />
  } else if (status === 'success' && result) {
    content = <AnalysisResults data={result} onReset={goHome} />
  } else if (status === 'rejected') {
    content = (
      <ErrorState
        title="We can't analyze that address"
        text={apiError?.message || "That doesn't look like a website address. Check it and try again."}
        primary={{ label: 'Try another address', onClick: goHome }}
      />
    )
  } else if (status === 'busy') {
    content = (
      <ErrorState
        title="Please slow down for a moment"
        text={apiError?.message || 'Too many requests were made in a short time. Wait a moment and try again.'}
        primary={{ label: 'Try again', onClick: retry }}
        secondary={{ label: 'Analyze another website', onClick: goHome }}
      />
    )
  } else {
    content = (
      <ErrorState
        title="We couldn't complete the analysis"
        text="Something went wrong while checking this website. Check your connection and try again, or try a different address."
        primary={{ label: 'Try again', onClick: retry }}
        secondary={{ label: 'Analyze another website', onClick: goHome }}
      />
    )
  }

  return (
    <>
      <Navbar />
      <main className="container-page min-h-[70vh] py-12 sm:py-16">
        <div className="mx-auto max-w-2xl animate-rise">
          <h1 className="text-3xl font-bold sm:text-4xl">Website Analysis</h1>
          {parsed.url && (
            <p className="mt-3 break-all rounded-lg border border-white/10 bg-plum-900/60 px-3 py-2 font-mono text-sm text-aqua">{href}</p>
          )}
          {preview && (
            <p className="mt-3 text-sm text-amberx">Developer preview of the “{preview}” state. This is a demonstration, not a real analysis.</p>
          )}
          <div className="mt-6">{content}</div>
          {parts && (
            <div className="mt-6">
              <UrlAnatomy parts={parts} isExample={false} />
            </div>
          )}
        </div>
      </main>
      <Footer />
    </>
  )
}
