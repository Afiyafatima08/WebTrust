import { useMemo, useState } from 'react'
import UrlForm from '../components/UrlForm.jsx'
import UrlAnatomy from '../components/UrlAnatomy.jsx'
import ShieldVisual from '../assets/ShieldVisual.jsx'
import { normalizeUrl, splitUrl } from '../utils/url.js'

const EXAMPLE = 'https://login.example.com/account'

export default function Hero({ onAnalyze }) {
  const [value, setValue] = useState('')
  const [error, setError] = useState(null)

  // Live breakdown of whatever is typed; falls back to an example address.
  const { parts, isExample } = useMemo(() => {
    const typed = normalizeUrl(value)
    if (typed.url) return { parts: splitUrl(typed.url), isExample: false }
    return { parts: splitUrl(new URL(EXAMPLE)), isExample: true }
  }, [value])

  const handleChange = (v) => { setValue(v); setError(null) }

  const handleSubmit = () => {
    const result = normalizeUrl(value)
    if (result.error) { setError(result.error); return }
    setError(null)
    onAnalyze?.(result.url.href)
  }

  return (
    <section id="home" className="relative overflow-hidden">
      <div aria-hidden="true" className="pointer-events-none absolute -left-40 top-10 h-96 w-96 rounded-full bg-violet-600/20 blur-3xl" />
      <div aria-hidden="true" className="pointer-events-none absolute -right-32 top-40 h-96 w-96 rounded-full bg-aqua/10 blur-3xl" />
      <div className="container-page relative grid items-center gap-12 pb-16 pt-14 sm:pt-20 lg:grid-cols-[1.1fr_.9fr] lg:pb-24">
        <div className="animate-rise">
          <h1 className="text-[2.6rem] font-bold leading-[1.02] sm:text-6xl lg:text-[4.25rem]">
            Know Before You Trust a Website.
          </h1>
          <p className="mt-5 max-w-xl text-lg leading-relaxed text-mist/85">
            Analyze a website's security, domain signals, and threat indicators before you interact with it.
          </p>
          <div className="mt-8 max-w-xl">
            <UrlForm value={value} onChange={handleChange} onSubmit={handleSubmit} error={error} />
          </div>
          <div className="mt-6 max-w-xl animate-rise [animation-delay:.15s]">
            <UrlAnatomy parts={parts} isExample={isExample} />
          </div>
        </div>
        <div className="mx-auto w-full max-w-md animate-rise [animation-delay:.1s] lg:max-w-none">
          <ShieldVisual />
        </div>
      </div>
    </section>
  )
}
