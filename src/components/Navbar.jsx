import { useState } from 'react'
import { Menu, X } from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import Logo from './Logo.jsx'
import { navLinks } from '../data/content.js'

export function focusUrlInput() {
  const el = document.getElementById('url-input')
  el?.scrollIntoView({ behavior: 'smooth', block: 'center' })
  setTimeout(() => el?.focus({ preventScroll: true }), 350)
}

export default function Navbar() {
  const [open, setOpen] = useState(false)
  const navigate = useNavigate()
  // On pages without the URL input (e.g. /analyze), go home and focus it there.
  const startAnalysis = () => {
    if (document.getElementById('url-input')) focusUrlInput()
    else navigate('/', { state: { focus: true } })
  }
  return (
    <header className="sticky top-0 z-40 border-b border-white/10 bg-plum-950/70 backdrop-blur-md">
      <nav className="container-page flex h-16 items-center justify-between" aria-label="Main">
        <Logo />
        <ul className="hidden items-center gap-8 md:flex">
          {navLinks.map((l) => (
            <li key={l.href}>
              <a href={l.href} className="text-sm text-mist/80 transition-colors hover:text-white">{l.label}</a>
            </li>
          ))}
        </ul>
        <div className="flex items-center gap-2">
          <button onClick={startAnalysis} className="btn-primary hidden !py-2 sm:inline-flex">Analyze Website</button>
          <button
            className="rounded-lg p-2 text-white md:hidden"
            onClick={() => setOpen((o) => !o)}
            aria-expanded={open}
            aria-label={open ? 'Close menu' : 'Open menu'}
          >
            {open ? <X size={22} /> : <Menu size={22} />}
          </button>
        </div>
      </nav>
      {open && (
        <div className="border-t border-white/10 bg-plum-950/95 md:hidden">
          <ul className="container-page flex flex-col py-3">
            {navLinks.map((l) => (
              <li key={l.href}>
                <a href={l.href} onClick={() => setOpen(false)} className="block py-3 text-mist hover:text-white">{l.label}</a>
              </li>
            ))}
            <li className="pt-2 pb-2">
              <button onClick={() => { setOpen(false); startAnalysis() }} className="btn-primary w-full">Analyze Website</button>
            </li>
          </ul>
        </div>
      )}
    </header>
  )
}
