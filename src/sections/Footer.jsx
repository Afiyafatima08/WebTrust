import Logo from '../components/Logo.jsx'

export default function Footer() {
  return (
    <footer className="border-t border-white/10 py-8">
      <div className="container-page flex flex-col items-start justify-between gap-3 text-sm text-mist/60 sm:flex-row sm:items-center">
        <Logo />
        <p>Prototype. Only URL-structure checks are available so far.</p>
      </div>
    </footer>
  )
}
