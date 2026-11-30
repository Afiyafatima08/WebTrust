import { useEffect } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import Navbar, { focusUrlInput } from '../components/Navbar.jsx'
import Hero from '../sections/Hero.jsx'
import Capabilities from '../sections/Capabilities.jsx'
import HowItWorks from '../sections/HowItWorks.jsx'
import SecurityGuide from '../sections/SecurityGuide.jsx'
import About from '../sections/About.jsx'
import Footer from '../sections/Footer.jsx'

export default function HomePage() {
  const navigate = useNavigate()
  const location = useLocation()

  // Arriving from the analysis page with "try another address" focuses the input.
  useEffect(() => {
    if (location.state?.focus) focusUrlInput()
  }, [location.state])

  const handleAnalyze = (url) =>
    navigate({ pathname: '/analyze', search: `?${new URLSearchParams({ url })}` })

  return (
    <>
      <Navbar />
      <main>
        <Hero onAnalyze={handleAnalyze} />
        <Capabilities />
        <HowItWorks />
        <SecurityGuide />
        <About />
      </main>
      <Footer />
    </>
  )
}
