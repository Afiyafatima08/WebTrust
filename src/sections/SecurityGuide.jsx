import { ArrowRight } from 'lucide-react'
import { guides } from '../data/content.js'

export default function SecurityGuide() {
  return (
    <section id="security-guide" className="border-y border-white/10 bg-navy-900/60 py-20 sm:py-28">
      <div className="container-page grid gap-12 lg:grid-cols-[.8fr_1.2fr]">
        <div>
          <h2 className="text-3xl font-bold sm:text-4xl">Learn to spot trouble yourself</h2>
          <p className="mt-4 max-w-md leading-relaxed text-mist/80">
            Short, jargon-free guides that explain how risky websites work, so you can recognize the signs even without a scan.
          </p>
          <a href="#security-guide" className="mt-6 inline-flex items-center gap-2 text-sm font-semibold text-mint hover:text-mint-soft">
            Browse all guides <ArrowRight size={16} aria-hidden="true" />
          </a>
        </div>
        <ul className="grid gap-4 sm:grid-cols-2">
          {guides.map(({ icon: Icon, title, text }) => (
            <li key={title}>
              <a href="#security-guide" className="group flex h-full flex-col rounded-2xl border border-white/10 bg-plum-900/70 p-5 transition duration-300 hover:-translate-y-1 hover:border-mint/40">
                <Icon size={22} className="text-aqua" aria-hidden="true" />
                <h3 className="mt-4 text-lg font-semibold leading-snug">{title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-mist/70">{text}</p>
                <span className="mt-auto inline-flex items-center gap-1.5 pt-4 text-sm text-mint opacity-0 transition group-hover:opacity-100 group-focus-visible:opacity-100">
                  Read guide <ArrowRight size={14} aria-hidden="true" />
                </span>
              </a>
            </li>
          ))}
        </ul>
      </div>
    </section>
  )
}
