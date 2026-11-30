export default function Logo() {
  return (
    <a href="/#home" className="flex items-center gap-2.5" aria-label="WebTrust AI home">
      <svg width="28" height="28" viewBox="0 0 32 32" aria-hidden="true">
        <path d="M16 3 27 7v8c0 7-5 12-11 14C10 27 5 22 5 15V7z" fill="#3ddc97" />
        <path d="m11 16 4 4 7-8" fill="none" stroke="#120b2b" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      <span className="font-display text-lg font-bold tracking-tight text-white">WebTrust AI</span>
    </a>
  )
}
