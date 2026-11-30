// Abstract "trust network": a shield surrounded by orbiting signal nodes.
const nodes = [
  [210, 22, 'aqua'], [372, 120, 'mint'], [352, 318, 'aqua'],
  [210, 398, 'mint'], [58, 300, 'aqua'], [46, 128, 'mint'],
  [318, 70, 'aqua'], [100, 360, 'mint'],
]
const chips = [
  { x: 292, y: 168, t: 'Encrypted' },
  { x: 24, y: 214, t: 'Domain checked' },
  { x: 232, y: 336, t: 'No known threats' },
]

export default function ShieldVisual() {
  return (
    <svg viewBox="0 0 420 420" className="h-auto w-full" role="img" aria-label="A shield with a check mark surrounded by connected signal nodes">
      <defs>
        <radialGradient id="glow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#2dd4e6" stopOpacity=".35" />
          <stop offset="60%" stopColor="#8b5cf6" stopOpacity=".12" />
          <stop offset="100%" stopColor="#8b5cf6" stopOpacity="0" />
        </radialGradient>
        <linearGradient id="shield" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#3ddc97" />
          <stop offset="100%" stopColor="#2dd4e6" />
        </linearGradient>
      </defs>
      <circle cx="210" cy="210" r="205" fill="url(#glow)" />
      <g className="animate-spin-slow" style={{ transformOrigin: '210px 210px' }}>
        <circle cx="210" cy="210" r="190" fill="none" stroke="#a5f3fc" strokeOpacity=".18" strokeDasharray="2 7" />
        <circle cx="210" cy="210" r="150" fill="none" stroke="#a5f3fc" strokeOpacity=".25" />
        {nodes.map(([x, y, c], i) => (
          <g key={i}>
            <line x1="210" y1="210" x2={x} y2={y} stroke="#a5f3fc" strokeOpacity=".12" />
            <circle cx={x} cy={y} r="5" fill={c === 'mint' ? '#3ddc97' : '#2dd4e6'} className="animate-pulse-node" style={{ animationDelay: `${i * 0.4}s` }} />
          </g>
        ))}
      </g>
      <circle cx="210" cy="210" r="108" fill="none" stroke="#8b5cf6" strokeOpacity=".4" strokeDasharray="1 9" strokeLinecap="round" strokeWidth="2" className="animate-spin-slower" style={{ transformOrigin: '210px 210px' }} />
      <path d="M210 120 290 150v65c0 47-35 77-80 95-45-18-80-48-80-95v-65z" fill="#1a1040" stroke="url(#shield)" strokeWidth="3" />
      <path d="M210 138 274 162v53c0 36-26 60-64 76-38-16-64-40-64-76v-53z" fill="url(#shield)" fillOpacity=".12" />
      <path d="m180 214 22 22 42-48" fill="none" stroke="url(#shield)" strokeWidth="9" strokeLinecap="round" strokeLinejoin="round" />
      {chips.map((c) => (
        <g key={c.t}>
          <rect x={c.x} y={c.y} width={c.t.length * 7 + 26} height="26" rx="13" fill="#120b2b" fillOpacity=".9" stroke="#a5f3fc" strokeOpacity=".35" />
          <circle cx={c.x + 13} cy={c.y + 13} r="3" fill="#3ddc97" />
          <text x={c.x + 23} y={c.y + 17.5} fontSize="12" fill="#d9d6ee" fontFamily="Instrument Sans, sans-serif">{c.t}</text>
        </g>
      ))}
    </svg>
  )
}
