/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        plum: { 950: '#120b2b', 900: '#1a1040', 800: '#241657', 700: '#32207a' },
        navy: { 900: '#0b1633', 800: '#112150' },
        mint: { DEFAULT: '#3ddc97', soft: '#a7f3d0' },
        aqua: { DEFAULT: '#2dd4e6', soft: '#a5f3fc' },
        amberx: '#f5b942',
        mist: '#d9d6ee',
      },
      fontFamily: {
        display: ['"Bricolage Grotesque"', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        sans: ['"Instrument Sans"', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      keyframes: {
        spinSlow: { to: { transform: 'rotate(360deg)' } },
        pulseNode: { '0%,100%': { opacity: '.55' }, '50%': { opacity: '1' } },
        rise: { from: { opacity: '0', transform: 'translateY(14px)' }, to: { opacity: '1', transform: 'none' } },
      },
      animation: {
        'spin-slow': 'spinSlow 90s linear infinite',
        'spin-slower': 'spinSlow 140s linear infinite reverse',
        'pulse-node': 'pulseNode 3.2s ease-in-out infinite',
        rise: 'rise .7s cubic-bezier(.2,.7,.2,1) both',
      },
    },
  },
  plugins: [],
}
