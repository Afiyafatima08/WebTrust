import { readFileSync } from 'node:fs'

// Minimal .env support with no dependency. Never overrides variables that are already set,
// and never logs values (they may be secrets).
export function parseEnv(text) {
  const out = {}
  for (const line of String(text).split(/\r?\n/)) {
    if (line.trim().startsWith('#')) continue
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/)
    if (!m) continue
    let v = m[2]
    const quoted = v.length >= 2 && ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'")))
    v = quoted ? v.slice(1, -1) : v.replace(/\s+#.*$/, '')
    out[m[1]] = v
  }
  return out
}

export function loadEnvFile(path = new URL('../.env', import.meta.url), env = process.env) {
  let text
  try { text = readFileSync(path, 'utf8') } catch { return 0 } // no .env file is normal
  let count = 0
  for (const [k, v] of Object.entries(parseEnv(text))) {
    if (env[k] === undefined) { env[k] = v; count += 1 }
  }
  return count
}
