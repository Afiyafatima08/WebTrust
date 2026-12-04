// All settings come from environment variables with safe defaults.
// No API keys are needed in this stage. Later keys belong in server/.env only.
export const config = {
  port: Number(process.env.PORT) || 3001,
  host: process.env.HOST || '127.0.0.1', // loopback only: not reachable from the network
  bodyLimit: '4kb',
  requestTimeoutMs: 10_000,
  tlsCheckEnabled: process.env.TLS_CHECK !== 'off', // TLS_CHECK=off disables outbound certificate checks
  rateLimit: { max: Number(process.env.RATE_LIMIT_MAX) || 60, windowMs: 60_000 },
}

// Read at call time (not import time) and never stored on `config`, so the key can not leak through it.
export function threatOptionsFromEnv(env = process.env) {
  return {
    apiKey: env.VIRUSTOTAL_API_KEY ?? '',
    enabled: env.THREAT_INTEL !== 'off',
    allowUrlQuery: env.VIRUSTOTAL_ALLOW_URL_QUERY === 'true',
    maxPerMinute: Number(env.VIRUSTOTAL_MAX_PER_MINUTE) || 4, // VirusTotal public API: 4/min
    maxPerDay: Number(env.VIRUSTOTAL_MAX_PER_DAY) || 500, // VirusTotal public API: 500/day
  }
}

export function geminiOptionsFromEnv(env = process.env) {
  return {
    apiKey: env.GEMINI_API_KEY ?? '',
    model: env.GEMINI_MODEL || 'gemini-3.8-flash',
  }
}
