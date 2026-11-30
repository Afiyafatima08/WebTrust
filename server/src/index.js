import './loadEnv.js' // must stay first: applies server/.env before configuration is read
import { createApp } from './app.js'
import { config, threatOptionsFromEnv } from './config.js'

const server = createApp().listen(config.port, config.host, () => {
  console.log(`WebTrust AI API listening on http://${config.host}:${config.port}`)
})
const threat = threatOptionsFromEnv()
console.log(`Threat intelligence (VirusTotal): ${!threat.enabled ? 'turned off' : threat.apiKey.trim() ? 'API key configured' : 'not configured (set VIRUSTOTAL_API_KEY to enable)'}`)
server.requestTimeout = 10_000
server.headersTimeout = 10_000
server.keepAliveTimeout = 5_000
server.on('error', (err) => {
  console.error(err.code === 'EADDRINUSE' ? `Port ${config.port} is already in use. Set PORT to another value.` : err)
  process.exit(1)
})
