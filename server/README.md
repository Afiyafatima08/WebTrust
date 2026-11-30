# WebTrust AI server

Express API. `POST /api/analyze` returns URL-structure findings plus separate `domainIntelligence` (RDAP),
`tlsIntelligence` (certificate) and `threatIntelligence` (VirusTotal) blocks. There is no score or verdict.

## Run

```powershell
cd server
npm install
npm run dev        # http://127.0.0.1:3001
npm test
```

## Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | none | VirusTotal API key. Without it the threat check reports `not_configured`. |
| `THREAT_INTEL` | on | `off` disables the VirusTotal lookup. |
| `VIRUSTOTAL_MAX_PER_MINUTE` | 4 | Client-side budget (VirusTotal public API: 4/minute). |
| `VIRUSTOTAL_MAX_PER_DAY` | 500 | Client-side budget (public API: 500/day). |
| `VIRUSTOTAL_ALLOW_URL_QUERY` | false | `true` also sends URLs that contain a query string. |
| `TLS_CHECK` | on | `off` disables outbound certificate checks. |
| `PORT`, `HOST` | 3001, 127.0.0.1 | Listen address. |

### Setting the VirusTotal key on Windows

Option 1, for the current PowerShell window only (nothing is saved to disk):

```powershell
$env:VIRUSTOTAL_API_KEY = Read-Host "VirusTotal API key"
npm run dev
```

Option 2, a git-ignored `.env` file in `server/`:

```powershell
Copy-Item .env.example .env
notepad .env        # paste your key after VIRUSTOTAL_API_KEY=
npm run dev
```

Variables already set in the shell win over `.env`. Never commit `.env`, never put the key in frontend code.
The key is only sent in the `x-apikey` header to `www.virustotal.com`, and is never returned or logged.
The automated tests use fake keys and a stubbed transport, and never read `.env`.

## Privacy: what VirusTotal receives

Each analysis can send VirusTotal (1) the registrable domain and (2) the exact URL, via read-only
`GET /api/v3/domains/{domain}` and `GET /api/v3/urls/{id}`. VirusTotal documents that indicators queried through its API
may be scanned and added to its public dataset. This server never calls a scan or re-scan endpoint.
URLs containing credentials or a query string are not sent unless you opt in. Results are cached (6 h for reports,
15 min for "no report", at most 500 entries) so repeated lookups send nothing.
