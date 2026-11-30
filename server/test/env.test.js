import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { loadEnvFile, parseEnv } from '../src/env.js'
import { threatOptionsFromEnv } from '../src/config.js'

test('parseEnv: comments, quotes, export, blanks, junk', () => {
  const parsed = parseEnv(['# comment', '', 'A=1', 'B = two words ', 'C="quoted # not a comment"', "D='single'", 'export E=5', 'F=6 # trailing comment', 'not a line', '=novalue', '1BAD=x', 'G=', '  # indented comment'].join('\r\n'))
  assert.deepEqual(parsed, { A: '1', B: 'two words', C: 'quoted # not a comment', D: 'single', E: '5', F: '6', G: '' })
})

test('loadEnvFile never overrides existing variables and tolerates a missing file', () => {
  const dir = mkdtempSync(join(tmpdir(), 'wt-env-'))
  const file = join(dir, '.env')
  writeFileSync(file, 'VIRUSTOTAL_API_KEY=from-file\nOTHER=1\n')
  const env = { VIRUSTOTAL_API_KEY: 'already-set' }
  assert.equal(loadEnvFile(file, env), 1)
  assert.deepEqual(env, { VIRUSTOTAL_API_KEY: 'already-set', OTHER: '1' })
  assert.equal(loadEnvFile(join(dir, 'missing.env'), {}), 0)
})

test('threat options come from the environment at call time, with the documented defaults', () => {
  assert.deepEqual(threatOptionsFromEnv({}), { apiKey: '', enabled: true, allowUrlQuery: false, maxPerMinute: 4, maxPerDay: 500 })
  assert.deepEqual(threatOptionsFromEnv({ VIRUSTOTAL_API_KEY: 'k', THREAT_INTEL: 'off', VIRUSTOTAL_ALLOW_URL_QUERY: 'true', VIRUSTOTAL_MAX_PER_MINUTE: '10', VIRUSTOTAL_MAX_PER_DAY: '1000' }),
    { apiKey: 'k', enabled: false, allowUrlQuery: true, maxPerMinute: 10, maxPerDay: 1000 })
  assert.equal(threatOptionsFromEnv({ VIRUSTOTAL_ALLOW_URL_QUERY: 'yes' }).allowUrlQuery, false) // only the exact word opts in
})
