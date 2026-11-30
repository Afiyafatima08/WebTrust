// Imported first by index.js so server/.env is applied before configuration is read.
// Tests import app.js directly and never load this file, so they can not pick up a real key.
import { loadEnvFile } from './env.js'

loadEnvFile()
