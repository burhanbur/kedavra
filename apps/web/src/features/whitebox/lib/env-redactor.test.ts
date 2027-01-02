import { describe, expect, it } from 'vitest'
import {
  isForbiddenConfigFilename,
  redactEnvClientSide,
} from './env-redactor'

describe('env-redactor', () => {
  it('redacts sensitive values before sending to server', () => {
    const raw = [
      'APP_ENV=production',
      'APP_DEBUG=true',
      'APP_KEY=base64:SYNTH_CLIENT_APP_KEY',
      'DB_PASSWORD=SYNTH_CLIENT_DB_PASS',
      'API_KEY=SYNTH_CLIENT_API_KEY',
      'DATABASE_URL=postgres://u:SYNTH_DSN_PASS@db:5432/app',
    ].join('\n')

    const { redacted, redactedCount } = redactEnvClientSide(raw)
    expect(redactedCount).toBe(4)
    expect(redacted).toContain('APP_DEBUG=true')
    expect(redacted).not.toContain('SYNTH_CLIENT_APP_KEY')
    expect(redacted).not.toContain('SYNTH_CLIENT_DB_PASS')
    expect(redacted).not.toContain('SYNTH_CLIENT_API_KEY')
    expect(redacted).not.toContain('SYNTH_DSN_PASS')
  })

  it('rejects forbidden sensitive extensions', () => {
    for (const file of ['a.pem', 'b.key', 'c.pfx', 'd.p12', 'dump.sql']) {
      expect(isForbiddenConfigFilename(file)).toBe(true)
    }
    expect(isForbiddenConfigFilename('.env')).toBe(false)
    expect(isForbiddenConfigFilename('nginx.conf')).toBe(false)
  })
})
