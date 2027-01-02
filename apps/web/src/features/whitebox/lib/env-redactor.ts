const SENSITIVE_KEY_MARKERS = [
  'PASSWORD',
  'PASSWD',
  'PASS',
  'SECRET',
  'PRIVATE',
  'TOKEN',
  'API_KEY',
  'APIKEY',
  'APP_KEY',
  'AUTH',
  'JWT',
  'CREDENTIAL',
  'DSN',
  'DATABASE_URL',
  'REDIS_URL',
  'SMTP',
  'SALT',
  'COOKIE_KEY',
  'ACCESS_KEY',
  'CLIENT_SECRET',
  'WEBHOOK',
  'ENCRYPTION_KEY',
  'MASTER_KEY',
  'SIGNING_KEY',
]

export const FORBIDDEN_CONFIG_EXTENSIONS = [
  '.pem',
  '.key',
  '.pfx',
  '.p12',
  '.sql',
  '.crt',
  '.cer',
  '.jks',
  '.keystore',
]

export const SAFE_ENV_EXPORT_COMMAND =
  `awk -F= 'BEGIN{OFS="="} /^[[:space:]]*#|^[[:space:]]*$/{print; next} {k=toupper($1); if (k ~ /(PASSWORD|PASS|SECRET|KEY|TOKEN|AUTH|JWT|DSN|DATABASE_URL|REDIS_URL|SMTP|SALT|WEBHOOK)/) print $1,"[REDACTED]"; else print $0}' .env`

export function isForbiddenConfigFilename(filename: string): boolean {
  const lower = filename.trim().toLowerCase()
  return FORBIDDEN_CONFIG_EXTENSIONS.some((ext) => lower.endsWith(ext))
}

function isSensitiveKey(key: string): boolean {
  const upper = key.trim().toUpperCase()
  if (!upper) return false
  if (SENSITIVE_KEY_MARKERS.some((marker) => upper.includes(marker))) {
    return true
  }
  return upper.endsWith('_KEY') && !upper.startsWith('PUBLIC_')
}

export function redactEnvClientSide(raw: string): {
  redacted: string
  redactedCount: number
} {
  let redactedCount = 0
  const lines = raw.replace(/\r\n/g, '\n').split('\n')
  const out = lines.map((line) => {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) return line
    const eqIdx = line.indexOf('=')
    if (eqIdx <= 0) return line
    const keyPart = line.slice(0, eqIdx)
    const cleanKey = keyPart.replace(/^\s*export\s+/i, '').trim()
    const rawVal = line.slice(eqIdx + 1).trim()
    if (isSensitiveKey(cleanKey)) {
      if (!rawVal) return `${keyPart}=`
      redactedCount++
      return `${keyPart}=[REDACTED]`
    }
    if (/(mysql|postgres|postgresql|redis|mongodb|amqp):\/\//i.test(rawVal)) {
      redactedCount++
      return `${keyPart}=[REDACTED]`
    }
    return line
  })
  return { redacted: out.join('\n'), redactedCount }
}
