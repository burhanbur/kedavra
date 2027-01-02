export function redactLogClientSide(raw: string): {
  redacted: string
  redactedCount: number
} {
  let redactedCount = 0
  let out = raw.replace(/\r\n/g, '\n')

  const rules: Array<[RegExp, string]> = [
    [/(authorization\s*[:=]\s*bearer\s+)[^\s;"',]+/gi, '$1[REDACTED]'],
    [/((?:set-)?cookie\s*[:=]\s*)[^\n]+/gi, '$1[REDACTED]'],
    [/([?&](?:token|access_token|password|passwd|pass|pwd|secret|api_key|apikey|key|auth|session|jwt|sid)=)[^&\s"'#]+/gi, '$1[REDACTED]'],
    [/\b(mysql|postgres|postgresql|redis|mongodb|amqp):\/\/[^\s'"`]+/gi, '$1://[REDACTED]'],
    [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[EMAIL]'],
    [/AKIA[0-9A-Z]{16}/g, '[REDACTED]'],
    [/gh[pousr]_[A-Za-z0-9]{20,}/g, '[REDACTED]'],
  ]

  for (const [re, rep] of rules) {
    out = out.replace(re, (...args: unknown[]) => {
      redactedCount++
      const full = typeof args[0] === 'string' ? args[0] : ''
      const g1 = typeof args[1] === 'string' ? args[1] : ''
      if (rep.startsWith('$1')) return `${g1}${rep.slice(2)}`
      return rep || full
    })
  }
  return { redacted: out, redactedCount }
}
