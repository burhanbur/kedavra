export const MAX_LOG_BYTES = 5 * 1024 * 1024

export interface LogRedactionResult {
  redacted: string
  redactedCount: number
  tooLarge: boolean
}

const textEncoder = new TextEncoder()

function isEmailLocalChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 46 || // .
    code === 95 || // _
    code === 37 || // %
    code === 43 || // +
    code === 45 // -
  )
}

function isEmailDomainChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 46 || // .
    code === 45 // -
  )
}

function isAsciiLetter(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122)
}

// Single-pass O(N) email redactor with zero regex backtracking risk.
function redactEmailsLinear(input: string): { output: string; count: number } {
  let out = ''
  let lastEmitted = 0
  let searchFrom = 0
  let count = 0

  while (searchFrom < input.length) {
    const at = input.indexOf('@', searchFrom)
    if (at === -1) break

    let localStart = at
    while (localStart > lastEmitted && isEmailLocalChar(input.charCodeAt(localStart - 1))) {
      localStart--
    }

    let domainEnd = at + 1
    let lastDot = -1
    let hasDoubleDot = false
    let prevDot = false
    while (domainEnd < input.length && isEmailDomainChar(input.charCodeAt(domainEnd))) {
      const ch = input.charCodeAt(domainEnd)
      if (ch === 46) {
        if (prevDot) hasDoubleDot = true
        lastDot = domainEnd
        prevDot = true
      } else {
        prevDot = false
      }
      domainEnd++
    }

    const localLen = at - localStart
    const domainLen = domainEnd - (at + 1)
    const tldStart = lastDot + 1
    const tldLen = domainEnd - tldStart
    let validTld = lastDot > at + 1 && tldLen >= 2 && !hasDoubleDot
    if (validTld) {
      for (let i = tldStart; i < domainEnd; i++) {
        if (!isAsciiLetter(input.charCodeAt(i))) {
          validTld = false
          break
        }
      }
    }

    if (localLen > 0 && domainLen > 0 && validTld) {
      out += input.slice(lastEmitted, localStart) + '[EMAIL]'
      lastEmitted = domainEnd
      searchFrom = domainEnd
      count++
    } else {
      searchFrom = at + 1
    }
  }

  if (count === 0) return { output: input, count: 0 }
  return { output: out + input.slice(lastEmitted), count }
}

export function redactLogClientSide(raw: string): LogRedactionResult {
  if (raw.length > MAX_LOG_BYTES || textEncoder.encode(raw).byteLength > MAX_LOG_BYTES) {
    return { redacted: '', redactedCount: 0, tooLarge: true }
  }

  let redactedCount = 0
  let out = raw.replace(/\r\n/g, '\n')

  // JSON / escaped-JSON header redaction runs first so trailing fields remain intact.
  const jsonValueRules: RegExp[] = [
    /(\\?"(?:proxy-)?authorization\\?"\s*:\s*\\?")([^"\\]*)(\\?")/gi,
    /(\\?"(?:set-)?cookie\\?"\s*:\s*\\?")([^"\\]*)(\\?")/gi,
  ]
  for (const re of jsonValueRules) {
    out = out.replace(re, (full, p1: string, val: string, p3: string) => {
      if (val.trim() === '[REDACTED]') return full
      redactedCount++
      return `${p1}[REDACTED]${p3}`
    })
  }

  out = out.replace(
    /(\\?"(?:set-)?cookie\\?"\s*:\s*\[)[^\]]*(\])/gi,
    (full, p1: string, p2: string) => {
      if (full.includes('["[REDACTED]"]')) return full
      redactedCount++
      return `${p1}"[REDACTED]"${p2}`
    },
  )

  const rules: Array<[RegExp, string]> = [
    [/((?:proxy-)?authorization\s*[:=]\s*)(?:(?:bearer|basic|digest|token)\s+)?[^\s;"',}]+/gi, '$1[REDACTED]'],
    [/((?:set-)?cookie\s*[:=]\s*)[^\n]+/gi, '$1[REDACTED]'],
    [/([?&](?:token|access_token|password|passwd|pass|pwd|secret|api_key|apikey|key|auth|session|jwt|sid)=)[^&\s"'#]+/gi, '$1[REDACTED]'],
    [/\b(mysql|postgres|postgresql|redis|mongodb|amqp):\/\/[^\s'"`]+/gi, '$1://[REDACTED]'],
    [/\b(https?):\/\/[^\s/'"`?#@]+@/gi, '$1://[REDACTED]@'],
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

  const emailRes = redactEmailsLinear(out)
  out = emailRes.output
  redactedCount += emailRes.count

  return { redacted: out, redactedCount, tooLarge: false }
}
