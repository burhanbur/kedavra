export const MAX_LOG_BYTES = 5 * 1024 * 1024

export interface LogRedactionResult {
  redacted: string
  redactedCount: number
  tooLarge: boolean
}

const textEncoder = new TextEncoder()

const SENSITIVE_JSON_HEADERS = [
  'proxy-authorization',
  'authorization',
  'set-cookie',
  'cookie',
] as const

function isSpaceCode(code: number): boolean {
  return code === 32 || code === 9 || code === 13 || code === 10
}

// Matches an ASCII lowercase header key at exact code-unit offset in s,
// avoiding whole-line toLowerCase() which shifts indices for Unicode characters like 'İ'.
function matchAsciiKeyCI(s: string, offset: number, key: string): boolean {
  if (offset + key.length > s.length) return false
  for (let i = 0; i < key.length; i++) {
    let code = s.charCodeAt(offset + i)
    if (code >= 65 && code <= 90) code += 32
    if (code !== key.charCodeAt(i)) return false
  }
  return true
}

// Finds the closing delimiter of a JSON string starting at valStart according to escape level:
// - plain JSON (escaped=false): closing `"` has an even number of preceding backslashes (bs % 2 === 0).
// - escaped JSON (escaped=true): closing `\"` has bs % 4 === 1; `\\\"` (bs % 4 === 3) is an escaped quote inside the value.
function scanJsonStringEnd(
  line: string,
  valStart: number,
  escaped: boolean,
): { end: number; delimLen: number; found: boolean } {
  const n = line.length
  let p = valStart
  while (p < n) {
    if (line.charCodeAt(p) === 92) {
      let bs = 0
      while (p + bs < n && line.charCodeAt(p + bs) === 92) bs++
      if (p + bs < n && line.charCodeAt(p + bs) === 34) {
        if (escaped) {
          if (bs % 4 === 1) return { end: p + bs - 1, delimLen: 2, found: true }
          if (bs % 2 === 0) return { end: -1, delimLen: 0, found: false }
        } else if (bs % 2 === 0) {
          return { end: p + bs, delimLen: 1, found: true }
        }
        p += bs + 1
        continue
      }
      p += bs
      continue
    }
    if (line.charCodeAt(p) === 34) {
      if (!escaped) return { end: p, delimLen: 1, found: true }
      return { end: -1, delimLen: 0, found: false }
    }
    p++
  }
  return { end: -1, delimLen: 0, found: false }
}

// Single-pass O(N) redactor for Authorization/Proxy-Authorization and Cookie/Set-Cookie
// in both plain JSON and escaped JSON (\"key\":...) without lowercasing the entire line.
function redactJSONHeadersLinear(line: string): { output: string; count: number } {
  const n = line.length
  let out = ''
  let lastCopied = 0
  let i = 0
  let count = 0

  while (i < n) {
    let escaped = false
    let qLen = 0
    if (line.charCodeAt(i) === 92) {
      let bs = 0
      while (i + bs < n && line.charCodeAt(i + bs) === 92) bs++
      if (i + bs < n && line.charCodeAt(i + bs) === 34) {
        if (bs % 2 === 1) {
          i += bs - 1
          escaped = true
          qLen = 2
        } else {
          i += bs
          qLen = 1
        }
      } else {
        i += bs
        continue
      }
    } else if (line.charCodeAt(i) === 34) {
      qLen = 1
    }
    if (qLen === 0) {
      i++
      continue
    }

    const q = escaped ? '\\"' : '"'
    const keyStart = i + qLen
    let matchedKey = ''
    for (const k of SENSITIVE_JSON_HEADERS) {
      if (
        keyStart + k.length + qLen <= n &&
        matchAsciiKeyCI(line, keyStart, k) &&
        line.slice(keyStart + k.length, keyStart + k.length + qLen) === q
      ) {
        matchedKey = k
        break
      }
    }
    if (!matchedKey) {
      i += qLen
      continue
    }

    let pos = keyStart + matchedKey.length + qLen
    while (pos < n && isSpaceCode(line.charCodeAt(pos))) pos++
    if (pos >= n || line.charCodeAt(pos) !== 58) {
      i += qLen
      continue
    }
    pos++
    while (pos < n && isSpaceCode(line.charCodeAt(pos))) pos++
    if (pos >= n) {
      i += qLen
      continue
    }

    // Case 1: JSON string value
    if (pos + qLen <= n && line.slice(pos, pos + qLen) === q) {
      const valStart = pos + qLen
      const scanned = scanJsonStringEnd(line, valStart, escaped)
      if (scanned.found) {
        const val = line.slice(valStart, scanned.end)
        if (val !== '[REDACTED]') {
          out += line.slice(lastCopied, valStart) + '[REDACTED]' + q
          lastCopied = scanned.end + scanned.delimLen
          count++
        }
        i = scanned.end + scanned.delimLen
      } else {
        out += line.slice(lastCopied, valStart) + '[REDACTED]' + q
        lastCopied = n
        count++
        i = n
      }
      continue
    }

    // Case 2: JSON array value (e.g. "set-cookie": ["a=1", "b=\"2]\""])
    if (line.charCodeAt(pos) === 91) {
      const arrStart = pos + 1
      let end = -1
      let p = arrStart
      while (p < n) {
        if (p + qLen <= n && line.slice(p, p + qLen) === q) {
          const scanned = scanJsonStringEnd(line, p + qLen, escaped)
          if (!scanned.found) {
            end = -1
            break
          }
          p = scanned.end + scanned.delimLen
          continue
        }
        if (line.charCodeAt(p) === 93) {
          end = p
          break
        }
        p++
      }

      const alreadyRedacted = `${q}[REDACTED]${q}`
      if (end >= 0) {
        const inner = line.slice(arrStart, end).trim()
        if (inner !== alreadyRedacted) {
          out += line.slice(lastCopied, arrStart) + alreadyRedacted + ']'
          lastCopied = end + 1
          count++
        }
        i = end + 1
      } else {
        out += line.slice(lastCopied, arrStart) + alreadyRedacted + ']'
        lastCopied = n
        count++
        i = n
      }
      continue
    }

    i += qLen
  }

  if (count === 0) return { output: line, count: 0 }
  return { output: out + line.slice(lastCopied), count }
}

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
// Strips trailing sentence punctuation (e.g. "admin@example.org.") and leading dots
// before validating domain/TLD so prose punctuation stays intact.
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
    while (localStart < at && input.charCodeAt(localStart) === 46) {
      localStart++
    }

    let domainEnd = at + 1
    while (domainEnd < input.length && isEmailDomainChar(input.charCodeAt(domainEnd))) {
      domainEnd++
    }
    const rawDomainEnd = domainEnd
    // Exclude trailing sentence periods from the matched email domain.
    while (domainEnd > at + 1 && input.charCodeAt(domainEnd - 1) === 46) {
      domainEnd--
    }

    let lastDot = -1
    let hasDoubleDot = false
    let prevDot = false
    for (let idx = at + 1; idx < domainEnd; idx++) {
      if (input.charCodeAt(idx) === 46) {
        if (prevDot) hasDoubleDot = true
        lastDot = idx
        prevDot = true
      } else {
        prevDot = false
      }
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
      searchFrom = rawDomainEnd > domainEnd ? rawDomainEnd : domainEnd
      count++
    } else {
      searchFrom = at + 1
    }
  }

  if (count === 0) return { output: input, count: 0 }
  return { output: out + input.slice(lastEmitted), count }
}

// Tracks plain double-quote state strictly as binary (0 = outside, 1 = inside)
// so odd literal `\"` escapes inside a message are never mistaken for nested escaped JSON.
function advanceQuoteMode(line: string, from: number, to: number, startMode: number): number {
  let mode = startMode
  let p = from
  while (p < to) {
    if (line.charCodeAt(p) === 92) {
      let bs = 0
      while (p + bs < to && line.charCodeAt(p + bs) === 92) bs++
      if (p + bs < to && line.charCodeAt(p + bs) === 34) {
        if (bs % 2 === 0) {
          mode = mode === 0 ? 1 : 0
        }
        p += bs + 1
        continue
      }
      p += bs
      continue
    }
    if (line.charCodeAt(p) === 34) {
      mode = mode === 0 ? 1 : 0
    }
    p++
  }
  return mode
}

// Redacts plain Cookie/Set-Cookie occurrences per line while preserving enclosing string
// delimiters and advancing scanPos independently of cursor so already-[REDACTED] cookies
// never invert quote state for later cookies.
function redactPlainCookiesInLine(line: string): { output: string; count: number } {
  const keyRe = /(?:set-)?cookie\s*[:=]\s*/gi
  let out = ''
  let cursor = 0
  let scanPos = 0
  let mode = 0
  let count = 0
  let m: RegExpExecArray | null

  while ((m = keyRe.exec(line)) !== null) {
    const mStart = m.index
    const mEnd = mStart + m[0].length
    if (mStart < scanPos) continue
    mode = advanceQuoteMode(line, scanPos, mStart, mode)
    let valEnd = line.length
    let delimFound = false
    if (mode === 1) {
      const scanned = scanJsonStringEnd(line, mEnd, false)
      if (scanned.found) {
        valEnd = scanned.end
        delimFound = true
      }
    }
    const val = line.slice(mEnd, valEnd).trim()
    if (val !== '[REDACTED]') {
      out += line.slice(cursor, mEnd) + '[REDACTED]'
      cursor = valEnd
      count++
    }
    scanPos = valEnd
    if (!delimFound) break
    keyRe.lastIndex = valEnd
  }

  if (count === 0) return { output: line, count: 0 }
  return { output: out + line.slice(cursor), count }
}

const SENSITIVE_KEY_SET = new Set<string>(SENSITIVE_JSON_HEADERS)

function tryParseJsonObject(s: string): Record<string, unknown> | null {
  const trimmed = s.trim()
  if (trimmed.length < 2 || trimmed.charCodeAt(0) !== 123 || trimmed.charCodeAt(trimmed.length - 1) !== 125) {
    return null
  }
  try {
    const parsed: unknown = JSON.parse(trimmed)
    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>
    }
  } catch {
    return null
  }
  return null
}

function redactTextSecretsOnly(text: string): { output: string; count: number } {
  const cookieRes = redactPlainCookiesInLine(text)
  let out = cookieRes.output
  let redactedCount = cookieRes.count

  const kvRules: Array<[RegExp, string]> = [
    [/((?:proxy-)?authorization\s*[:=]\s*)((?:(?:bearer|basic|digest|token)\s+)?[^\s;"',}]+)/gi, ''],
    [/([?&](?:token|access_token|password|passwd|pass|pwd|secret|api_key|apikey|key|auth|session|jwt|sid)=)([^&\s"'#]+)/gi, ''],
    [/\b(mysql|postgres|postgresql|redis|mongodb|amqp):\/\/([^\s'"`]+)/gi, '://'],
    [/\b(https?):\/\/([^\s/'"`?#@]+)@/gi, '://'],
  ]

  for (const [re, mid] of kvRules) {
    out = out.replace(re, (full, p1: string, p2: string) => {
      const trimmed = p2.trim().replace(/"+$/, '')
      if (trimmed === '[REDACTED]') return full
      redactedCount++
      if (mid === '://') {
        const suffix = full.endsWith('@') ? '@' : ''
        return `${p1}://[REDACTED]${suffix}`
      }
      return `${p1}[REDACTED]`
    })
  }

  for (const re of [/AKIA[0-9A-Z]{16}/g, /gh[pousr]_[A-Za-z0-9]{20,}/g]) {
    out = out.replace(re, () => {
      redactedCount++
      return '[REDACTED]'
    })
  }

  const emailRes = redactEmailsLinear(out)
  out = emailRes.output
  redactedCount += emailRes.count

  return { output: out, count: redactedCount }
}

function redactJsonValue(value: unknown, depth: number): { value: unknown; count: number } {
  if (depth > 6) {
    if (value === '[REDACTED]') return { value, count: 0 }
    return { value: '[REDACTED]', count: 1 }
  }
  if (Array.isArray(value)) {
    let count = 0
    const next = value.map((item) => {
      const res = redactJsonValue(item, depth + 1)
      count += res.count
      return res.value
    })
    return { value: next, count }
  }
  if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>
    let count = 0
    const next: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(obj)) {
      if (SENSITIVE_KEY_SET.has(k.toLowerCase())) {
        if (typeof v === 'string' && v !== '[REDACTED]') {
          next[k] = '[REDACTED]'
          count++
          continue
        }
        if (Array.isArray(v) && !(v.length === 1 && v[0] === '[REDACTED]')) {
          next[k] = ['[REDACTED]']
          count++
          continue
        }
        next[k] = v
        continue
      }
      const res = redactJsonValue(v, depth + 1)
      next[k] = res.value
      count += res.count
    }
    return { value: next, count }
  }
  if (typeof value === 'string') {
    const inner = tryParseJsonObject(value)
    if (inner !== null) {
      const res = redactJsonValue(inner, depth + 1)
      if (res.count === 0) return { value, count: 0 }
      return { value: JSON.stringify(res.value), count: res.count }
    }
    const res = redactTextSecretsOnly(value)
    return { value: res.output, count: res.count }
  }
  return { value, count: 0 }
}

export function redactLogClientSide(raw: string): LogRedactionResult {
  if (raw.length > MAX_LOG_BYTES || textEncoder.encode(raw).byteLength > MAX_LOG_BYTES) {
    return { redacted: '', redactedCount: 0, tooLarge: true }
  }

  const lines = raw.replace(/\r\n/g, '\n').split('\n')
  let redactedCount = 0
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx] ?? ''
    const parsedObj = tryParseJsonObject(line)
    if (parsedObj !== null) {
      const res = redactJsonValue(parsedObj, 0)
      if (res.count > 0) {
        lines[idx] = JSON.stringify(res.value)
        redactedCount += res.count
      }
      continue
    }
    const jsonRes = redactJSONHeadersLinear(line)
    const textRes = redactTextSecretsOnly(jsonRes.output)
    lines[idx] = textRes.output
    redactedCount += jsonRes.count + textRes.count
  }

  return { redacted: lines.join('\n'), redactedCount, tooLarge: false }
}
