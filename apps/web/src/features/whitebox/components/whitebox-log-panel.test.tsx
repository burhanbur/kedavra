import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { MAX_LOG_BYTES, redactLogClientSide } from '@/features/whitebox/lib/log-redactor'
import { WhiteboxLogPanel } from './whitebox-log-panel'

const analyzeSpy = vi.fn()

vi.mock('@/features/whitebox/api/log-audit-api', () => ({
  logAuditApi: {
    analyze: (...args: unknown[]) => analyzeSpy(...args) as Promise<unknown>,
  },
}))

beforeEach(() => {
  analyzeSpy.mockReset()
})

describe('WhiteboxLogPanel & log-redactor', () => {
  it('redacts plain/JSON/escaped-JSON headers with Unicode prefix and embedded quotes in outbound payload', async () => {
    analyzeSpy.mockResolvedValue({
      scan_id: 'l1',
      status: 'completed',
      input_type: 'app_log',
      workspace_purged: true,
      error_message: null,
      persisted_count: 1,
      analysis: {
        total_lines: 3,
        unique_ips: 1,
        status_404_count: 0,
        status_500_count: 1,
        suspicious_hits: 1,
        top_ips: [{ key: '10.0.0.1', count: 1 }],
        top_paths: [{ key: '/uploads/shell.php', count: 1 }],
        redacted_count: 0,
        anomalies: [
          {
            rule_code: 'log_webshell_probe',
            severity: 'critical',
            owasp_category: 'A05:2025',
            count: 1,
            title: 'Indikasi akses/probe webshell pada log',
            summary_plain: 'Ditemukan 1 probe webshell.',
            impact_plain: 'Bahaya',
            remediation_steps: 'Hapus file asing.',
          },
        ],
      },
    })

    const jsonLine = JSON.stringify({
      note: 'İİİ 🔒 unicode before header',
      headers: {
        authorization: 'Bearer "SYNTH_JSON_AUTH"',
        cookie: 'a=1; b="SYNTH_JSON_CK"',
      },
      'set-cookie': ['s="SYNTH_JSON_SC1]Q"', 't=SYNTH_JSON_SC2'],
      path: '/uploads/shell.php',
      status: 500,
    })

    const innerEsc = JSON.stringify({
      headers: {
        authorization: 'Bearer "SYNTH_ESC_AUTH"',
        cookie: 'c="SYNTH_ESC_CK"',
      },
      'set-cookie': ['s="SYNTH_ESC_SC1]Q"', 't=SYNTH_ESC_SC2'],
      path: '/uploads/c99.php',
      status: 500,
    })
    const escapedLine = JSON.stringify({
      note: 'İİİ 🔒 sebelum escaped JSON',
      msg: innerEsc,
    })

    const msgCookieLine = JSON.stringify({
      msg: 'Header Cookie: sid=SYNTH_MSG_CK; Set-Cookie: s="SYNTH_MSG_SC"',
      path: '/uploads/msg-shell.php',
      status: 500,
    })

    const textLine =
      '10.0.0.1 - Failed login for admin@example.org. "GET https://u:SYNTH_HTTP_PWD@app.test/uploads/shell.php?token=SYNTH_TOK HTTP/1.1" 200 "Authorization: Bearer SYNTH_BEARER" "Cookie: sid=SYNTH_COOKIE"'

    const raw = [jsonLine, escapedLine, msgCookieLine, textLine].join('\n')

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <WhiteboxLogPanel assetId="a1" />
      </QueryClientProvider>,
    )

    fireEvent.change(screen.getByLabelText(/Potongan Log/i), { target: { value: raw } })
    fireEvent.click(screen.getByRole('button', { name: /Analisis Log/i }))

    expect(await screen.findByText(/Indikasi akses\/probe webshell pada log/i)).toBeInTheDocument()
    const payload = analyzeSpy.mock.calls[0]?.[1] as { content: string }
    for (const secret of [
      'SYNTH_TOK',
      'SYNTH_BEARER',
      'SYNTH_COOKIE',
      'SYNTH_MSG_CK',
      'SYNTH_MSG_SC',
      'SYNTH_HTTP_PWD',
      'SYNTH_JSON_AUTH',
      'SYNTH_JSON_CK',
      'SYNTH_JSON_SC1',
      'SYNTH_JSON_SC2',
      'SYNTH_ESC_AUTH',
      'SYNTH_ESC_CK',
      'SYNTH_ESC_SC1',
      'SYNTH_ESC_SC2',
      'admin@example.org',
    ]) {
      expect(payload.content).not.toContain(secret)
    }
    expect(payload.content).toContain('[EMAIL].')

    // Verify outbound JSON & escaped JSON remain valid syntax and idempotent.
    const outLines = payload.content.split('\n')
    const parsedJson = JSON.parse(outLines[0] ?? '') as {
      note: string
      headers: { authorization: string; cookie: string }
      'set-cookie': string[]
      path: string
      status: number
    }
    expect(parsedJson.note).toContain('İİİ')
    expect(parsedJson.headers.authorization).toBe('[REDACTED]')
    expect(parsedJson.headers.cookie).toBe('[REDACTED]')
    expect(parsedJson['set-cookie']).toEqual(['[REDACTED]'])
    expect(parsedJson.path).toBe('/uploads/shell.php')
    expect(parsedJson.status).toBe(500)

    const parsedEsc = JSON.parse(outLines[1] ?? '') as { note: string; msg: string }
    expect(parsedEsc.note).toContain('İİİ')
    const innerParsed = JSON.parse(parsedEsc.msg) as {
      headers: { authorization: string; cookie: string }
      'set-cookie': string[]
      path: string
      status: number
    }
    expect(innerParsed.headers.authorization).toBe('[REDACTED]')
    expect(innerParsed.headers.cookie).toBe('[REDACTED]')
    expect(innerParsed['set-cookie']).toEqual(['[REDACTED]'])
    expect(innerParsed.path).toBe('/uploads/c99.php')
    expect(innerParsed.status).toBe(500)

    const parsedMsgCookie = JSON.parse(outLines[2] ?? '') as {
      msg: string
      path: string
      status: number
    }
    expect(parsedMsgCookie.msg).toContain('[REDACTED]')
    expect(parsedMsgCookie.path).toBe('/uploads/msg-shell.php')
    expect(parsedMsgCookie.status).toBe(500)

    const secondPass = redactLogClientSide(payload.content)
    expect(secondPass.redacted).toBe(payload.content)
    expect(secondPass.redactedCount).toBe(0)
  })

  it('rejects oversized input (> 5 MB) before running regex redaction and handles non-email linearly', () => {
    const oversized = 'A'.repeat(MAX_LOG_BYTES + 10)
    const res = redactLogClientSide(oversized)
    expect(res.tooLarge).toBe(true)
    expect(res.redacted).toBe('')

    const pathological = `${'a.'.repeat(5000)}@nodot`
    const emailRes = redactLogClientSide(pathological)
    expect(emailRes.tooLarge).toBe(false)
    expect(emailRes.redactedCount).toBe(0)

    const trailingDot = redactLogClientSide('Hubungi user@example.org. Atau ops@company.co.id.')
    expect(trailingDot.redacted).toBe('Hubungi [EMAIL]. Atau [EMAIL].')
    expect(trailingDot.redactedCount).toBe(2)
  })

  it('handles odd literal quote inside JSON message and second cookie after already-redacted cookie', () => {
    const cases = [
      {
        raw: '{"msg":"size 10\\" Cookie: sid=SYNTH_ODD_Q","path":"/uploads/odd-quote.php","status":500}',
        secret: 'SYNTH_ODD_Q',
        path: '/uploads/odd-quote.php',
        prefixed: false,
      },
      {
        raw: 'LOG {"msg":"size 10\\" Cookie: sid=SYNTH_ODD_PRE","path":"/uploads/odd-pre.php","status":500}',
        secret: 'SYNTH_ODD_PRE',
        path: '/uploads/odd-pre.php',
        prefixed: true,
      },
      {
        raw: '{"a":"Cookie: [REDACTED]","b":"Cookie: sid=SYNTH_SECOND_CK","path":"/uploads/second-ck.php","status":500}',
        secret: 'SYNTH_SECOND_CK',
        path: '/uploads/second-ck.php',
        prefixed: false,
      },
      {
        raw: 'LOG {"a":"Cookie: [REDACTED]","b":"Cookie: sid=SYNTH_SECOND_PRE","path":"/uploads/second-pre.php","status":500}',
        secret: 'SYNTH_SECOND_PRE',
        path: '/uploads/second-pre.php',
        prefixed: true,
      },
    ]

    for (const tc of cases) {
      const s1 = redactLogClientSide(tc.raw)
      expect(s1.redactedCount).toBeGreaterThan(0)
      expect(s1.redacted).not.toContain(tc.secret)
      const jsonPart = tc.prefixed ? s1.redacted.slice(s1.redacted.indexOf('{')) : s1.redacted
      const parsed = JSON.parse(jsonPart) as { path: string; status: number }
      expect(parsed.path).toBe(tc.path)
      expect(parsed.status).toBe(500)
      const s2 = redactLogClientSide(s1.redacted)
      expect(s2.redacted).toBe(s1.redacted)
      expect(s2.redactedCount).toBe(0)
    }
  })

  it('fails closed for JSON nested beyond depth 6 in outbound browser payload', async () => {
    analyzeSpy.mockResolvedValue({
      scan_id: 'l-deep',
      status: 'completed',
      input_type: 'app_log',
      workspace_purged: true,
      error_message: null,
      persisted_count: 0,
      analysis: {
        total_lines: 1,
        unique_ips: 0,
        status_404_count: 0,
        status_500_count: 1,
        suspicious_hits: 0,
        top_ips: [],
        top_paths: [],
        redacted_count: 0,
        anomalies: [],
      },
    })

    let deep: Record<string, unknown> = { secret: 'SYNTH_DEEP_BROWSER_SECRET' }
    for (let i = 0; i < 8; i++) {
      deep = { nested: deep }
    }
    deep['path'] = '/uploads/deep.php'
    deep['status'] = 500
    const raw = JSON.stringify(deep)

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <WhiteboxLogPanel assetId="a1" />
      </QueryClientProvider>,
    )

    fireEvent.change(screen.getByLabelText(/Potongan Log/i), { target: { value: raw } })
    fireEvent.click(screen.getByRole('button', { name: /Analisis Log/i }))

    expect(await screen.findByText(/Analisis selesai/i)).toBeInTheDocument()
    const payload = analyzeSpy.mock.calls[0]?.[1] as { content: string }
    expect(payload.content).not.toContain('SYNTH_DEEP_BROWSER_SECRET')
    const parsed = JSON.parse(payload.content) as { path: string; status: number }
    expect(parsed.path).toBe('/uploads/deep.php')
    expect(parsed.status).toBe(500)
    expect(payload.content).toContain('[REDACTED]')

    const pass2 = redactLogClientSide(payload.content)
    expect(pass2.redacted).toBe(payload.content)
    expect(pass2.redactedCount).toBe(0)
  })

  it('renders failed scan result as error and never as a clean scan', async () => {
    analyzeSpy.mockResolvedValue({
      scan_id: 'l-fail',
      status: 'failed',
      input_type: 'app_log',
      workspace_purged: true,
      error_message: 'pembacaan log tidak lengkap: token too long',
      persisted_count: 0,
      analysis: {
        total_lines: 0,
        unique_ips: 0,
        status_404_count: 0,
        status_500_count: 0,
        suspicious_hits: 0,
        top_ips: [],
        top_paths: [],
        redacted_count: 0,
        anomalies: [],
      },
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <WhiteboxLogPanel assetId="a1" />
      </QueryClientProvider>,
    )

    fireEvent.change(screen.getByLabelText(/Potongan Log/i), {
      target: { value: 'baris panjang simulasi' },
    })
    fireEvent.click(screen.getByRole('button', { name: /Analisis Log/i }))

    expect(await screen.findByText(/Analisis Log Gagal/i)).toBeInTheDocument()
    expect(screen.getAllByText(/pembacaan log tidak lengkap/i).length).toBeGreaterThan(0)
    expect(
      screen.queryByText(/Tidak ada pola serangan atau anomali terdeteksi/i),
    ).not.toBeInTheDocument()
  })
})
