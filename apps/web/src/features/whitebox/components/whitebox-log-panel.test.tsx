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
  it('redacts plain/JSON headers, cookies, HTTP credentials, and emails client-side before sending', async () => {
    analyzeSpy.mockResolvedValue({
      scan_id: 'l1',
      status: 'completed',
      input_type: 'access_log',
      workspace_purged: true,
      error_message: null,
      persisted_count: 1,
      analysis: {
        total_lines: 1,
        unique_ips: 1,
        status_404_count: 0,
        status_500_count: 0,
        suspicious_hits: 1,
        top_ips: [{ key: '10.0.0.1', count: 1 }],
        top_paths: [{ key: '/uploads/shell.php', count: 1 }],
        redacted_count: 2,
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

    const raw = [
      '10.0.0.1 - admin@example.org "GET https://u:SYNTH_HTTP_PWD@app.test/uploads/shell.php?token=SYNTH_TOK HTTP/1.1" 200 "Authorization: Bearer SYNTH_BEARER" "Cookie: sid=SYNTH_COOKIE"',
      '{"authorization":"Basic SYNTH_JSON_AUTH","set-cookie":["s=SYNTH_JSON_SC1"],"path":"/ok"}',
    ].join('\n')
    const client = redactLogClientSide(raw)
    expect(client.tooLarge).toBe(false)
    for (const secret of [
      'SYNTH_TOK',
      'SYNTH_BEARER',
      'SYNTH_COOKIE',
      'SYNTH_HTTP_PWD',
      'SYNTH_JSON_AUTH',
      'SYNTH_JSON_SC1',
      'admin@example.org',
    ]) {
      expect(client.redacted).not.toContain(secret)
    }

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
    expect(payload.content).not.toContain('SYNTH_TOK')
    expect(payload.content).not.toContain('SYNTH_JSON_AUTH')
    expect(payload.content).not.toContain('SYNTH_JSON_SC1')
    expect(payload.content).not.toContain('SYNTH_HTTP_PWD')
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
