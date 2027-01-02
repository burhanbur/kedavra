import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { redactLogClientSide } from '@/features/whitebox/lib/log-redactor'
import { WhiteboxLogPanel } from './whitebox-log-panel'

const analyzeSpy = vi.fn()

vi.mock('@/features/whitebox/api/log-audit-api', () => ({
  logAuditApi: {
    analyze: (...args: unknown[]) => {
      analyzeSpy(...args)
      return Promise.resolve({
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
    },
  },
}))

describe('WhiteboxLogPanel & log-redactor', () => {
  it('redacts tokens, cookies, passwords, and emails client-side before sending', async () => {
    const raw =
      '10.0.0.1 - admin@example.org "GET /uploads/shell.php?token=SYNTH_TOK HTTP/1.1" 200 "Authorization: Bearer SYNTH_BEARER" "Cookie: sid=SYNTH_COOKIE"'
    const client = redactLogClientSide(raw)
    expect(client.redacted).not.toContain('SYNTH_TOK')
    expect(client.redacted).not.toContain('SYNTH_BEARER')
    expect(client.redacted).not.toContain('SYNTH_COOKIE')
    expect(client.redacted).not.toContain('admin@example.org')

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
    expect(payload.content).not.toContain('SYNTH_BEARER')
    expect(payload.content).not.toContain('SYNTH_COOKIE')
  })
})
