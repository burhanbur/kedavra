import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { WhiteboxConfigWizard } from './whitebox-config-wizard'

const runAuditSpy = vi.fn()

vi.mock('@/features/whitebox/api/config-audit-api', () => ({
  configAuditApi: {
    getPlaybook: vi.fn().mockResolvedValue({
      app_stack: 'laravel',
      proxy_type: 'haproxy',
      items: [
        {
          title: 'Matikan APP_DEBUG di Production',
          risk: 'Stack trace bocor',
          action: 'Set APP_DEBUG=false',
          owasp_category: 'A02:2025',
        },
      ],
    }),
    runAudit: (...args: unknown[]) => {
      runAuditSpy(...args)
      return Promise.resolve({
        input_type: 'env_redacted',
        app_stack: 'laravel',
        proxy_type: 'haproxy',
        findings_count: 1,
        persisted_count: 1,
        redacted_key_count: 0,
        findings: [],
        playbook: { app_stack: 'laravel', proxy_type: 'haproxy', items: [] },
      })
    },
  },
}))

describe('WhiteboxConfigWizard', () => {
  it('redacts raw secrets client-side before invoking API', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <WhiteboxConfigWizard assetId="a1" appStack="laravel" proxyType="haproxy" />
      </QueryClientProvider>,
    )

    expect(await screen.findByText(/Matikan APP_DEBUG di Production/i)).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText(/Isi Konfigurasi/i), {
      target: {
        value: 'APP_DEBUG=true\nDB_PASSWORD=SYNTH_SUPER_SECRET\nAPP_KEY=SYNTH_APP_KEY\n',
      },
    })
    fireEvent.click(screen.getByRole('button', { name: /Jalankan Audit Aman/i }))

    expect(await screen.findByText(/Audit selesai/i)).toBeInTheDocument()
    const payload = runAuditSpy.mock.calls[0]?.[1] as { content: string }
    expect(payload.content).not.toContain('SYNTH_SUPER_SECRET')
    expect(payload.content).not.toContain('SYNTH_APP_KEY')
    expect(payload.content).toContain('DB_PASSWORD=[REDACTED]')
  })
})
