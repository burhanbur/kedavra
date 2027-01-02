import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { DashboardPage } from './dashboard-page'

const summarySpy = vi.fn()
const trendsSpy = vi.fn()

vi.mock('@tanstack/react-router', () => ({
  useNavigate: () => vi.fn(),
  Link: ({
    children,
    to,
  }: {
    children: React.ReactNode
    to: string
  }) => <a href={to}>{children}</a>,
}))

vi.mock('@/features/dashboard/api/dashboard-api', () => ({
  getDashboardSummary: (...args: unknown[]) =>
    summarySpy(...args) as Promise<unknown>,
  getDashboardTrends: (...args: unknown[]) =>
    trendsSpy(...args) as Promise<unknown>,
}))

function renderPage() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return render(
    <QueryClientProvider client={qc}>
      <DashboardPage />
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  summarySpy.mockReset()
  trendsSpy.mockReset()
  summarySpy.mockResolvedValue({
    summary: {
      total_assets: 1,
      total_open_findings: 2,
      open_critical_count: 1,
      open_high_count: 1,
      open_judol_cloaking_count: 1,
      assets: [
        {
          id: '00000000-0000-0000-0000-000000000001',
          name: 'Portal Akademik',
          hostname: 'akademik.example.test',
          verification_status: 'verified',
          health_score: 58,
          last_scan_at: '2027-01-01T10:00:00Z',
          open_critical_count: 1,
          open_high_count: 1,
          has_judol_indicator: true,
          has_cloaking_indicator: false,
        },
      ],
    },
    meta: { page: 1, per_page: 20, total: 1, total_pages: 1 },
  })
})

describe('DashboardPage (KEDAVR-26 trends & alerting history)', () => {
  it('renders trend chart, severity/category breakdown, riskiest apps, alerts, and forwards filters', async () => {
    trendsSpy.mockResolvedValue({
      days: 30,
      environment: '',
      app_stack: '',
      alerts_accessible: true,
      health_trend: [
        {
          date: '2027-01-01',
          avg_health_score: 52,
          completed_scans: 2,
          critical_count: 1,
          high_count: 1,
          medium_count: 0,
        },
        {
          date: '2027-01-02',
          avg_health_score: 68,
          completed_scans: 1,
          critical_count: 0,
          high_count: 1,
          medium_count: 1,
        },
      ],
      findings_by_severity: [
        { key: 'critical', count: 1 },
        { key: 'high', count: 1 },
      ],
      findings_by_category: [{ key: 'judol', count: 1 }],
      riskiest_assets: [
        {
          id: '00000000-0000-0000-0000-000000000001',
          name: 'Portal Akademik',
          hostname: 'akademik.example.test',
          environment: 'production',
          app_stack: 'laravel',
          health_score: 58,
          last_scan_at: '2027-01-02T09:00:00Z',
          open_critical_count: 1,
          open_high_count: 1,
          open_total_count: 2,
        },
      ],
      recent_alerts: [
        {
          id: '00000000-0000-0000-0000-000000000010',
          channel_name: 'Telegram IT',
          channel_type: 'telegram',
          asset_id: '00000000-0000-0000-0000-000000000001',
          asset_name: 'Portal Akademik',
          scan_run_id: '00000000-0000-0000-0000-000000000020',
          status: 'sent',
          attempt_count: 1,
          last_error: null,
          sent_at: '2027-01-02T09:01:00Z',
          created_at: '2027-01-02T09:00:30Z',
        },
      ],
    })

    renderPage()

    expect(
      await screen.findByRole('img', {
        name: /Grafik tren rata-rata skor kesehatan website/i,
      }),
    ).toBeInTheDocument()
    expect(screen.getByText('Kritis')).toBeInTheDocument()
    expect(screen.getByText('judol')).toBeInTheDocument()
    expect(screen.getByText(/Portal Akademik · Telegram IT/)).toBeInTheDocument()
    expect(screen.getByText('Terkirim')).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Filter Rentang Waktu'), {
      target: { value: '7' },
    })
    fireEvent.change(screen.getByLabelText('Filter Environment'), {
      target: { value: 'production' },
    })
    fireEvent.change(screen.getByLabelText('Filter Stack Aplikasi'), {
      target: { value: 'laravel' },
    })

    await waitFor(() => {
      expect(trendsSpy).toHaveBeenLastCalledWith({
        days: 7,
        environment: 'production',
        app_stack: 'laravel',
      })
    })
  })

  it('shows RBAC notice when alerts_accessible is false', async () => {
    trendsSpy.mockResolvedValue({
      days: 30,
      environment: '',
      app_stack: '',
      alerts_accessible: false,
      health_trend: [],
      findings_by_severity: [],
      findings_by_category: [],
      riskiest_assets: [],
      recent_alerts: [],
    })

    renderPage()

    expect(
      await screen.findByText(/notifications\.read/i),
    ).toBeInTheDocument()
    expect(screen.queryByText(/Kelola Notifikasi/i)).not.toBeInTheDocument()
  })
})
