import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { AssetReportsPanel } from './asset-reports-panel'

const generateSpy = vi.fn().mockResolvedValue({
  id: 'r2',
  asset_id: 'a1',
  scan_run_id: null,
  format: 'html',
  title: 'Audit Q1',
  score_snapshot: 75,
  summary_snapshot: { categories_covered: 4, categories_total: 10, open_findings_total: 2, can_claim_secure: false },
  generated_by: 'u1',
  generator_name: 'Alice',
  created_at: '2027-01-02T04:00:00Z',
})

vi.mock('@/features/reports/api/reports-api', () => ({
  reportsApi: {
    listByAsset: vi.fn().mockResolvedValue([
      {
        id: 'r1',
        asset_id: 'a1',
        scan_run_id: null,
        format: 'pdf',
        title: 'Laporan Awal',
        score_snapshot: 75,
        summary_snapshot: { categories_covered: 4, categories_total: 10, open_findings_total: 2, can_claim_secure: false },
        generated_by: 'u1',
        generator_name: 'Alice',
        created_at: '2027-01-02T04:00:00Z',
      },
    ]),
    generate: (...args: unknown[]) => {
      generateSpy(...args)
      return Promise.resolve({
        id: 'r2',
        asset_id: 'a1',
        scan_run_id: null,
        format: 'html',
        title: 'Audit Q1',
        score_snapshot: 75,
        summary_snapshot: { categories_covered: 4, categories_total: 10, open_findings_total: 2, can_claim_secure: false },
        generated_by: 'u1',
        generator_name: 'Alice',
        created_at: '2027-01-02T04:00:00Z',
      })
    },
    download: vi.fn(),
  },
}))

describe('AssetReportsPanel', () => {
  it('renders honest coverage notice and generates report in selected format', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <AssetReportsPanel assetId="a1" />
      </QueryClientProvider>,
    )

    expect(await screen.findByText('Laporan Awal')).toBeInTheDocument()
    expect(screen.getByText(/tidak diklaim 100% aman/i)).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText(/Format Laporan/i), { target: { value: 'html' } })
    fireEvent.change(screen.getByLabelText(/Judul Laporan/i), { target: { value: 'Audit Q1' } })
    fireEvent.click(screen.getByRole('button', { name: /Buat Laporan/i }))

    expect(await screen.findByText(/berhasil dibuat/i)).toBeInTheDocument()
    expect(generateSpy).toHaveBeenCalledWith('a1', {
      format: 'html',
      title: 'Audit Q1',
      include_ai: true,
    })
  })
})
