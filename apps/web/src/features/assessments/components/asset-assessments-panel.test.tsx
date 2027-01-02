import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  listAssetAssessments: vi.fn(),
  getAssetOwaspCoverage: vi.fn(),
  createAssessment: vi.fn(),
  getAssessmentDetail: vi.fn(),
  updateAssessment: vi.fn(),
  updateAssessmentItem: vi.fn(),
  promoteAssessmentItem: vi.fn(),
}))

vi.mock('@/features/assessments/api/assessments-api', () => mocks)
vi.mock('@tanstack/react-router', () => ({
  Link: ({
    children,
    className,
  }: {
    children: React.ReactNode
    className?: string
  }) => <a href="#mock" className={className}>{children}</a>,
}))

import { AssetAssessmentsPanel } from './asset-assessments-panel'

describe('AssetAssessmentsPanel', () => {
  it('displays 10/10 OWASP coverage, honest notice, and promotes failed item to manual finding', async () => {
    const coverage = {
      asset_id: 'asset-1',
      framework: 'owasp-2025',
      has_completed_scan: true,
      has_latest_assessment: true,
      open_findings_total: 1,
      not_started_total: 1,
      categories_covered: 2,
      categories_total: 10,
      can_claim_secure: false,
      honest_notice:
        'Masih ada item checklist OWASP Top 10:2025 yang belum diperiksa.',
      categories: [
        {
          code: 'A01:2025',
          label: 'Broken Access Control & SSRF',
          coverage_status: 'needs_fix',
          has_automated_check: true,
          open_findings_count: 1,
          total_items: 1,
          passed_items: 0,
          failed_items: 1,
          na_items: 0,
          not_started_items: 0,
        },
        {
          code: 'A06:2025',
          label: 'Insecure Design',
          coverage_status: 'not_checked',
          has_automated_check: false,
          open_findings_count: 0,
          total_items: 1,
          passed_items: 0,
          failed_items: 0,
          na_items: 0,
          not_started_items: 1,
        },
      ],
    }

    mocks.listAssetAssessments.mockResolvedValue([
      {
        id: 'asmt-1',
        asset_id: 'asset-1',
        mode: 'grey_box',
        framework: 'owasp-2025',
        status: 'in_progress',
        created_at: '2027-01-02T01:00:00Z',
        updated_at: '2027-01-02T01:00:00Z',
        total_items: 2,
        not_started_count: 1,
        pass_count: 0,
        fail_count: 1,
        na_count: 0,
      },
    ])
    mocks.getAssetOwaspCoverage.mockResolvedValue(coverage)
    mocks.getAssessmentDetail.mockResolvedValue({
      id: 'asmt-1',
      asset_id: 'asset-1',
      mode: 'grey_box',
      framework: 'owasp-2025',
      status: 'in_progress',
      created_at: '2027-01-02T01:00:00Z',
      updated_at: '2027-01-02T01:00:00Z',
      total_items: 2,
      not_started_count: 1,
      pass_count: 0,
      fail_count: 1,
      na_count: 0,
      coverage,
      items: [
        {
          id: 'item-1',
          assessment_id: 'asmt-1',
          template_id: 'tpl-1',
          item_code: 'A01-01',
          owasp_category: 'A01:2025',
          mode: 'grey_box',
          title: 'Perlindungan IDOR',
          question_plain: 'Apakah IDOR dicegah?',
          how_to_verify: 'Coba ganti ID dengan akun B.',
          remediation_hint: 'Cek kepemilikan di server.',
          default_severity: 'high',
          sort_order: 1,
          status: 'fail',
          linked_finding_id: null,
          updated_at: '2027-01-02T01:00:00Z',
        },
      ],
    })
    mocks.promoteAssessmentItem.mockResolvedValue({
      item: {
        id: 'item-1',
        assessment_id: 'asmt-1',
        template_id: 'tpl-1',
        item_code: 'A01-01',
        owasp_category: 'A01:2025',
        mode: 'grey_box',
        title: 'Perlindungan IDOR',
        question_plain: 'Apakah IDOR dicegah?',
        how_to_verify: 'Coba ganti ID dengan akun B.',
        remediation_hint: 'Cek kepemilikan di server.',
        default_severity: 'high',
        sort_order: 1,
        status: 'fail',
        linked_finding_id: 'find-1',
        updated_at: '2027-01-02T01:00:00Z',
      },
      finding_id: 'find-1',
      created: true,
    })

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <AssetAssessmentsPanel assetId="asset-1" />
      </QueryClientProvider>,
    )

    expect(await screen.findByText('Perlindungan IDOR')).toBeTruthy()
    expect(screen.getByText('Cakupan OWASP Top 10:2025 (2/10)')).toBeTruthy()
    expect(screen.getByText('Needs Fix')).toBeTruthy()
    expect(screen.getByText('Not Checked')).toBeTruthy()
    expect(
      screen.getByText(/Masih ada item checklist OWASP Top 10:2025/i),
    ).toBeTruthy()

    fireEvent.click(
      screen.getByRole('button', { name: 'Promosikan ke Temuan (Manual)' }),
    )
    await waitFor(() => {
      expect(mocks.promoteAssessmentItem).toHaveBeenCalledWith(
        'asmt-1',
        'item-1',
      )
    })
    expect(
      await screen.findByText('Item gagal dipromosikan menjadi temuan Manual.'),
    ).toBeTruthy()
  })
})
