import { beforeEach, describe, expect, it, vi } from 'vitest'
import { listFindings } from '@/features/findings/api/findings-api'
import { dashboardSummaryEnvelopeSchema } from '@/features/dashboard/schemas/dashboard.schema'

const mockGet = vi.hoisted(() => vi.fn())

vi.mock('@/lib/api-client', () => ({
  apiClient: { get: mockGet },
}))

describe('dashboard summary and server-side OWASP filter', () => {
  beforeEach(() => {
    mockGet.mockReset()
  })

  it('parses dashboard summary payload with full aggregates and offset timestamps', () => {
    const parsed = dashboardSummaryEnvelopeSchema.parse({
      success: true,
      message: 'Ringkasan dashboard berhasil diambil.',
      data: {
        total_assets: 55,
        total_open_findings: 115,
        open_critical_count: 20,
        open_high_count: 20,
        open_judol_cloaking_count: 4,
        assets: [
          {
            id: '01950000-0000-7000-8000-000000000001',
            name: 'Site 54',
            hostname: 'site-54.example.test',
            verification_status: 'verified',
            health_score: 50,
            last_scan_at: '2027-01-02T09:00:00.123456+07:00',
            open_critical_count: 2,
            open_high_count: 2,
            has_judol_indicator: true,
            has_cloaking_indicator: true,
          },
        ],
      },
      meta: { page: 1, per_page: 20, total: 55, total_pages: 3 },
    })

    expect(parsed.data.total_assets).toBe(55)
    expect(parsed.data.total_open_findings).toBe(115)
    expect(parsed.meta.total_pages).toBe(3)
  })

  it('passes owasp_category directly to GET /findings for server-side filtering', async () => {
    mockGet.mockResolvedValue({
      data: {
        success: true,
        message: 'ok',
        data: [],
        meta: { page: 1, per_page: 20, total: 0, total_pages: 0 },
      },
    })

    await listFindings({ owasp_category: 'A08:2025', page: 2, per_page: 20 })

    expect(mockGet).toHaveBeenCalledWith('/findings', {
      params: { page: 2, per_page: 20, owasp_category: 'A08:2025' },
    })
  })
})
