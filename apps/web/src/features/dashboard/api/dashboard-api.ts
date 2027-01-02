import { apiClient } from '@/lib/api-client'
import type { PaginationMeta } from '@/features/assets/schemas/asset.schema'
import {
  dashboardSummaryEnvelopeSchema,
  type DashboardSummary,
} from '@/features/dashboard/schemas/dashboard.schema'

export interface DashboardSummaryResult {
  summary: DashboardSummary
  meta: PaginationMeta
}

export async function getDashboardSummary(
  params: { page?: number; per_page?: number } = {},
): Promise<DashboardSummaryResult> {
  const response = await apiClient.get('/dashboard/summary', {
    params: { page: params.page ?? 1, per_page: params.per_page ?? 20 },
  })
  const parsed = dashboardSummaryEnvelopeSchema.parse(response.data)
  return { summary: parsed.data, meta: parsed.meta }
}
