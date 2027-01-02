import { apiClient } from '@/lib/api-client'
import type { PaginationMeta } from '@/features/assets/schemas/asset.schema'
import {
  dashboardSummaryEnvelopeSchema,
  dashboardTrendsEnvelopeSchema,
  type DashboardSummary,
  type DashboardTrends,
} from '@/features/dashboard/schemas/dashboard.schema'

export interface DashboardSummaryResult {
  summary: DashboardSummary
  meta: PaginationMeta
}

export interface DashboardTrendsParams {
  days?: number
  environment?: string
  app_stack?: string
  asset_id?: string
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

export async function getDashboardTrends(
  params: DashboardTrendsParams = {},
): Promise<DashboardTrends> {
  const query: Record<string, string | number> = {
    days: params.days ?? 30,
  }
  if (params.environment) query.environment = params.environment
  if (params.app_stack) query.app_stack = params.app_stack
  if (params.asset_id) query.asset_id = params.asset_id
  const response = await apiClient.get('/dashboard/trends', { params: query })
  const parsed = dashboardTrendsEnvelopeSchema.parse(response.data)
  return parsed.data
}
