import { apiClient } from '@/lib/api-client'
import type { PaginationMeta } from '@/features/assets/schemas/asset.schema'
import {
  baselineEnvelopeSchema,
  baselineListEnvelopeSchema,
  type Baseline,
} from '@/features/baselines/schemas/baseline.schema'

export interface BaselineListResult {
  items: Baseline[]
  meta: PaginationMeta
}

export interface CreateBaselinePayload {
  page_path: string
  content_hash: string
  title?: string | undefined
  external_domains: string[]
  script_sources: string[]
  outbound_link_count: number
  approve: boolean
}

export async function listBaselines(
  assetId: string,
  params: { page?: number; per_page?: number } = {},
): Promise<BaselineListResult> {
  const response = await apiClient.get(
    `/assets/${encodeURIComponent(assetId)}/baselines`,
    { params: { page: params.page ?? 1, per_page: params.per_page ?? 20 } },
  )
  const parsed = baselineListEnvelopeSchema.parse(response.data)
  return { items: parsed.data, meta: parsed.meta }
}

export async function createBaseline(
  assetId: string,
  payload: CreateBaselinePayload,
): Promise<Baseline> {
  const response = await apiClient.post(
    `/assets/${encodeURIComponent(assetId)}/baselines`,
    payload,
  )
  return baselineEnvelopeSchema.parse(response.data).data
}

export async function approveBaseline(
  assetId: string,
  baselineId: string,
): Promise<Baseline> {
  const response = await apiClient.post(
    `/assets/${encodeURIComponent(assetId)}/baselines/${encodeURIComponent(baselineId)}/approve`,
  )
  return baselineEnvelopeSchema.parse(response.data).data
}
