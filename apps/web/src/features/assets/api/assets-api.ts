import { apiClient } from '@/lib/api-client'
import {
  assetEnvelopeSchema,
  assetListEnvelopeSchema,
  type Asset,
  type AssetEnvironment,
  type AssetPayload,
  type AppStack,
  type PaginationMeta,
  type VerificationStatus,
} from '@/features/assets/schemas/asset.schema'

export interface ListAssetsParams {
  page?: number
  per_page?: number
  search?: string
  environment?: AssetEnvironment | ''
  app_stack?: AppStack | ''
  verification_status?: VerificationStatus | ''
}

export interface AssetListResult {
  items: Asset[]
  meta: PaginationMeta
}

export async function listAssets(
  params: ListAssetsParams = {},
): Promise<AssetListResult> {
  const query: Record<string, string | number> = {
    page: params.page ?? 1,
    per_page: params.per_page ?? 20,
  }
  if (params.search?.trim()) query.search = params.search.trim()
  if (params.environment) query.environment = params.environment
  if (params.app_stack) query.app_stack = params.app_stack
  if (params.verification_status) {
    query.verification_status = params.verification_status
  }
  const response = await apiClient.get('/assets', { params: query })
  const parsed = assetListEnvelopeSchema.parse(response.data)
  return { items: parsed.data, meta: parsed.meta }
}

export async function getAsset(id: string): Promise<Asset> {
  const response = await apiClient.get(`/assets/${encodeURIComponent(id)}`)
  return assetEnvelopeSchema.parse(response.data).data
}

export async function createAsset(payload: AssetPayload): Promise<Asset> {
  const response = await apiClient.post('/assets', payload)
  return assetEnvelopeSchema.parse(response.data).data
}

export async function updateAsset(
  id: string,
  payload: Partial<AssetPayload>,
): Promise<Asset> {
  const response = await apiClient.patch(
    `/assets/${encodeURIComponent(id)}`,
    payload,
  )
  return assetEnvelopeSchema.parse(response.data).data
}

export async function deleteAsset(id: string): Promise<void> {
  await apiClient.delete(`/assets/${encodeURIComponent(id)}`)
}
