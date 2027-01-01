import { apiClient } from '@/lib/api-client'
import {
  scanRunEnvelopeSchema,
  scanRunListEnvelopeSchema,
  type ScanProfile,
  type ScanRun,
} from '@/features/scans/schemas/scan.schema'
import type { PaginationMeta } from '@/features/assets/schemas/asset.schema'

export interface ScanRunListResult {
  items: ScanRun[]
  meta: PaginationMeta
}

export async function listAssetScans(
  assetId: string,
  params: { page?: number; per_page?: number } = {},
): Promise<ScanRunListResult> {
  const response = await apiClient.get(
    `/assets/${encodeURIComponent(assetId)}/scans`,
    { params: { page: params.page ?? 1, per_page: params.per_page ?? 10 } },
  )
  const parsed = scanRunListEnvelopeSchema.parse(response.data)
  return { items: parsed.data, meta: parsed.meta }
}

export async function triggerAssetScan(
  assetId: string,
  profile: ScanProfile,
): Promise<ScanRun> {
  const response = await apiClient.post(
    `/assets/${encodeURIComponent(assetId)}/scans`,
    { profile, mode: 'black_box' },
  )
  return scanRunEnvelopeSchema.parse(response.data).data
}

export async function getScanRun(scanId: string): Promise<ScanRun> {
  const response = await apiClient.get(`/scans/${encodeURIComponent(scanId)}`)
  return scanRunEnvelopeSchema.parse(response.data).data
}

export async function cancelScanRun(scanId: string): Promise<ScanRun> {
  const response = await apiClient.post(
    `/scans/${encodeURIComponent(scanId)}/cancel`,
  )
  return scanRunEnvelopeSchema.parse(response.data).data
}
