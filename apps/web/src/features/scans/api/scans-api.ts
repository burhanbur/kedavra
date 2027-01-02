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

export interface TriggerScanPayload {
  profile: ScanProfile
  mode?: 'black_box' | 'grey_box'
  auth_profile_id?: string | undefined
}

export async function triggerAssetScan(
  assetId: string,
  payload: ScanProfile | TriggerScanPayload,
): Promise<ScanRun> {
  const body =
    typeof payload === 'string'
      ? { profile: payload, mode: 'black_box' }
      : {
          profile: payload.profile,
          mode: payload.mode ?? 'black_box',
          ...(payload.auth_profile_id
            ? { auth_profile_id: payload.auth_profile_id }
            : {}),
        }
  const response = await apiClient.post(
    `/assets/${encodeURIComponent(assetId)}/scans`,
    body,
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
