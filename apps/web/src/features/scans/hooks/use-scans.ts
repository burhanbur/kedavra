import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  cancelScanRun,
  getScanRun,
  listAssetScans,
  triggerAssetScan,
  type TriggerScanPayload,
} from '@/features/scans/api/scans-api'
import type { ScanProfile } from '@/features/scans/schemas/scan.schema'

export const scanKeys = {
  all: ['scans'] as const,
  byAsset: (assetId: string) => [...scanKeys.all, 'asset', assetId] as const,
  detail: (scanId: string) => [...scanKeys.all, 'detail', scanId] as const,
}

export function useAssetScans(assetId: string) {
  return useQuery({
    queryKey: scanKeys.byAsset(assetId),
    queryFn: () => listAssetScans(assetId, { page: 1, per_page: 20 }),
    enabled: assetId.length > 0,
    refetchInterval: (query) => {
      const items = query.state.data?.items ?? []
      const active = items.some(
        (r) => r.status === 'queued' || r.status === 'running',
      )
      return active ? 2000 : false
    },
  })
}

export function useScanRun(scanId: string) {
  return useQuery({
    queryKey: scanKeys.detail(scanId),
    queryFn: () => getScanRun(scanId),
    enabled: scanId.length > 0,
    refetchInterval: (query) => {
      const status = query.state.data?.status
      return status === 'queued' || status === 'running' ? 1500 : false
    },
  })
}

export function useTriggerScan(assetId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (payload: ScanProfile | TriggerScanPayload) => triggerAssetScan(assetId, payload),
    onSuccess: async (run) => {
      qc.setQueryData(scanKeys.detail(run.id), run)
      await qc.invalidateQueries({ queryKey: scanKeys.byAsset(assetId) })
    },
  })
}

export function useCancelScan(assetId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (scanId: string) => cancelScanRun(scanId),
    onSuccess: async (run) => {
      qc.setQueryData(scanKeys.detail(run.id), run)
      await qc.invalidateQueries({ queryKey: scanKeys.byAsset(assetId) })
    },
  })
}
