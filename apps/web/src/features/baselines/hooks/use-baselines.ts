import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  approveBaseline,
  createBaseline,
  listBaselines,
  type CreateBaselinePayload,
} from '@/features/baselines/api/baselines-api'

export const baselineKeys = {
  all: ['baselines'] as const,
  byAsset: (assetId: string) =>
    [...baselineKeys.all, 'asset', assetId] as const,
}

export function useAssetBaselines(assetId: string) {
  return useQuery({
    queryKey: baselineKeys.byAsset(assetId),
    queryFn: () => listBaselines(assetId, { page: 1, per_page: 20 }),
    enabled: assetId.length > 0,
  })
}

export function useCreateBaseline(assetId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (payload: CreateBaselinePayload) =>
      createBaseline(assetId, payload),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: baselineKeys.byAsset(assetId) })
    },
  })
}

export function useApproveBaseline(assetId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (baselineId: string) => approveBaseline(assetId, baselineId),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: baselineKeys.byAsset(assetId) })
    },
  })
}
