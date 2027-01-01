import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  getFinding,
  listFindings,
  rescanFinding,
  updateFindingStatus,
  type ListFindingsParams,
} from '@/features/findings/api/findings-api'
import type { FindingStatus } from '@/features/findings/schemas/finding.schema'
import { scanKeys } from '@/features/scans/hooks/use-scans'

export const findingKeys = {
  all: ['findings'] as const,
  list: (params: ListFindingsParams) =>
    [...findingKeys.all, 'list', params] as const,
  detail: (id: string) => [...findingKeys.all, 'detail', id] as const,
}

export function useFindings(params: ListFindingsParams = {}) {
  return useQuery({
    queryKey: findingKeys.list(params),
    queryFn: () => listFindings(params),
  })
}

export function useFinding(id: string) {
  return useQuery({
    queryKey: findingKeys.detail(id),
    queryFn: () => getFinding(id),
    enabled: id.length > 0,
  })
}

export function useUpdateFindingStatus(id: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (status: FindingStatus) => updateFindingStatus(id, status),
    onSuccess: async () => {
      await Promise.all([
        qc.invalidateQueries({ queryKey: findingKeys.detail(id) }),
        qc.invalidateQueries({ queryKey: findingKeys.all }),
      ])
    },
  })
}

export function useRescanFinding(id: string, assetId?: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => rescanFinding(id),
    onSuccess: async (run) => {
      qc.setQueryData(scanKeys.detail(run.id), run)
      if (assetId) {
        await qc.invalidateQueries({ queryKey: scanKeys.byAsset(assetId) })
      }
    },
  })
}
