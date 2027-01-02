import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  listFindingAIAnalyses,
  requestFindingAIAnalysis,
  type RequestableAIKind,
} from '@/features/ai/api/ai-api'

export function findingAIQueryKey(findingId: string) {
  return ['ai-analyses', 'finding', findingId] as const
}

export function useFindingAIAnalyses(findingId: string) {
  return useQuery({
    queryKey: findingAIQueryKey(findingId),
    queryFn: () => listFindingAIAnalyses(findingId),
    enabled: Boolean(findingId),
    refetchInterval: (query) => {
      const rows = query.state.data
      if (
        rows?.some(
          (row) => row.status === 'queued' || row.status === 'running',
        )
      ) {
        return 3000
      }
      return false
    },
  })
}

export function useRequestFindingAIAnalysis(findingId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (kind: RequestableAIKind) =>
      requestFindingAIAnalysis(findingId, kind),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: findingAIQueryKey(findingId),
      })
    },
  })
}
