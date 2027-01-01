import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  createKeywordRule,
  deleteKeywordRule,
  listKeywordRules,
  updateKeywordRule,
  type ListKeywordRulesParams,
} from '@/features/rules/api/keyword-rules-api'
import type { KeywordRuleFormValues } from '@/features/rules/schemas/keyword-rule.schema'

export const keywordRuleKeys = {
  all: ['keyword-rules'] as const,
  list: (params: ListKeywordRulesParams) =>
    [...keywordRuleKeys.all, 'list', params] as const,
}

export function useKeywordRules(params: ListKeywordRulesParams = {}) {
  return useQuery({
    queryKey: keywordRuleKeys.list(params),
    queryFn: () => listKeywordRules(params),
  })
}

export function useCreateKeywordRule() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (payload: KeywordRuleFormValues) => createKeywordRule(payload),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: keywordRuleKeys.all })
    },
  })
}

export function useUpdateKeywordRule() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({
      id,
      payload,
    }: {
      id: string
      payload: Partial<KeywordRuleFormValues>
    }) => updateKeywordRule(id, payload),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: keywordRuleKeys.all })
    },
  })
}

export function useDeleteKeywordRule() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => deleteKeywordRule(id),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: keywordRuleKeys.all })
    },
  })
}
