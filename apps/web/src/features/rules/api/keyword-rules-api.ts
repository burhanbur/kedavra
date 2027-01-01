import { apiClient } from '@/lib/api-client'
import type { PaginationMeta } from '@/features/assets/schemas/asset.schema'
import {
  keywordRuleEnvelopeSchema,
  keywordRuleListEnvelopeSchema,
  type KeywordCategory,
  type KeywordMatchType,
  type KeywordRule,
  type KeywordRuleFormValues,
} from '@/features/rules/schemas/keyword-rule.schema'

export interface ListKeywordRulesParams {
  category?: KeywordCategory | ''
  match_type?: KeywordMatchType | ''
  is_active?: 'true' | 'false' | ''
  search?: string
  page?: number
  per_page?: number
}

export interface KeywordRuleListResult {
  items: KeywordRule[]
  meta: PaginationMeta
}

export async function listKeywordRules(
  params: ListKeywordRulesParams = {},
): Promise<KeywordRuleListResult> {
  const query: Record<string, string | number> = {
    page: params.page ?? 1,
    per_page: params.per_page ?? 50,
  }
  if (params.category) query.category = params.category
  if (params.match_type) query.match_type = params.match_type
  if (params.is_active) query.is_active = params.is_active
  if (params.search?.trim()) query.search = params.search.trim()
  const response = await apiClient.get('/rules/keywords', { params: query })
  const parsed = keywordRuleListEnvelopeSchema.parse(response.data)
  return { items: parsed.data, meta: parsed.meta }
}

export async function createKeywordRule(
  payload: KeywordRuleFormValues,
): Promise<KeywordRule> {
  const response = await apiClient.post('/rules/keywords', payload)
  return keywordRuleEnvelopeSchema.parse(response.data).data
}

export async function updateKeywordRule(
  id: string,
  payload: Partial<KeywordRuleFormValues>,
): Promise<KeywordRule> {
  const response = await apiClient.patch(
    `/rules/keywords/${encodeURIComponent(id)}`,
    payload,
  )
  return keywordRuleEnvelopeSchema.parse(response.data).data
}

export async function deleteKeywordRule(id: string): Promise<void> {
  await apiClient.delete(`/rules/keywords/${encodeURIComponent(id)}`)
}
