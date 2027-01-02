import { apiClient } from '@/lib/api-client'
import {
  aiAnalysisEnvelopeSchema,
  aiAnalysisListEnvelopeSchema,
  type AIAnalysis,
} from '@/features/ai/schemas/ai.schema'

export type RequestableAIKind = 'finding_explain' | 'judol_second_opinion'

export async function listFindingAIAnalyses(
  findingId: string,
): Promise<AIAnalysis[]> {
  const response = await apiClient.get(
    `/findings/${encodeURIComponent(findingId)}/ai-analyses`,
  )
  return aiAnalysisListEnvelopeSchema.parse(response.data).data
}

export async function requestFindingAIAnalysis(
  findingId: string,
  kind: RequestableAIKind,
): Promise<AIAnalysis> {
  const response = await apiClient.post(
    `/findings/${encodeURIComponent(findingId)}/ai-analyses`,
    { kind },
  )
  return aiAnalysisEnvelopeSchema.parse(response.data).data
}
