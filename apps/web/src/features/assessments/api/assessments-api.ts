import { apiClient } from '@/lib/api-client'
import {
  assessmentDetailEnvelopeSchema,
  assessmentItemEnvelopeSchema,
  assessmentListEnvelopeSchema,
  owaspCoverageEnvelopeSchema,
  promoteResultEnvelopeSchema,
  type AssessmentDetail,
  type AssessmentItem,
  type AssessmentMode,
  type AssessmentStatus,
  type AssessmentSummary,
  type OwaspCheckStatus,
  type OwaspCoverageSummary,
  type PromoteResult,
} from '@/features/assessments/schemas/assessment.schema'

export async function listAssetAssessments(
  assetId: string,
): Promise<AssessmentSummary[]> {
  const response = await apiClient.get(
    `/assets/${encodeURIComponent(assetId)}/assessments`,
  )
  return assessmentListEnvelopeSchema.parse(response.data).data
}

export async function getAssetOwaspCoverage(
  assetId: string,
): Promise<OwaspCoverageSummary> {
  const response = await apiClient.get(
    `/assets/${encodeURIComponent(assetId)}/owasp-coverage`,
  )
  return owaspCoverageEnvelopeSchema.parse(response.data).data
}

export async function createAssessment(
  assetId: string,
  mode: AssessmentMode,
): Promise<AssessmentDetail> {
  const response = await apiClient.post(
    `/assets/${encodeURIComponent(assetId)}/assessments`,
    { mode, framework: 'owasp-2025' },
  )
  return assessmentDetailEnvelopeSchema.parse(response.data).data
}

export async function getAssessmentDetail(
  assessmentId: string,
): Promise<AssessmentDetail> {
  const response = await apiClient.get(
    `/assessments/${encodeURIComponent(assessmentId)}`,
  )
  return assessmentDetailEnvelopeSchema.parse(response.data).data
}

export async function updateAssessment(
  assessmentId: string,
  payload: { status?: AssessmentStatus; mode?: AssessmentMode },
): Promise<AssessmentDetail> {
  const response = await apiClient.patch(
    `/assessments/${encodeURIComponent(assessmentId)}`,
    payload,
  )
  return assessmentDetailEnvelopeSchema.parse(response.data).data
}

export async function updateAssessmentItem(
  assessmentId: string,
  itemId: string,
  payload: {
    status: OwaspCheckStatus
    notes?: string | undefined
    evidence_url?: string | undefined
  },
): Promise<AssessmentItem> {
  const response = await apiClient.patch(
    `/assessments/${encodeURIComponent(assessmentId)}/items/${encodeURIComponent(itemId)}`,
    payload,
  )
  return assessmentItemEnvelopeSchema.parse(response.data).data
}

export async function promoteAssessmentItem(
  assessmentId: string,
  itemId: string,
): Promise<PromoteResult> {
  const response = await apiClient.post(
    `/assessments/${encodeURIComponent(assessmentId)}/items/${encodeURIComponent(itemId)}/promote`,
  )
  return promoteResultEnvelopeSchema.parse(response.data).data
}
