import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  createAssessment,
  getAssessmentDetail,
  getAssetOwaspCoverage,
  listAssetAssessments,
  promoteAssessmentItem,
  updateAssessment,
  updateAssessmentItem,
} from '@/features/assessments/api/assessments-api'
import type {
  AssessmentMode,
  AssessmentStatus,
  OwaspCheckStatus,
} from '@/features/assessments/schemas/assessment.schema'

export function useAssetAssessments(assetId: string) {
  return useQuery({
    queryKey: ['assessments', 'asset', assetId],
    queryFn: () => listAssetAssessments(assetId),
    enabled: Boolean(assetId),
  })
}

export function useAssetOwaspCoverage(assetId: string) {
  return useQuery({
    queryKey: ['owasp-coverage', 'asset', assetId],
    queryFn: () => getAssetOwaspCoverage(assetId),
    enabled: Boolean(assetId),
  })
}

export function useAssessmentDetail(assessmentId: string) {
  return useQuery({
    queryKey: ['assessments', 'detail', assessmentId],
    queryFn: () => getAssessmentDetail(assessmentId),
    enabled: Boolean(assessmentId),
  })
}

export function useCreateAssessment(assetId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (mode: AssessmentMode) => createAssessment(assetId, mode),
    onSuccess: (detail) => {
      void qc.invalidateQueries({ queryKey: ['assessments', 'asset', assetId] })
      void qc.invalidateQueries({ queryKey: ['owasp-coverage', 'asset', assetId] })
      qc.setQueryData(['assessments', 'detail', detail.id], detail)
    },
  })
}

export function useUpdateAssessment(assetId: string, assessmentId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (payload: {
      status?: AssessmentStatus
      mode?: AssessmentMode
    }) => updateAssessment(assessmentId, payload),
    onSuccess: (detail) => {
      qc.setQueryData(['assessments', 'detail', assessmentId], detail)
      void qc.invalidateQueries({ queryKey: ['assessments', 'asset', assetId] })
      void qc.invalidateQueries({ queryKey: ['owasp-coverage', 'asset', assetId] })
    },
  })
}

export function useUpdateAssessmentItem(assetId: string, assessmentId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (input: {
      itemId: string
      status: OwaspCheckStatus
      notes?: string | undefined
      evidence_url?: string | undefined
    }) =>
      updateAssessmentItem(assessmentId, input.itemId, {
        status: input.status,
        notes: input.notes,
        evidence_url: input.evidence_url,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({
        queryKey: ['assessments', 'detail', assessmentId],
      })
      void qc.invalidateQueries({ queryKey: ['assessments', 'asset', assetId] })
      void qc.invalidateQueries({ queryKey: ['owasp-coverage', 'asset', assetId] })
    },
  })
}

export function usePromoteAssessmentItem(
  assetId: string,
  assessmentId: string,
) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (itemId: string) => promoteAssessmentItem(assessmentId, itemId),
    onSuccess: () => {
      void qc.invalidateQueries({
        queryKey: ['assessments', 'detail', assessmentId],
      })
      void qc.invalidateQueries({ queryKey: ['owasp-coverage', 'asset', assetId] })
      void qc.invalidateQueries({ queryKey: ['findings'] })
      void qc.invalidateQueries({ queryKey: ['dashboard'] })
    },
  })
}
