import { z } from 'zod'

export const ASSESSMENT_MODES = ['black_box', 'grey_box', 'white_box'] as const
export const ASSESSMENT_STATUSES = ['draft', 'in_progress', 'completed'] as const
export const OWASP_CHECK_STATUSES = [
  'not_started',
  'pass',
  'fail',
  'not_applicable',
] as const
export const COVERAGE_STATUSES = [
  'automated',
  'manual_verified',
  'needs_fix',
  'not_checked',
] as const

export type AssessmentMode = (typeof ASSESSMENT_MODES)[number]
export type AssessmentStatus = (typeof ASSESSMENT_STATUSES)[number]
export type OwaspCheckStatus = (typeof OWASP_CHECK_STATUSES)[number]
export type CoverageStatus = (typeof COVERAGE_STATUSES)[number]

export const assessmentItemSchema = z.object({
  id: z.string(),
  assessment_id: z.string(),
  template_id: z.string(),
  item_code: z.string(),
  owasp_category: z.string(),
  mode: z.enum(ASSESSMENT_MODES),
  title: z.string(),
  question_plain: z.string(),
  how_to_verify: z.string(),
  remediation_hint: z.string(),
  default_severity: z.string(),
  sort_order: z.number().int(),
  status: z.enum(OWASP_CHECK_STATUSES),
  notes: z.string().nullable().optional(),
  evidence_url: z.string().nullable().optional(),
  linked_finding_id: z.string().nullable().optional(),
  checked_by: z.string().nullable().optional(),
  checked_at: z.string().nullable().optional(),
  updated_at: z.string(),
})

export const owaspCategoryCoverageSchema = z.object({
  code: z.string(),
  label: z.string(),
  coverage_status: z.enum(COVERAGE_STATUSES),
  has_automated_check: z.boolean(),
  open_findings_count: z.number().int(),
  total_items: z.number().int(),
  passed_items: z.number().int(),
  failed_items: z.number().int(),
  na_items: z.number().int(),
  not_started_items: z.number().int(),
})

export const owaspCoverageSummarySchema = z.object({
  asset_id: z.string(),
  framework: z.string(),
  has_completed_scan: z.boolean(),
  has_latest_assessment: z.boolean(),
  open_findings_total: z.number().int(),
  not_started_total: z.number().int(),
  categories_covered: z.number().int(),
  categories_total: z.number().int(),
  can_claim_secure: z.boolean(),
  honest_notice: z.string(),
  categories: z.array(owaspCategoryCoverageSchema),
})

export const assessmentSummarySchema = z.object({
  id: z.string(),
  asset_id: z.string(),
  scan_run_id: z.string().nullable().optional(),
  mode: z.enum(ASSESSMENT_MODES),
  framework: z.string(),
  status: z.enum(ASSESSMENT_STATUSES),
  summary_notes: z.string().nullable().optional(),
  created_by: z.string().nullable().optional(),
  completed_by: z.string().nullable().optional(),
  completed_at: z.string().nullable().optional(),
  created_at: z.string(),
  updated_at: z.string(),
  total_items: z.number().int(),
  not_started_count: z.number().int(),
  pass_count: z.number().int(),
  fail_count: z.number().int(),
  na_count: z.number().int(),
})

export const assessmentDetailSchema = assessmentSummarySchema.extend({
  items: z.array(assessmentItemSchema),
  coverage: owaspCoverageSummarySchema,
})

export const promoteResultSchema = z.object({
  item: assessmentItemSchema,
  finding_id: z.string(),
  created: z.boolean(),
})

export const assessmentListEnvelopeSchema = z.object({
  data: z.array(assessmentSummarySchema),
})
export const assessmentDetailEnvelopeSchema = z.object({
  data: assessmentDetailSchema,
})
export const assessmentItemEnvelopeSchema = z.object({
  data: assessmentItemSchema,
})
export const owaspCoverageEnvelopeSchema = z.object({
  data: owaspCoverageSummarySchema,
})
export const promoteResultEnvelopeSchema = z.object({
  data: promoteResultSchema,
})

export type AssessmentItem = z.infer<typeof assessmentItemSchema>
export type OwaspCategoryCoverage = z.infer<typeof owaspCategoryCoverageSchema>
export type OwaspCoverageSummary = z.infer<typeof owaspCoverageSummarySchema>
export type AssessmentSummary = z.infer<typeof assessmentSummarySchema>
export type AssessmentDetail = z.infer<typeof assessmentDetailSchema>
export type PromoteResult = z.infer<typeof promoteResultSchema>

export const ITEM_STATUS_LABELS: Record<OwaspCheckStatus, string> = {
  not_started: 'Belum Dicek',
  pass: 'Lulus',
  fail: 'Gagal',
  not_applicable: 'Tidak Relevan',
}

export const COVERAGE_STATUS_LABELS: Record<CoverageStatus, string> = {
  automated: 'Automated',
  manual_verified: 'Manual Verified',
  needs_fix: 'Needs Fix',
  not_checked: 'Not Checked',
}

export const ASSESSMENT_MODE_LABELS: Record<AssessmentMode, string> = {
  black_box: 'Black-Box',
  grey_box: 'Grey-Box',
  white_box: 'White-Box',
}
