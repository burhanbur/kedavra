import { z } from 'zod'
import {
  VERIFICATION_STATUSES,
  paginationMetaSchema,
} from '@/features/assets/schemas/asset.schema'

export const dashboardAssetRowSchema = z.object({
  id: z.string().uuid(),
  name: z.string(),
  hostname: z.string(),
  verification_status: z.enum(VERIFICATION_STATUSES),
  health_score: z.number().int().min(0).max(100).nullable(),
  last_scan_at: z.string().datetime({ offset: true }).nullable(),
  open_critical_count: z.number().int().min(0),
  open_high_count: z.number().int().min(0),
  has_judol_indicator: z.boolean(),
  has_cloaking_indicator: z.boolean(),
})

export const dashboardSummarySchema = z.object({
  total_assets: z.number().int().min(0),
  total_open_findings: z.number().int().min(0),
  open_critical_count: z.number().int().min(0),
  open_high_count: z.number().int().min(0),
  open_judol_cloaking_count: z.number().int().min(0),
  assets: z.array(dashboardAssetRowSchema),
})

export const dashboardSummaryEnvelopeSchema = z.object({
  success: z.literal(true),
  message: z.string(),
  data: dashboardSummarySchema,
  meta: paginationMetaSchema,
})

export type DashboardAssetRow = z.infer<typeof dashboardAssetRowSchema>
export type DashboardSummary = z.infer<typeof dashboardSummarySchema>
