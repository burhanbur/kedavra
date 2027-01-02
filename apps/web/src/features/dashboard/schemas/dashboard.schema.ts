import { z } from 'zod'
import {
  VERIFICATION_STATUSES,
  paginationMetaSchema,
} from '@/features/assets/schemas/asset.schema'

export const TREND_DAY_OPTIONS = [
  { value: 7, label: '7 Hari Terakhir' },
  { value: 14, label: '14 Hari Terakhir' },
  { value: 30, label: '30 Hari Terakhir' },
  { value: 90, label: '90 Hari Terakhir' },
] as const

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

export const dashboardHealthPointSchema = z.object({
  date: z.string(),
  avg_health_score: z.number().int().min(0).max(100),
  completed_scans: z.number().int().min(0),
  critical_count: z.number().int().min(0),
  high_count: z.number().int().min(0),
  medium_count: z.number().int().min(0),
})

export const dashboardCountItemSchema = z.object({
  key: z.string(),
  count: z.number().int().min(0),
})

export const dashboardRiskAssetRowSchema = z.object({
  id: z.string().uuid(),
  name: z.string(),
  hostname: z.string(),
  environment: z.string(),
  app_stack: z.string(),
  health_score: z.number().int().min(0).max(100).nullable(),
  last_scan_at: z.string().datetime({ offset: true }).nullable(),
  open_critical_count: z.number().int().min(0),
  open_high_count: z.number().int().min(0),
  open_total_count: z.number().int().min(0),
})

export const dashboardAlertItemSchema = z.object({
  id: z.string().uuid(),
  channel_name: z.string(),
  channel_type: z.enum(['telegram', 'email', 'webhook']),
  asset_id: z.string().uuid(),
  asset_name: z.string(),
  scan_run_id: z.string().uuid(),
  status: z.enum(['pending', 'sent', 'failed']),
  attempt_count: z.number().int().min(0),
  last_error: z.string().nullable(),
  sent_at: z.string().datetime({ offset: true }).nullable(),
  created_at: z.string().datetime({ offset: true }),
})

export const dashboardFindingTrendPointSchema = z.object({
  date: z.string(),
  total: z.number().int().min(0),
  critical_count: z.number().int().min(0),
  high_count: z.number().int().min(0),
  medium_count: z.number().int().min(0),
  low_count: z.number().int().min(0),
  info_count: z.number().int().min(0),
  by_category: z.array(dashboardCountItemSchema),
})

export const dashboardTrendsSchema = z.object({
  days: z.number().int(),
  environment: z.string(),
  app_stack: z.string(),
  alerts_accessible: z.boolean(),
  health_trend: z.array(dashboardHealthPointSchema),
  findings_trend: z.array(dashboardFindingTrendPointSchema).default([]),
  findings_by_severity: z.array(dashboardCountItemSchema),
  findings_by_category: z.array(dashboardCountItemSchema),
  riskiest_assets: z.array(dashboardRiskAssetRowSchema),
  recent_alerts: z.array(dashboardAlertItemSchema),
})

export const dashboardTrendsEnvelopeSchema = z.object({
  success: z.literal(true),
  message: z.string(),
  data: dashboardTrendsSchema,
})

export type DashboardAssetRow = z.infer<typeof dashboardAssetRowSchema>
export type DashboardSummary = z.infer<typeof dashboardSummarySchema>
export type DashboardTrends = z.infer<typeof dashboardTrendsSchema>
export type DashboardHealthPoint = z.infer<typeof dashboardHealthPointSchema>
