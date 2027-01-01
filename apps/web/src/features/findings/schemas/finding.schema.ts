import { z } from 'zod'
import { paginationMetaSchema } from '@/features/assets/schemas/asset.schema'

export const FINDING_SEVERITIES = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
] as const
export const FINDING_STATUSES = [
  'open',
  'in_progress',
  'resolved',
  'accepted_risk',
  'false_positive',
] as const
export const FINDING_SOURCES = ['automated', 'manual'] as const
export const DETECTION_MODES = ['black_box', 'grey_box', 'white_box'] as const

export type FindingSeverity = (typeof FINDING_SEVERITIES)[number]
export type FindingStatus = (typeof FINDING_STATUSES)[number]
export type FindingSource = (typeof FINDING_SOURCES)[number]
export type DetectionMode = (typeof DETECTION_MODES)[number]

export const playbookSchema = z.object({
  rule_code: z.string(),
  title: z.string(),
  summary_plain: z.string(),
  impact_plain: z.string(),
  remediation_steps: z.string(),
  app_stack: z.string(),
  stack_guidance: z.string(),
  proxy_type: z.string(),
  proxy_guidance: z.string(),
})

export const findingOccurrenceSchema = z.object({
  id: z.string(),
  scan_run_id: z.string(),
  check_key: z.string(),
  evidence_redacted: z.record(z.string(), z.unknown()).default({}),
  detected_at: z.string(),
})

export const findingAssetSummarySchema = z.object({
  id: z.string(),
  name: z.string(),
  hostname: z.string(),
  app_stack: z.string(),
  proxy_type: z.string(),
})

export const findingSchema = z.object({
  id: z.string(),
  asset_id: z.string(),
  rule_code: z.string(),
  category: z.string(),
  severity: z.enum(FINDING_SEVERITIES),
  status: z.enum(FINDING_STATUSES),
  source: z.enum(FINDING_SOURCES),
  detection_mode: z.enum(DETECTION_MODES),
  title: z.string(),
  summary_plain: z.string(),
  impact_plain: z.string(),
  remediation_steps: z.string(),
  owasp_category: z.string().nullable().optional(),
  cwe_id: z.string().nullable().optional(),
  affected_url: z.string().nullable().optional(),
  occurrence_count: z.number().int().min(1),
  first_seen_at: z.string(),
  last_seen_at: z.string(),
  resolved_at: z.string().nullable().optional(),
  assigned_to: z.string().nullable().optional(),
  created_at: z.string(),
  updated_at: z.string(),
  asset: findingAssetSummarySchema.optional(),
  playbook: playbookSchema.optional(),
  occurrences: z.array(findingOccurrenceSchema).optional(),
})

export const findingEnvelopeSchema = z.object({
  data: findingSchema,
})

export const findingListEnvelopeSchema = z.object({
  data: z.array(findingSchema),
  meta: paginationMetaSchema,
})

export type Playbook = z.infer<typeof playbookSchema>
export type FindingOccurrence = z.infer<typeof findingOccurrenceSchema>
export type Finding = z.infer<typeof findingSchema>

export const SEVERITY_LABELS: Record<FindingSeverity, string> = {
  critical: 'Kritis',
  high: 'Tinggi',
  medium: 'Sedang',
  low: 'Rendah',
  info: 'Info',
}

export const FINDING_STATUS_LABELS: Record<FindingStatus, string> = {
  open: 'Terbuka',
  in_progress: 'Sedang Ditangani',
  resolved: 'Selesai',
  accepted_risk: 'Risiko Diterima',
  false_positive: 'False Positive',
}

export const SOURCE_LABELS: Record<FindingSource, string> = {
  automated: 'Automated',
  manual: 'Manual',
}

export const MODE_LABELS: Record<DetectionMode, string> = {
  black_box: 'Black-Box',
  grey_box: 'Grey-Box',
  white_box: 'White-Box',
}

export const CATEGORY_OPTIONS = [
  { value: 'judol', label: 'Anti-Judol' },
  { value: 'cloaking', label: 'Cloaking' },
  { value: 'redirect', label: 'Redirect Asing' },
  { value: 'defacement', label: 'Defacement / Baseline' },
  { value: 'exposure', label: 'File Terekspos' },
  { value: 'headers', label: 'Header Keamanan' },
  { value: 'tls', label: 'TLS & HTTPS' },
  { value: 'auth', label: 'Autentikasi / Cookie' },
  { value: 'access_control', label: 'Akses Kontrol / CORS' },
  { value: 'integrity', label: 'Integritas / SRI' },
  { value: 'error_handling', label: 'Debug / Error' },
  { value: 'config', label: 'Konfigurasi' },
] as const

export const OWASP_OPTIONS = [
  'A01:2025',
  'A02:2025',
  'A03:2025',
  'A04:2025',
  'A05:2025',
  'A06:2025',
  'A07:2025',
  'A08:2025',
  'A09:2025',
  'A10:2025',
] as const

export function getCategoryLabel(value: string): string {
  return CATEGORY_OPTIONS.find((c) => c.value === value)?.label ?? value
}
