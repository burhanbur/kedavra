import { z } from 'zod'
import { paginationMetaSchema } from '@/features/assets/schemas/asset.schema'

export const SCAN_PROFILES = ['passive', 'safe', 'standard', 'active'] as const
export const SCAN_STATUSES = [
  'queued',
  'running',
  'completed',
  'failed',
  'cancelled',
] as const
export const CHECK_STATUSES = [
  'passed',
  'warning',
  'failed',
  'skipped',
  'error',
] as const

export type ScanProfile = (typeof SCAN_PROFILES)[number]
export type ScanStatus = (typeof SCAN_STATUSES)[number]
export type CheckStatus = (typeof CHECK_STATUSES)[number]

export const scanCheckSchema = z.object({
  id: z.string(),
  check_key: z.string(),
  status: z.enum(CHECK_STATUSES),
  duration_ms: z.number().int().min(0),
  summary: z.string().nullable().optional(),
  details: z.record(z.string(), z.unknown()).default({}),
  created_at: z.string(),
})

export const scanRunSchema = z.object({
  id: z.string(),
  asset_id: z.string(),
  mode: z.enum(['black_box', 'grey_box', 'white_box']),
  profile: z.enum(SCAN_PROFILES),
  status: z.enum(SCAN_STATUSES),
  target_url: z.string(),
  resolved_ip: z.string().nullable().optional(),
  health_score: z.number().int().min(0).max(100).nullable().optional(),
  critical_count: z.number().int().min(0),
  high_count: z.number().int().min(0),
  medium_count: z.number().int().min(0),
  low_count: z.number().int().min(0),
  info_count: z.number().int().min(0),
  error_message: z.string().nullable().optional(),
  started_at: z.string().nullable().optional(),
  finished_at: z.string().nullable().optional(),
  created_by: z.string().nullable().optional(),
  created_at: z.string(),
  checks: z.array(scanCheckSchema).optional(),
})

export const scanRunEnvelopeSchema = z.object({
  data: scanRunSchema,
})

export const scanRunListEnvelopeSchema = z.object({
  data: z.array(scanRunSchema),
  meta: paginationMetaSchema,
})

export type ScanCheck = z.infer<typeof scanCheckSchema>
export type ScanRun = z.infer<typeof scanRunSchema>

export const SCAN_STATUS_LABELS: Record<ScanStatus, string> = {
  queued: 'Dalam Antrean',
  running: 'Sedang Berjalan',
  completed: 'Selesai',
  failed: 'Gagal',
  cancelled: 'Dibatalkan',
}

export const CHECK_STATUS_LABELS: Record<CheckStatus, string> = {
  passed: 'Aman',
  warning: 'Peringatan',
  failed: 'Perlu Perbaikan',
  skipped: 'Dilewati',
  error: 'Gagal Periksa',
}

export const CHECK_KEY_LABELS: Record<string, string> = {
  reachability: 'Keterjangkauan Target',
  tls_cert: 'Sertifikat TLS & HTTPS',
  mixed_content: 'Konten Campuran (HTTP di HTTPS)',
  security_headers: 'Header Keamanan HTTP',
  cookie_flags: 'Atribut Keamanan Cookie',
  cors_policy: 'Kebijakan CORS',
  exposed_paths: 'File Sensitif Terekspos',
  directory_listing: 'Directory Listing',
  sri_integrity: 'Integritas Script Eksternal (SRI)',
  verbose_errors: 'Kebocoran Pesan Debug/Error',
  judol_content: 'Deteksi Konten Judol & Spam',
  hidden_links: 'Tautan & Iframe Tersembunyi',
  redirect_check: 'Redirect Asing & Berantai',
  cloaking_check: 'Cloaking Googlebot',
  baseline_diff: 'Perubahan Baseline Halaman',
}

export function getCheckLabel(key: string): string {
  return CHECK_KEY_LABELS[key] ?? key
}
