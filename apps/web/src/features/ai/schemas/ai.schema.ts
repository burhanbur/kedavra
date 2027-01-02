import { z } from 'zod'

export const AI_ANALYSIS_KINDS = [
  'finding_explain',
  'judol_second_opinion',
  'executive_summary',
  'remediation_qa',
] as const

export const AI_ANALYSIS_STATUSES = [
  'queued',
  'running',
  'completed',
  'failed',
  'skipped',
] as const

export type AIAnalysisKind = (typeof AI_ANALYSIS_KINDS)[number]
export type AIAnalysisStatus = (typeof AI_ANALYSIS_STATUSES)[number]

export const aiAnalysisSchema = z.object({
  id: z.string(),
  kind: z.enum(AI_ANALYSIS_KINDS),
  status: z.enum(AI_ANALYSIS_STATUSES),
  finding_id: z.string().nullable().optional(),
  scan_run_id: z.string().nullable().optional(),
  provider: z.string(),
  model_name: z.string(),
  prompt_version: z.string(),
  verdict: z.string().nullable().optional(),
  confidence: z.number().min(0).max(1).nullable().optional(),
  summary_plain: z.string().nullable().optional(),
  remediation_suggestion: z.string().nullable().optional(),
  structured_output: z.record(z.string(), z.unknown()).default({}),
  input_tokens: z.number().int().nullable().optional(),
  output_tokens: z.number().int().nullable().optional(),
  duration_ms: z.number().int().nullable().optional(),
  error_message: z.string().nullable().optional(),
  requested_by: z.string().nullable().optional(),
  created_at: z.string(),
  finished_at: z.string().nullable().optional(),
})

export const aiAnalysisEnvelopeSchema = z.object({
  data: aiAnalysisSchema,
})

export const aiAnalysisListEnvelopeSchema = z.object({
  data: z.array(aiAnalysisSchema),
})

export type AIAnalysis = z.infer<typeof aiAnalysisSchema>

export const AI_KIND_LABELS: Record<AIAnalysisKind, string> = {
  finding_explain: 'Penjelasan Awam AI',
  judol_second_opinion: 'Second-Opinion Anti-Judol',
  executive_summary: 'Ringkasan Eksekutif',
  remediation_qa: 'Tanya-Jawab Perbaikan',
}

export const AI_STATUS_LABELS: Record<AIAnalysisStatus, string> = {
  queued: 'Menunggu Antrean',
  running: 'Sedang Dianalisis',
  completed: 'Selesai',
  failed: 'Gagal',
  skipped: 'Dilewati (AI Nonaktif)',
}

export const AI_VERDICT_LABELS: Record<string, string> = {
  likely_spam: 'Indikasi Kuat Spam / Judol',
  likely_benign: 'Kemungkinan Besar Aman',
  inconclusive: 'Belum Dapat Dipastikan',
}
