import { z } from 'zod'
import { paginationMetaSchema } from '@/features/assets/schemas/asset.schema'

export const baselineSchema = z.object({
  id: z.string(),
  asset_id: z.string(),
  page_path: z.string(),
  content_hash: z.string(),
  title: z.string().nullable().optional(),
  external_domains: z.array(z.string()).default([]),
  script_sources: z.array(z.string()).default([]),
  outbound_link_count: z.number().int().min(0),
  is_approved: z.boolean(),
  approved_by: z.string().nullable().optional(),
  approved_at: z.string().nullable().optional(),
  created_at: z.string(),
})

export const baselineEnvelopeSchema = z.object({
  data: baselineSchema,
})

export const baselineListEnvelopeSchema = z.object({
  data: z.array(baselineSchema),
  meta: paginationMetaSchema,
})

export const createBaselineSchema = z.object({
  page_path: z
    .string()
    .trim()
    .refine(
      (val) =>
        val === '' ||
        (val.startsWith('/') && !/[?#\s]/.test(val) && !val.includes('://')),
      'Path harus diawali "/" tanpa query, fragment, atau skema URL.',
    ),
  content_hash: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[0-9a-f]{64}$/, 'Hash SHA-256 harus 64 karakter hex.'),
  title: z.string().trim().max(255).optional(),
  external_domains_raw: z.string().optional(),
  script_sources_raw: z.string().optional(),
  outbound_link_count: z.number().int().min(0).max(100000).default(0),
  approve: z.boolean().default(false),
})

export type Baseline = z.infer<typeof baselineSchema>
export type CreateBaselineFormValues = z.infer<typeof createBaselineSchema>
